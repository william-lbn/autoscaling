//go:build linux

package hostbacking

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os/exec"
	"path/filepath"
)

// Attachment固定同一原exec.Cmd的argv和继承FD，不以JSON或FD编号自报实际映射。
// 必须由原Start/唯一Wait的持有者保存Backing并在Wait后Close；本回执没有释放权。
type Attachment struct {
	ProtocolVersion uint32       `json:"protocol_version"`
	Scope           string       `json:"scope"`
	Geometry        Geometry     `json:"geometry"`
	BaseFD          int          `json:"base_fd"`
	VirtioFD        int          `json:"virtio_fd"`
	BaseFile        FileIdentity `json:"base_file"`
	VirtioFile      FileIdentity `json:"virtio_file"`
	CommandSHA256   string       `json:"command_sha256"`
}

func hostCommandDigest(path string, args []string) (string, error) {
	raw, err := json.Marshal([]any{path, args})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}
func unstartedHostCommand(cmd *exec.Cmd) error {
	if cmd == nil || cmd.Process != nil || cmd.ProcessState != nil || !filepath.IsAbs(cmd.Path) || filepath.Clean(cmd.Path) != cmd.Path || len(cmd.Args) < 2 || cmd.Args[0] != cmd.Path {
		return fmt.Errorf("same absolute original unstarted QEMU command required")
	}
	name := filepath.Base(cmd.Path)
	if name != "qemu-system-x86_64" && name != "qemu-system-aarch64" {
		return fmt.Errorf("Host backing cannot use an execution wrapper or another program")
	}
	for _, file := range cmd.ExtraFiles {
		if file == nil {
			return fmt.Errorf("original inherited descriptor is missing")
		}
	}
	return nil
}
func (b *Backing) attachFactsLocked() (FileIdentity, FileIdentity, error) {
	if b.base == nil || b.virtio == nil {
		return FileIdentity{}, FileIdentity{}, fmt.Errorf("original Host backing is closed")
	}
	base, err := inspectFile(int(b.base.Fd()), b.geometry.BaseBytes, b.geometry.PageSizeBytes)
	if err != nil {
		return FileIdentity{}, FileIdentity{}, err
	}
	virtio, err := inspectFile(int(b.virtio.Fd()), b.geometry.MaximumBytes-b.geometry.BaseBytes, b.geometry.PageSizeBytes)
	if err != nil {
		return FileIdentity{}, FileIdentity{}, err
	}
	if base != b.baseIdentity || virtio != b.virtioIdentity || base.AllocatedBytes != b.geometry.BaseBytes {
		return FileIdentity{}, FileIdentity{}, fmt.Errorf("original pre-Start hugetlb file identity/allocation changed")
	}
	return base, virtio, nil
}

// Attach转换与继承一起提交到同一个尚未Start的cmd；验证失败不改cmd，不关闭
// 调用者已有FD。既有FD顺序保持；编号从原ExtraFiles长度固定，禁止HTTP选择路径。
func (b *Backing) Attach(cmd *exec.Cmd) (Attachment, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	var none Attachment
	if err := unstartedHostCommand(cmd); err != nil {
		return none, err
	}
	existing := len(cmd.ExtraFiles)
	if existing > 1020 {
		return none, fmt.Errorf("original inherited descriptor count exceeds bound")
	}
	args, err := b.geometry.ReplaceNormalArguments(cmd.Args[1:], 3+existing, 4+existing)
	if err != nil {
		return none, err
	}
	base, virtio, err := b.attachFactsLocked()
	if err != nil {
		return none, err
	}
	next := append([]string{cmd.Args[0]}, args...)
	digest, err := hostCommandDigest(cmd.Path, next)
	if err != nil {
		return none, err
	}
	attached := Attachment{ProtocolVersion: 1, Scope: "original-qemu-host-backing-attachment-v1", Geometry: b.geometry, BaseFD: 3 + existing, VirtioFD: 4 + existing, BaseFile: base, VirtioFile: virtio, CommandSHA256: digest}
	// 所有失败点之后才更改cmd，旧slice不被原地改写。
	extra := append(cmd.ExtraFiles[:len(cmd.ExtraFiles):len(cmd.ExtraFiles)], b.base, b.virtio)
	cmd.Args = next
	cmd.ExtraFiles = extra
	return attached, nil
}

// VerifyAttachment供原flock内Start前再次核完整argv和同两FD；不能用一次Attach
// 的旧摘要代替当前命令，也不接受已Start对象或被调用者更换的ExtraFiles。
func (b *Backing) VerifyAttachment(cmd *exec.Cmd, a Attachment) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := unstartedHostCommand(cmd); err != nil {
		return err
	}
	existing := a.BaseFD - 3
	if a.ProtocolVersion != 1 || a.Scope != "original-qemu-host-backing-attachment-v1" || a.Geometry != b.geometry || existing < 0 || existing > 1020 || a.VirtioFD != a.BaseFD+1 || len(cmd.ExtraFiles) != existing+2 || cmd.ExtraFiles[existing] != b.base || cmd.ExtraFiles[existing+1] != b.virtio {
		return fmt.Errorf("original Host attachment identity changed")
	}
	base, virtio, err := b.attachFactsLocked()
	if err != nil || a.BaseFile != base || a.VirtioFile != virtio {
		if err != nil {
			return err
		}
		return fmt.Errorf("original Host attachment files changed")
	}
	digest, err := hostCommandDigest(cmd.Path, cmd.Args)
	if err != nil || digest != a.CommandSHA256 {
		return fmt.Errorf("original Host attachment command changed")
	}
	return nil
}
