//go:build linux

package resourceguard

import (
	"encoding/binary"
	"fmt"
	"os"
)

const nativeArrayProviderABISection = ".neon_dsga_provider_abi"

// 读取原固定只读、已核SHA的ELF数据，不通过版本字符串/符号名授予页型。
// section和实际唯一只读PT_LOAD逐地址/文件偏移配对；所有读取有界，拒压缩。
func nativeArrayProviderELFABI(f *os.File) (uint32, error) {
	return nativeReadOnlyELFABI(f, nativeArrayProviderABISection, 1)
}

// 只返回原ELF数据，不证明来源/版本号自报或预算。缺section返回0；新构建合同必须明确==2。
func NativeArrayHelperELFABIVersion(f *os.File) (uint32, error) {
	return nativeReadOnlyELFABI(f, ".neon_dsga_array_helper_abi", 2)
}

func nativeReadOnlyELFABI(f *os.File, sectionName string, expectedVersion uint32) (uint32, error) {
	fail := func() (uint32, error) {
		return 0, fmt.Errorf("native array provider ELF data malformed or unsupported")
	}
	st, err := f.Stat()
	if err != nil {
		return 0, err
	}
	if st.Size() < 64 || st.Size() > 256<<20 {
		return fail()
	}
	size := uint64(st.Size())
	read := func(off, n uint64) ([]byte, error) {
		if off > size || n > size-off || n > 1<<20 {
			return nil, fmt.Errorf("provider ELF read exceeds bound")
		}
		b := make([]byte, int(n))
		_, err := f.ReadAt(b, int64(off))
		return b, err
	}
	h, err := read(0, 64)
	if err != nil {
		return 0, err
	}
	o := binary.LittleEndian
	if string(h[:4]) != "\x7fELF" || h[4] != 2 || h[5] != 1 || h[6] != 1 || o.Uint16(h[18:20]) != 62 || o.Uint32(h[20:24]) != 1 || o.Uint16(h[52:54]) != 64 {
		return fail()
	}
	if k := o.Uint16(h[16:18]); k != 2 && k != 3 {
		return fail()
	}
	po, so := o.Uint64(h[32:40]), o.Uint64(h[40:48])
	pn, sn := uint64(o.Uint16(h[56:58])), uint64(o.Uint16(h[60:62]))
	ss := uint64(o.Uint16(h[62:64]))
	within := func(off, n uint64) bool { return off <= size && n <= size-off }
	if pn == 0 || pn > 4096 || o.Uint16(h[54:56]) != 56 || !within(po, pn*56) || sn > 4096 {
		return fail()
	}
	if sn == 0 {
		if so != 0 || ss != 0 {
			return fail()
		}
		return 0, nil
	}
	if o.Uint16(h[58:60]) != 64 || ss == 0 || ss >= sn || !within(so, sn*64) {
		return fail()
	}
	str, err := read(so+ss*64, 64)
	if err != nil {
		return 0, err
	}
	strOff, strSize := o.Uint64(str[24:32]), o.Uint64(str[32:40])
	if o.Uint32(str[4:8]) != 3 || o.Uint64(str[8:16])&0x800 != 0 || strSize == 0 || strSize > 65536 {
		return fail()
	}
	names, err := read(strOff, strSize)
	if err != nil {
		return 0, err
	}
	var target []byte
	for i := uint64(0); i < sn; i++ {
		s, err := read(so+i*64, 64)
		if err != nil {
			return 0, err
		}
		n := uint64(o.Uint32(s[:4]))
		if n >= uint64(len(names)) {
			return fail()
		}
		end := n
		for end < uint64(len(names)) && names[end] != 0 {
			end++
		}
		if end == uint64(len(names)) {
			return fail()
		}
		if string(names[n:end]) != sectionName {
			continue
		}
		if target != nil {
			return fail()
		}
		target = s
	}
	if target == nil {
		return 0, nil
	}
	flags := o.Uint64(target[8:16])
	addr, off, n := o.Uint64(target[16:24]), o.Uint64(target[24:32]), o.Uint64(target[32:40])
	if o.Uint32(target[4:8]) != 1 || flags&2 == 0 || flags&(1|4|0x800) != 0 || n != 4 || addr%4 != 0 || off%4 != 0 || o.Uint64(target[48:56]) != 4 || !within(off, 4) || addr > ^uint64(0)-4 {
		return fail()
	}
	found := 0
	type loadRange struct{ lo, hi uint64 }
	var ranges []loadRange
	for i := uint64(0); i < pn; i++ {
		p, err := read(po+i*56, 56)
		if err != nil {
			return 0, err
		}
		if o.Uint32(p[:4]) != 1 {
			continue
		}
		pf := o.Uint32(p[4:8])
		pof, pa, fs, ms := o.Uint64(p[8:16]), o.Uint64(p[16:24]), o.Uint64(p[32:40]), o.Uint64(p[40:48])
		if ms == 0 || ms < fs || !within(pof, fs) || pa > ^uint64(0)-ms || pa%4096 != pof%4096 {
			return fail()
		}
		lo, hi := pa&^uint64(4095), pa+ms
		if hi%4096 != 0 {
			if hi > ^uint64(0)-(4096-hi%4096) {
				return fail()
			}
			hi += 4096 - hi%4096
		}
		for _, prior := range ranges {
			if lo < prior.hi && prior.lo < hi {
				return fail()
			}
		}
		ranges = append(ranges, loadRange{lo, hi})
		if addr >= pa && addr-pa <= fs && 4 <= fs-(addr-pa) {
			if pf&4 == 0 || pf&2 != 0 || off != pof+addr-pa {
				return fail()
			}
			found++
		}
	}
	if found != 1 {
		return fail()
	}
	raw, err := read(off, 4)
	if err != nil {
		return 0, err
	}
	version := o.Uint32(raw)
	if version != expectedVersion {
		return fail()
	}
	return version, nil
}

func nativeArrayProviderOriginalABI(source nativeBirthSourceBinding) (uint32, error) {
	f, err := nativeBirthOpenRO(FixedPostgresPath)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	digest, err := nativeBirthFileHash(f)
	if err != nil {
		return 0, err
	}
	if digest != source.BinarySHA256 {
		return 0, fmt.Errorf("provider original postgres SHA differs")
	}
	return nativeArrayProviderELFABI(f)
}

// 追加到最终-c末尾，使原只读policy在恢复备份配置后仍是唯一页型选择。
// 旧normal ELF没有新GUC，不添加未知参数；Huge必须具有实际只读ABI1。
func nativeArrayProviderPostgresArgs(p NativeArrayProviderPolicy, gid, abi uint32, args []string) ([]string, error) {
	result := append([]string(nil), args...)
	if abi > 1 {
		return nil, fmt.Errorf("unsupported native provider ABI")
	}
	if p.empty() {
		if abi == 1 {
			result = append(result, "-c", "dynamic_shared_buffers_provider=normal", "-c", "dynamic_shared_buffers_huge_page_size=2048kB")
		}
		return result, nil
	}
	if abi != 1 {
		return nil, fmt.Errorf("HugeTLB policy requires actual provider ABI1")
	}
	settings, err := p.Settings(gid)
	if err != nil {
		return nil, err
	}
	for _, key := range []string{"dynamic_shared_buffers_provider", "dynamic_shared_buffers_huge_page_size", "huge_pages"} {
		result = append(result, "-c", key+"="+settings.PostgresConfig[key])
	}
	return result, nil
}
