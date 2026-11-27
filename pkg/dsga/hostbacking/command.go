package hostbacking

import (
	"fmt"
	"strings"
)

// ReplaceNormalArguments只转换原Runner生成的唯一低base普通页几何。保留原
// machine类型/加速器/其他参数，合并同一个machine的memory-backend；不追加
// 第二个-machine，不从相似参数、别名、未知后端或已修改的QEMU命令猜回意图。
// 返回参数仅是执行材料，不能授予Node预算、平台资格或Guest普通内存来源。
func (g Geometry) ReplaceNormalArguments(args []string, baseFD, virtioFD int) ([]string, error) {
	huge, err := g.Arguments(baseFD, virtioFD)
	if err != nil {
		return nil, err
	}
	const mib = uint64(1 << 20)
	normalBackend := fmt.Sprintf("memory-backend-ram,id=vmem0,size=%dM", (g.MaximumBytes-g.BaseBytes)/mib)
	normalDevice := fmt.Sprintf("virtio-mem-pci,id=vm0,memdev=vmem0,node=0,block-size=%dM,requested-size=0", g.VirtioBlockBytes/mib)
	out := make([]string, 0, len(args)+2)
	memory, machine, backend, device := false, false, false, false
	for i := 0; i < len(args); i++ {
		flag := args[i]
		switch flag {
		case "-M", "-numa", "-mem-path", "-mem-prealloc":
			return nil, fmt.Errorf("memory aliases or additional backing topology are unsupported")
		case "-m", "-machine", "-object", "-device":
			if i+1 >= len(args) {
				return nil, fmt.Errorf("incomplete original QEMU memory argument")
			}
			i++
			value := args[i]
			switch flag {
			case "-m":
				if memory || value != huge[1] {
					return nil, fmt.Errorf("original base/maximum differs or is repeated")
				}
				memory = true
				out = append(out, flag, value)
			case "-machine":
				if machine || value == "" || strings.Contains(value, "memory-backend") {
					return nil, fmt.Errorf("original machine is repeated or already has a memory backend")
				}
				fields := strings.Split(value, ",")
				seen := map[string]bool{}
				for j, field := range fields {
					key, _, has := strings.Cut(field, "=")
					if field == "" || key == "" || j > 0 && !has || seen[key] {
						return nil, fmt.Errorf("original machine fields are ambiguous")
					}
					seen[key] = true
				}
				machine = true
				out = append(out, flag, value+",memory-backend=dsga-host-base")
			case "-object":
				if strings.HasPrefix(value, "memory-backend-") {
					if backend || value != normalBackend {
						return nil, fmt.Errorf("original memory backend differs or is repeated")
					}
					backend = true
					out = append(out, huge[2], huge[3], huge[6], huge[7])
				} else {
					out = append(out, flag, value)
				}
			case "-device":
				if strings.HasPrefix(value, "virtio-mem") {
					if device || value != normalDevice {
						return nil, fmt.Errorf("original virtio-mem differs or is repeated")
					}
					device = true
					out = append(out, huge[8], huge[9])
				} else {
					out = append(out, flag, value)
				}
			}
		default:
			// 禁止通过全局属性增加另一内存后端；其他原网络/磁盘/串口参数逐字保留。
			if flag == "-global" && i+1 < len(args) && (strings.Contains(args[i+1], "memory-backend") || strings.Contains(args[i+1], "virtio-mem")) {
				return nil, fmt.Errorf("global memory override is unsupported")
			}
			out = append(out, flag)
		}
	}
	if !memory || !machine || !backend || !device {
		return nil, fmt.Errorf("complete original low-base memory topology required")
	}
	return out, nil
}
