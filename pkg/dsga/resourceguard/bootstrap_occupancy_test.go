package resourceguard

import (
	"strings"
	"testing"
)

func TestBootstrapOccupancyExplainsOriginalSample(t *testing.T) {
	limits := Limits{MemoryMaxBytes: 32, OutsideUpperBytes: 64, PidsMaxTasks: 2, HugePools: []HugePool{{PageSizeKB: 4, Pages: 1}}}
	base := Evidence{GuestMemTotalBytes: 4192, MemoryCurrentBytes: 32, TaskLimit: &TaskLimitEvidence{}}
	for _, tc := range []struct {
		name   string
		change func(*Evidence)
		want   string
	}{
		{"exact bounds", func(*Evidence) {}, ""},
		{"guest bytes", func(e *Evidence) { e.GuestMemTotalBytes-- }, "total_upper_bytes=4192 exceeds guest_mem_total_bytes=4191"},
		{"normal bytes", func(e *Evidence) { e.MemoryCurrentBytes++ }, "memory_current_bytes=33 exceeds memory_max_bytes=32"},
		{"swap bytes", func(e *Evidence) { e.SwapCurrentBytes = 17 }, "swap_current_bytes=17"},
		{"populated", func(e *Evidence) { e.CgroupPopulated = true }, "cgroup_populated=true"},
		{"missing pid sample", func(e *Evidence) { e.TaskLimit = nil }, "task sample missing for pids_max_tasks=2"},
		{"residual task", func(e *Evidence) { e.TaskLimit = &TaskLimitEvidence{CurrentTasks: 1} }, "current_tasks=1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sample := base
			tc.change(&sample)
			err := sample.checkBootstrapOccupancy(limits)
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
	limits.PidsMaxTasks = 0
	base.TaskLimit = nil
	if err := base.checkBootstrapOccupancy(limits); err != nil {
		t.Fatal("optional historical task source", err)
	}
}
