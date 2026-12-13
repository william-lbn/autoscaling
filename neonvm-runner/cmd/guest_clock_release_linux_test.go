package main

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/neondatabase/autoscaling/pkg/neonvm/guestclock"
)

// 发行时校验实际打入受管 Guest 的配置与原 Runner 桥和服务端口一致。
func TestGuestClockReleaseMatchesManagedBridge(t *testing.T) {
	local, _, _, err := calcIPs(defaultNetworkCIDR)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("../../vm-builder/files/normal-split/chrony.conf")
	if err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("server %s port %d iburst minpoll 0 maxpoll 3", local, guestclock.Port)
	count := 0
	for _, line := range strings.Split(string(raw), "\n") {
		words := strings.Fields(line)
		if len(words) == 0 {
			continue
		}
		switch words[0] {
		case "peer", "pool", "server":
			count++
			if strings.Join(words, " ") != want {
				t.Fatalf("unexpected clock source %q", line)
			}
		}
	}
	if count != 1 {
		t.Fatalf("got %d sources, want 1", count)
	}
}
