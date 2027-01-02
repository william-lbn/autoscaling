package main

import (
	"gopkg.in/yaml.v3"
	"reflect"
	"testing"
)

type vectorHostProfile struct {
	Sources map[string]struct {
		Type       string
		Collectors []string
		Seconds    *float64 `yaml:"scrape_interval_secs"`
		Namespace  *string
		Filesystem map[string]struct{ Excludes []string }
	}
	Sinks map[string]struct {
		Type, Address string
		Inputs        []string
	}
}

func hostProfile(t *testing.T, body []byte) vectorHostProfile {
	t.Helper()
	var v vectorHostProfile
	if err := yaml.Unmarshal(body, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestVectorScaleSignalsStayFast(t *testing.T) {
	v := hostProfile(t, []byte(configVector))
	fast := v.Sources["host_metrics"]
	if fast.Seconds == nil || *fast.Seconds != 1 || !reflect.DeepEqual(fast.Collectors, []string{"load", "memory"}) {
		t.Fatal("the scaler needs load and memory without device walks")
	}
	for key, source := range v.Sources {
		if source.Type != "host_metrics" || source.Namespace != nil {
			t.Fatalf("metric identity changed for %s", key)
		}
		if key != "host_metrics" && source.Seconds != nil {
			t.Fatal("inventory must inherit the host source interval")
		}
	}
}

func TestVectorCountersExportedExactlyOnce(t *testing.T) {
	v := hostProfile(t, []byte(configVector))
	sink := v.Sinks["prom_exporter"]
	if sink.Type != "prometheus_exporter" || sink.Address != "0.0.0.0:9100" {
		t.Fatal("metrics endpoint changed")
	}
	// All Linux collectors in the version of Vector installed by img.Dockerfile.
	want := map[string]int{"cgroups": 1, "cpu": 1, "disk": 1, "filesystem": 1, "host": 1, "load": 1, "memory": 1, "network": 1}
	got := map[string]int{}
	for _, input := range sink.Inputs {
		s, ok := v.Sources[input]
		if !ok || len(s.Collectors) == 0 {
			t.Fatal("missing or unbounded metrics source")
		}
		for _, name := range s.Collectors {
			got[name]++
			if name == "filesystem" {
				for field, exclude := range map[string]string{"devices": "binfmt_misc", "filesystems": "binfmt_misc", "mountPoints": "*/proc/sys/fs/binfmt_misc"} {
					if !reflect.DeepEqual(s.Filesystem[field].Excludes, []string{exclude}) {
						t.Fatalf("lost %s exclusion", field)
					}
				}
			}
		}
	}
	if !reflect.DeepEqual(want, got) || len(sink.Inputs) != len(v.Sources) {
		t.Fatalf("collector routing: %v", got)
	}
}

func TestVectorOrdinaryGuestUsesCommonProfile(t *testing.T) {
	files, err := normalOrdinaryV2BuildAssets(2)
	if err != nil {
		t.Fatal(err)
	}
	for _, asset := range files {
		if asset.Path != "/neonvm/config/vector.yaml" {
			continue
		}
		if !reflect.DeepEqual(hostProfile(t, asset.Bytes), hostProfile(t, []byte(configVector))) {
			t.Fatal("profile drift in sealed root disk")
		}
		return
	}
	t.Fatal("missing Vector configuration")
}
