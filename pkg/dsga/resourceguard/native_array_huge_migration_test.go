package resourceguard

import "testing"

func TestHugeArrayKernelMigrationProofUsesAtomicPoolCounters(t *testing.T) {
	h := HugeArrayHstateEvidence{PageSizeKB: 2048}
	if err := decodeHugeMigrationPool("1 16 7 2 0 0 11 4 2 9 0 0", &h); err != nil {
		t.Fatal(err)
	}
	if h.PoolPages != 16 || h.ReservedPages != 2 || h.Migration.Inflight != 2 || h.Migration.Returned != 9 {
		t.Fatalf("original ABI did not preserve counters: %+v", h)
	}
	for _, invalid := range []string{
		"2 16 7 2 0 0 11 4 2 9 0 0",
		"1 16 7 2 0 1 11 4 2 9 0 0",
		"1 16 7 2 1 0 11 4 2 9 0 0",
		"1 16 7 2 0 0 11 4 2 8 0 0",
		"1 16 7 2 0 0 11 4 2 8 1 0",
		"1 16 7 2 0 0 11 4 2 9 0 1",
		"1 16 15 2 0 0 11 4 2 9 0 0",
		"1 16 7 02 0 0 11 4 2 9 0 0",
	} {
		if err := decodeHugeMigrationPool(invalid, &h); err == nil {
			t.Fatalf("accepted unbounded or malformed kernel fact %q", invalid)
		}
	}
}
