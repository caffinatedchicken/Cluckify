package gui

import "testing"

func TestFilterUTF16KeepsNULsAndEndsDouble(t *testing.T) {
	u := filterUTF16("Programs (*.exe)\x00*.exe\x00")
	n := len(u)
	if n < 3 || u[n-1] != 0 || u[n-2] != 0 || u[n-3] == 0 {
		t.Fatalf("bad ending %v", u[max(0, n-4):])
	}
	nul := 0
	for _, c := range u {
		if c == 0 {
			nul++
		}
	}
	if nul != 3 {
		t.Fatalf("want 3 NULs (separator + double end), got %d", nul)
	}
}
