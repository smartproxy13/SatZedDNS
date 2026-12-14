package web

import "testing"

// Detail aksi flush cache memakai angka dari stats_noreset, jadi parser harus
// tahan terhadap key lain dan baris kosong.
func TestParseCacheCounts(t *testing.T) {
	stats := `thread0.num.queries=1
msg.cache.count=33445
rrset.cache.count=120332
total.num.queries=99
msg.cache.count.bogus=7
`
	got := parseCacheCounts(stats)
	if got.msg != 33445 || got.rrset != 120332 {
		t.Fatalf("parse salah: %+v", got)
	}
	if empty := parseCacheCounts(""); empty.msg != 0 || empty.rrset != 0 {
		t.Fatalf("stats kosong harus 0: %+v", empty)
	}
}
