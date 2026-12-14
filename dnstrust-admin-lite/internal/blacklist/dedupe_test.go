package blacklist

import (
	"os"
	"strings"
	"testing"
)

// Duplikat di dalam satu kiriman harus dilaporkan, bukan dibuang diam-diam.
func TestAddManualReportsInputDuplicates(t *testing.T) {
	manager, _ := manualFixture(t)
	result, err := manager.AddManualURLs("promo.example\nhttps://promo.example/x\nlain.example", "")
	if err != nil {
		t.Fatal(err)
	}
	if result.Added != 2 {
		t.Fatalf("added = %d, mau 2", result.Added)
	}
	if result.Duplicates != 1 {
		t.Fatalf("duplicates = %d, mau 1", result.Duplicates)
	}
}

// Entri lama yang ditulis dengan huruf besar / trailing dot tetap terdeteksi.
func TestAddManualDetectsUnnormalizedExisting(t *testing.T) {
	manager, cfg := manualFixture(t)
	if err := os.WriteFile(cfg.ManualFile, []byte("Promo.Example.\t2026-12-09T00:00:00Z\tlama\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	result, err := manager.AddManualURLs("https://promo.example/baru", "")
	if err != nil {
		t.Fatal(err)
	}
	if result.Added != 0 || result.Duplicates != 1 {
		t.Fatalf("result = %#v", result)
	}
}

func TestCheckManualURLsDryRun(t *testing.T) {
	manager, cfg := manualFixture(t)
	if err := os.WriteFile(cfg.ManualFile, []byte("sudah-ada.example\t2026-12-09T00:00:00Z\tx\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	result, err := manager.CheckManualURLs("baru.example\nsudah-ada.example\nbaru.example\nlocalhost\nhttps://sub.google.com/x")
	if err != nil {
		t.Fatal(err)
	}
	// exact match: sub.google.com TIDAK konflik dengan whitelist google.com,
	// jadi accepted berisi baru.example DAN sub.google.com.
	if len(result.Accepted) != 2 || result.Accepted[0] != "baru.example" || result.Accepted[1] != "sub.google.com" {
		t.Fatalf("accepted = %#v", result.Accepted)
	}
	if len(result.DuplicatesInInput) != 1 || result.DuplicatesInInput[0] != "baru.example" {
		t.Fatalf("duplicates_in_input = %#v", result.DuplicatesInInput)
	}
	if len(result.DuplicatesExisting) != 1 || result.DuplicatesExisting[0] != "sudah-ada.example" {
		t.Fatalf("duplicates_existing = %#v", result.DuplicatesExisting)
	}
	if len(result.Conflicts) != 0 {
		t.Fatalf("conflicts = %#v", result.Conflicts)
	}
	if len(result.Rejected) != 1 || result.Rejected[0].Input != "localhost" {
		t.Fatalf("rejected = %#v", result.Rejected)
	}
	data, _ := os.ReadFile(cfg.ManualFile)
	if strings.Contains(string(data), "baru.example") {
		t.Fatal("check tidak boleh menulis apa pun")
	}
}

func TestDedupeManual(t *testing.T) {
	manager, cfg := manualFixture(t)
	content := "b.example\t2026-12-09T00:00:00Z\tcatatan b\n" +
		"a.example.\t2026-12-09T00:00:00Z\tcatatan a\n" +
		"B.Example\t2026-12-09T00:00:00Z\tkembar b\n" +
		"a.example\t2026-12-09T00:00:00Z\tkembar a\n"
	if err := os.WriteFile(cfg.ManualFile, []byte(content), 0o640); err != nil {
		t.Fatal(err)
	}
	state, err := manager.ManualState()
	if err != nil {
		t.Fatal(err)
	}
	if state.Duplicates != 2 {
		t.Fatalf("state.duplicates = %d, mau 2", state.Duplicates)
	}
	result, err := manager.DedupeManual()
	if err != nil {
		t.Fatal(err)
	}
	if result.Before != 4 || result.After != 2 || result.Removed != 2 || !result.Changed {
		t.Fatalf("result = %#v", result)
	}
	data, _ := os.ReadFile(cfg.ManualFile)
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 2 {
		t.Fatalf("file harus 2 baris, dapat %d: %q", len(lines), string(data))
	}
	if !strings.HasPrefix(lines[0], "a.example\t") || !strings.HasPrefix(lines[1], "b.example\t") {
		t.Fatalf("domain belum ternormalisasi/terurut: %q", lines)
	}
	if !strings.Contains(lines[0], "catatan a") {
		t.Fatalf("catatan entri pertama harus dipertahankan: %q", lines[0])
	}
	if _, err := os.Stat(cfg.ManualPending); err != nil {
		t.Fatal("pembersihan harus memicu apply")
	}
	// Pembersihan kedua tidak boleh mengubah apa pun.
	again, err := manager.DedupeManual()
	if err != nil {
		t.Fatal(err)
	}
	if again.Changed || again.Removed != 0 {
		t.Fatalf("dedupe kedua harus no-op: %#v", again)
	}
}

func TestCountManualDuplicates(t *testing.T) {
	entries := []ManualEntry{{Domain: "a.example"}, {Domain: "A.Example."}, {Domain: "b.example"}, {Domain: "a.example"}}
	if got := CountManualDuplicates(entries); got != 2 {
		t.Fatalf("CountManualDuplicates = %d, mau 2", got)
	}
	if got := CountManualDuplicates(nil); got != 0 {
		t.Fatalf("CountManualDuplicates(nil) = %d", got)
	}
}
