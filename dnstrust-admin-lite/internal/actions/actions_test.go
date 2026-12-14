package actions

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newManager(t *testing.T) *Manager {
	t.Helper()
	return New(filepath.Join(t.TempDir(), "actions.json"))
}

// restart_unbound tidak boleh menutup aksi dengan pesan "selesai": user perlu
// tahu unbound benar-benar aktif.
func TestFinishRestartUnboundMessage(t *testing.T) {
	manager := newManager(t)
	manager.SetExecutor(func(id, action string, payload json.RawMessage) error { return nil })
	item, err := manager.Submit("restart_unbound", nil, "")
	if err != nil {
		t.Fatal(err)
	}
	var got Action
	for i := 0; i < 100; i++ {
		value, ok := manager.Get(item.ID)
		if ok && value.Status != "running" && value.Status != "queued" {
			got = value
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got.Status != "success" {
		t.Fatalf("status = %q, mau success", got.Status)
	}
	if got.Message != "Unbound aktif (running)" {
		t.Fatalf("message = %q", got.Message)
	}
	if got.Finished == "" {
		t.Fatal("finished harus terisi")
	}
}

func TestSetDetailPersists(t *testing.T) {
	manager := newManager(t)
	manager.SetExecutor(func(id, action string, payload json.RawMessage) error { return nil })
	item, _ := manager.Submit("restart_unbound", nil, "")
	manager.SetDetail(item.ID, "State: active · PID 405778")
	value, _ := manager.Get(item.ID)
	if value.Detail != "State: active · PID 405778" {
		t.Fatalf("detail = %q", value.Detail)
	}
	reloaded := New(manager.path)
	again, ok := reloaded.Get(item.ID)
	if !ok || again.Detail != "State: active · PID 405778" {
		t.Fatalf("detail tidak tersimpan: %#v", again)
	}
}

// Aksi restart_unbound ditandai "terputus" oleh load() karena dashboard ikut
// mati; hasil verifikasi setelah service hidup lagi harus bisa menimpanya.
func TestReconcileOverridesInterrupted(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "actions.json")
	seed := `[{"id":"a1","action":"restart_unbound","status":"error","message":"terputus: service dashboard direstart saat aksi berjalan"}]`
	if err := os.WriteFile(path, []byte(seed), 0o644); err != nil {
		t.Fatal(err)
	}
	manager := New(path)
	if !manager.Reconcile("a1", "Unbound aktif (running)", "State: active · PID 123") {
		t.Fatal("Reconcile harus menimpa status terputus")
	}
	item, ok := manager.Get("a1")
	if !ok || item.Status != "success" || item.Message != "Unbound aktif (running)" {
		t.Fatalf("hasil Reconcile salah: %#v", item)
	}
	// Aksi yang sudah final tidak boleh diubah diam-diam.
	if manager.ReconcileError("a1", "gagal", "") {
		t.Fatal("aksi sukses tidak boleh ditimpa menjadi gagal")
	}
}

func TestMarkError(t *testing.T) {
	manager := newManager(t)
	block := make(chan struct{})
	manager.SetExecutor(func(id, action string, payload json.RawMessage) error {
		<-block // tetap running sampai test selesai menandai
		return nil
	})
	item, _ := manager.Submit("restart_unbound", nil, "")
	if !manager.MarkSuccess(item.ID, "Unbound aktif (running)", "State: active") {
		t.Fatal("MarkSuccess harus menemukan aksi")
	}
	value, _ := manager.Get(item.ID)
	if value.Status != "success" || value.Message != "Unbound aktif (running)" || value.Detail != "State: active" {
		t.Fatalf("hasil MarkSuccess = %#v", value)
	}
	if !manager.MarkError(item.ID, "gagal", "state: failed") {
		t.Fatal("MarkError harus menemukan aksi")
	}
	value, _ = manager.Get(item.ID)
	if value.Status != "error" || value.Message != "gagal" {
		t.Fatalf("hasil MarkError = %#v", value)
	}
	if _, err := os.Stat(manager.path); err != nil {
		t.Fatalf("file aksi tidak tersimpan: %v", err)
	}
	// Lepaskan executor dan tunggu goroutine-nya selesai menulis sebelum TempDir
	// dibersihkan (kalau tidak, cleanup gagal karena file muncul belakangan).
	close(block)
	time.Sleep(100 * time.Millisecond)
}

// Activity log dibatasi maksimum 1 hari: entri lama hilang saat service start,
// dan tetap dipangkas saat daftar dibaca walau tidak ada aksi baru.
func TestPruneRetentionOneDay(t *testing.T) {
	path := filepath.Join(t.TempDir(), "actions.json")
	now := time.Now().UTC()
	seed := []Action{
		{ID: "lama-success", Action: "update_blacklist", Status: "success", Started: now.Add(-30 * time.Hour).Format(time.RFC3339)},
		{ID: "lama-error", Action: "restart_unbound", Status: "error", Started: now.Add(-25 * time.Hour).Format(time.RFC3339)},
		{ID: "lama-running", Action: "update_blacklist", Status: "running", Started: now.Add(-26 * time.Hour).Format(time.RFC3339)},
		{ID: "baru", Action: "apply_settings", Status: "success", Started: now.Add(-2 * time.Hour).Format(time.RFC3339)},
	}
	data, err := json.Marshal(seed)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o640); err != nil {
		t.Fatal(err)
	}

	manager := New(path)
	items := manager.List()
	ids := map[string]bool{}
	for _, item := range items {
		ids[item.ID] = true
	}
	if ids["lama-success"] || ids["lama-error"] {
		t.Fatalf("entri lebih dari 1 hari masih ada: %v", ids)
	}
	if !ids["baru"] {
		t.Fatalf("entri baru hilang: %v", ids)
	}
	// load() menandai aksi "running" sebagai terputus (error) sehingga entri tua
	// itu ikut dipangkas; yang penting tidak menggantung sebagai running.
	for _, item := range items {
		if item.Status == "running" {
			t.Fatalf("aksi lama masih berstatus running: %+v", item)
		}
	}

	// Jalur baca: entri tua yang disuntikkan setelah start harus hilang tanpa
	// menunggu aksi baru.
	manager.mu.Lock()
	manager.items = append(manager.items, Action{ID: "sisipan-lama", Action: "apply_settings",
		Status: "success", Started: now.Add(-27 * time.Hour).Format(time.RFC3339)})
	manager.mu.Unlock()
	for _, item := range manager.List() {
		if item.ID == "sisipan-lama" {
			t.Fatal("List() tidak memangkas entri lebih dari 1 hari")
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var persisted []Action
	if err := json.Unmarshal(raw, &persisted); err != nil {
		t.Fatal(err)
	}
	for _, item := range persisted {
		if item.ID == "sisipan-lama" {
			t.Fatal("file actions.json tidak dipangkas setelah List()")
		}
	}
}

// Perubahan settings dari dashboard dan event systemd harus muncul di satu
// Activity log yang sama, dengan retensi 24 jam.
func TestRecordAndSystemEventsMerged(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "actions.json")
	eventPath := filepath.Join(dir, "activity-events.jsonl")
	now := time.Now().UTC()
	lines := "" +
		`{"id":"ev1","origin":"system","action":"update_blacklist","status":"success","message":"CDB diperbarui: 12114633 domain","started":"` + now.Add(-10*time.Minute).Format(time.RFC3339) + `","finished":"` + now.Format(time.RFC3339) + `"}` + "\n" +
		`{"id":"ev2","origin":"system","action":"komdigi_sync","status":"success","message":"Komdigi serial 26121104 via ixfr","started":"` + now.Add(-30*time.Hour).Format(time.RFC3339) + `","finished":"` + now.Format(time.RFC3339) + `"}` + "\n"
	if err := os.WriteFile(eventPath, []byte(lines), 0o640); err != nil {
		t.Fatal(err)
	}

	manager := New(path)
	manager.Record("whitelist_change", "success", "Whitelist diperbarui", "nilai: [\"a.example\"]")

	items := manager.List()
	byID := map[string]Action{}
	for _, item := range items {
		byID[item.ID] = item
	}
	if _, ok := byID["ev1"]; !ok {
		t.Fatal("event systemd yang masih baru tidak muncul di Activity log")
	}
	if _, ok := byID["ev2"]; ok {
		t.Fatal("event lebih dari 24 jam masih muncul")
	}
	found := false
	for _, item := range items {
		if item.Action == "whitelist_change" && item.Origin == "dashboard" {
			found = true
		}
	}
	if !found {
		t.Fatal("perubahan settings dashboard tidak tercatat")
	}

	// Berkas event harus ikut dipangkas (tanpa ev2).
	raw, err := os.ReadFile(eventPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "ev2") {
		t.Fatalf("activity-events.jsonl tidak dipangkas:\n%s", raw)
	}
	if !strings.Contains(string(raw), "ev1") {
		t.Fatalf("event yang masih berlaku hilang dari berkas:\n%s", raw)
	}
}
