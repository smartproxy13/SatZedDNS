package web

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dnstrust-admin-lite/internal/auth"
	"dnstrust-admin-lite/internal/config"
)

// waitFinished menunggu goroutine executor selesai menulis actions.json supaya
// t.TempDir() bisa dibersihkan tanpa error "directory not empty".
func waitFinished(t *testing.T, server *Server, id string) {
	t.Helper()
	for i := 0; i < 200; i++ {
		if item, ok := server.actions.Get(id); ok && item.Status != "running" && item.Status != "queued" {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("aksi %s tidak selesai", id)
}

func newRestartServer(t *testing.T) (*Server, string) {
	t.Helper()
	// Jangan pakai t.TempDir(): goroutine executor bisa menulis actions.json
	// setelah test selesai dan membuat cleanup gagal ("directory not empty").
	dir, err := os.MkdirTemp("", "dnstrust-restart-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	hash, hashErr := auth.HashPassword("rahasia-sekali-12")
	if hashErr != nil {
		t.Fatal(hashErr)
	}
	cfg := &config.Config{
		SessionKey:   "0123456789abcdef0123456789abcdef",
		PasswordHash: hash,
		Version:      "0.12.0-lite",
		ActionsFile:  filepath.Join(dir, "actions.json"),
	}
	server, err := New(cfg, filepath.Join(dir, "config.json"), os.DirFS("../../web/static"))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return server, dir
}

// Aksi restart yang terputus karena dashboard ikut restart harus diverifikasi
// dari state unbound, bukan dicap error.
func TestRecoverRestartActionActive(t *testing.T) {
	server, dir := newRestartServer(t)
	block := make(chan struct{})
	server.actions.SetExecutor(func(id, action string, payload json.RawMessage) error {
		<-block
		return nil
	})
	item, err := server.actions.Submit("restart_unbound", nil, "")
	if err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(dir, ".restart-pending.json")
	data, _ := json.Marshal(restartMarker{ActionID: item.ID, At: "2026-12-09T08:00:00Z"})
	if err := os.WriteFile(marker, data, 0o640); err != nil {
		t.Fatal(err)
	}
	server.serviceState = func() (string, string) { return "active", "405778" }

	server.recoverRestartAction()

	recovered, _ := server.actions.Get(item.ID)
	if recovered.Status != "success" {
		t.Fatalf("status = %q, mau success", recovered.Status)
	}
	if recovered.Message != "Unbound aktif (running)" {
		t.Fatalf("message = %q", recovered.Message)
	}
	if !strings.Contains(recovered.Detail, "405778") || !strings.Contains(recovered.Detail, "active") {
		t.Fatalf("detail = %q", recovered.Detail)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatal("marker harus dihapus setelah recovery")
	}
	close(block)
	waitFinished(t, server, item.ID)
}

func TestRecoverRestartActionInactive(t *testing.T) {
	server, dir := newRestartServer(t)
	block := make(chan struct{})
	server.actions.SetExecutor(func(id, action string, payload json.RawMessage) error {
		<-block
		return nil
	})
	item, _ := server.actions.Submit("restart_unbound", nil, "")
	marker := filepath.Join(dir, ".restart-pending.json")
	data, _ := json.Marshal(restartMarker{ActionID: item.ID, At: "2026-12-09T08:00:00Z"})
	_ = os.WriteFile(marker, data, 0o640)
	server.serviceState = func() (string, string) { return "failed", "" }

	server.recoverRestartAction()

	recovered, _ := server.actions.Get(item.ID)
	if recovered.Status != "error" {
		t.Fatalf("status = %q, mau error", recovered.Status)
	}
	if !strings.Contains(recovered.Message, "state: failed") {
		t.Fatalf("message = %q", recovered.Message)
	}
	if !strings.Contains(recovered.Detail, "journalctl") {
		t.Fatalf("detail harus memberi petunjuk journalctl: %q", recovered.Detail)
	}
	close(block)
	waitFinished(t, server, item.ID)
}

func TestRecoverRestartActionWithoutMarker(t *testing.T) {
	server, _ := newRestartServer(t)
	server.serviceState = func() (string, string) { return "active", "1" }
	server.recoverRestartAction() // tidak boleh panik tanpa marker
}

func TestWaitUnboundActiveReturnsState(t *testing.T) {
	server, _ := newRestartServer(t)
	states := []string{"activating", "activating", "active"}
	index := 0
	server.serviceState = func() (string, string) {
		state := states[index]
		if index < len(states)-1 {
			index++
		}
		return state, "1234"
	}
	active, state, pid := server.waitUnboundActive(2 * 1e9)
	if !active || state != "active" || pid != "1234" {
		t.Fatalf("active=%v state=%q pid=%q", active, state, pid)
	}
}

func TestActionStatusLabelsInUI(t *testing.T) {
	// Pastikan app.js memuat label status eksplisit untuk Activity log.
	raw, err := os.ReadFile("../../web/static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	script := string(raw)
	for _, want := range []string{"actionStatusText", "Sukses", "Gagal", "Berjalan", "activity-status"} {
		if !strings.Contains(script, want) {
			t.Fatalf("app.js tidak memuat %q", want)
		}
	}
}

// POST tanpa body (apply/dedupe/logout) tetap harus mengirim X-CSRF-Token,
// kalau tidak server membalas 403.
func TestAPISendsCSRFForBodylessPost(t *testing.T) {
	for _, name := range []string{"app.js", "lite.js"} {
		raw, err := os.ReadFile(filepath.Join("../../web/static", name))
		if err != nil {
			t.Fatal(err)
		}
		script := string(raw)
		if !strings.Contains(script, "method !== 'GET'") || !strings.Contains(script, "headers['X-CSRF-Token'] = csrf") {
			t.Fatalf("%s: CSRF harus dikirim untuk semua method non-GET", name)
		}
	}
}
