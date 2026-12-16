package web

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"dnstrust-admin-lite/internal/config"
)

// TestRTBHProxy memastikan /api/rtbh/* diteruskan ke API v1 dengan token dari
// EnvironmentFile, dan body JSON dikembalikan apa adanya.
func TestRTBHProxy(t *testing.T) {
	var gotToken, gotPath, gotMethod string
	var gotBody string
	apiServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotToken = r.Header.Get("X-RTBH-Token")
		gotPath = r.URL.Path + "?" + r.URL.RawQuery
		gotMethod = r.Method
		if r.Body != nil {
			raw, _ := io.ReadAll(r.Body)
			gotBody = string(raw)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"inserted":3}`))
	}))
	defer apiServer.Close()

	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "rtbh-app")
	if err := os.WriteFile(tokenFile, []byte("RTBH_API_TOKEN=\"rahasia\"\nRTBH_HEADLESS=1\n"), 0o600); err != nil {
		t.Fatalf("tulis token: %v", err)
	}

	cfg := &config.Config{
		Listen:        "127.0.0.1:0",
		PasswordHash:  "x",
		SessionKey:    "y",
		ActionsFile:   filepath.Join(dir, "actions.json"),
		MetricsFile:   filepath.Join(dir, "metrics.json"),
		RTBHEnabled:   true,
		RTBHAPIURL:    apiServer.URL,
		RTBHTokenFile: tokenFile,
	}
	server, err := New(cfg, filepath.Join(dir, "config.json"), os.DirFS("../../web/static"))
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/rtbh/blacklist/add?x=1", strings.NewReader(`{"prefixes":"203.0.113.10"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	server.handleRTBH(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body.String())
	}
	if gotToken != "rahasia" {
		t.Fatalf("token tidak diteruskan dengan benar: %q", gotToken)
	}
	if gotPath != "/api/v1/blacklist/add?x=1" {
		t.Fatalf("path salah: %q", gotPath)
	}
	if gotMethod != http.MethodPost {
		t.Fatalf("method salah: %q", gotMethod)
	}
	if !strings.Contains(gotBody, "203.0.113.10") {
		t.Fatalf("body tidak diteruskan: %q", gotBody)
	}
	if !strings.Contains(rec.Body.String(), `"inserted":3`) {
		t.Fatalf("body balasan tidak diteruskan: %s", rec.Body.String())
	}
}

// TestRTBHDisabled memastikan integrasi yang belum diaktifkan ditolak jelas.
func TestRTBHDisabled(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{
		Listen: "127.0.0.1:0", PasswordHash: "x", SessionKey: "y",
		ActionsFile: filepath.Join(dir, "actions.json"),
		RTBHAPIURL:  "http://127.0.0.1:1", RTBHTokenFile: filepath.Join(dir, "nope"),
	}
	server, err := New(cfg, filepath.Join(dir, "config.json"), os.DirFS("../../web/static"))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	rec := httptest.NewRecorder()
	server.handleRTBH(rec, httptest.NewRequest(http.MethodGet, "/api/rtbh/health", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, ingin 503", rec.Code)
	}
}

func TestReadEnvValue(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "env")
	body := "A=1\nRTBH_API_TOKEN='abc123'\nRTBH_API_TOKEN_DUP=x\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("tulis: %v", err)
	}
	if got := readEnvValue(path, "RTBH_API_TOKEN"); got != "abc123" {
		t.Fatalf("readEnvValue = %q", got)
	}
	if got := readEnvValue(filepath.Join(dir, "missing"), "RTBH_API_TOKEN"); got != "" {
		t.Fatalf("berkas hilang harus kosong, dapat %q", got)
	}
}
