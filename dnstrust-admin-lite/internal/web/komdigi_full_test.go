package web

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"dnstrust-admin-lite/internal/actions"
	"dnstrust-admin-lite/internal/config"
)

func newFullTestServer(t *testing.T) *Server {
	t.Helper()
	cfg := &config.Config{
		KomdigiFullService: "dnstrust-komdigi-full.service",
		ActionsFile:        filepath.Join(t.TempDir(), "actions.json"),
	}
	server := &Server{cfg: cfg}
	server.actions = actions.New(cfg.ActionsFile)
	return server
}

func TestKomdigiFullAXFRQueuesUnit(t *testing.T) {
	server := newFullTestServer(t)
	var calls [][]string
	original := komdigiSystemctl
	komdigiSystemctl = func(args ...string) ([]byte, error) {
		calls = append(calls, append([]string(nil), args...))
		if args[0] == "is-active" {
			return []byte("inactive\n"), errors.New("exit status 3")
		}
		return []byte(""), nil
	}
	defer func() { komdigiSystemctl = original }()

	req := httptest.NewRequest(http.MethodPost, "/api/komdigi/full-axfr", nil)
	rec := httptest.NewRecorder()
	server.handleKomdigiFullAXFR(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["queued"] != true || body["running"] != true {
		t.Fatalf("body = %v", body)
	}
	last := calls[len(calls)-1]
	if last[0] != "start" || len(last) < 3 || last[1] != "--no-block" || last[2] != "dnstrust-komdigi-full.service" {
		t.Fatalf("systemctl calls = %v", calls)
	}
	found := false
	for _, item := range server.actions.List() {
		if item.Action == "komdigi_full_sync" {
			found = true
		}
	}
	if !found {
		t.Fatalf("activity log tidak mencatat komdigi_full_sync")
	}
}

func TestKomdigiFullAXFRAlreadyRunning(t *testing.T) {
	server := newFullTestServer(t)
	var calls [][]string
	original := komdigiSystemctl
	komdigiSystemctl = func(args ...string) ([]byte, error) {
		calls = append(calls, append([]string(nil), args...))
		return []byte("active\n"), nil
	}
	defer func() { komdigiSystemctl = original }()

	req := httptest.NewRequest(http.MethodPost, "/api/komdigi/full-axfr", nil)
	rec := httptest.NewRecorder()
	server.handleKomdigiFullAXFR(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	var body map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if body["queued"] != false || body["running"] != true {
		t.Fatalf("body = %v", body)
	}
	for _, call := range calls {
		if call[0] == "start" {
			t.Fatalf("unit already active must not be started again: %v", calls)
		}
	}
}

func TestKomdigiFullAXFRResetsFailedUnit(t *testing.T) {
	server := newFullTestServer(t)
	var calls [][]string
	original := komdigiSystemctl
	komdigiSystemctl = func(args ...string) ([]byte, error) {
		calls = append(calls, append([]string(nil), args...))
		if args[0] == "is-active" {
			return []byte("failed\n"), errors.New("exit status 3")
		}
		return []byte(""), nil
	}
	defer func() { komdigiSystemctl = original }()

	req := httptest.NewRequest(http.MethodPost, "/api/komdigi/full-axfr", nil)
	rec := httptest.NewRecorder()
	server.handleKomdigiFullAXFR(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	sawReset := false
	for _, call := range calls {
		if call[0] == "reset-failed" {
			sawReset = true
		}
	}
	if !sawReset {
		t.Fatalf("unit status failed harus di-reset sebelum start: %v", calls)
	}
}

func TestKomdigiFullAXFRStartFailure(t *testing.T) {
	server := newFullTestServer(t)
	original := komdigiSystemctl
	komdigiSystemctl = func(args ...string) ([]byte, error) {
		if args[0] == "is-active" {
			return []byte("inactive\n"), errors.New("exit status 3")
		}
		return []byte("permission denied\n"), errors.New("exit status 1")
	}
	defer func() { komdigiSystemctl = original }()

	req := httptest.NewRequest(http.MethodPost, "/api/komdigi/full-axfr", nil)
	rec := httptest.NewRecorder()
	server.handleKomdigiFullAXFR(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "permission denied") {
		t.Fatalf("body = %s", rec.Body.String())
	}
}

func TestKomdigiFullAXFRMethodNotAllowed(t *testing.T) {
	server := newFullTestServer(t)
	req := httptest.NewRequest(http.MethodGet, "/api/komdigi/full-axfr", nil)
	rec := httptest.NewRecorder()
	server.handleKomdigiFullAXFR(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d", rec.Code)
	}
}
