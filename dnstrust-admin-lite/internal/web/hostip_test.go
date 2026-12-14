package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSubnetOf(t *testing.T) {
	cases := map[string]string{
		"203.0.113.13":    "203.0.113.0/24",
		"10.1.2.3":        "10.1.2.0/24",
		"2001:df4:cc0::1": "2001:df4:cc0::/64",
		"":                "",
		"bukan-ip":        "",
	}
	for input, want := range cases {
		if got := subnetOf(input); got != want {
			t.Errorf("subnetOf(%q)=%q, mau %q", input, got, want)
		}
	}
}

func TestACLCovers(t *testing.T) {
	acl := []string{"10.0.0.0/8", "203.0.113.0/24", "::1/128"}
	if !aclCovers(acl, "203.0.113.99") {
		t.Fatal("IP dalam subnet ACL harus terdeteksi covered")
	}
	if aclCovers(acl, "103.10.10.10") {
		t.Fatal("IP di luar ACL tidak boleh dianggap covered")
	}
}

func TestCertSANsAlwaysIncludeLoopback(t *testing.T) {
	sans := certSANs([]string{"203.0.113.5", "203.0.113.13", "127.0.0.1"})
	joined := strings.Join(sans, ",")
	for _, want := range []string{"DNS:localhost", "IP:127.0.0.1", "IP:::1", "IP:203.0.113.5", "IP:203.0.113.13"} {
		if !strings.Contains(joined, want) {
			t.Errorf("SAN tidak memuat %s: %v", want, sans)
		}
	}
	count := 0
	for _, item := range sans {
		if item == "IP:127.0.0.1" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("IP:127.0.0.1 muncul %d kali, mau 1", count)
	}
}

func newHostIPServer(t *testing.T) *Server {
	t.Helper()
	server := newLoginServer(t)
	dir := t.TempDir()
	server.cfg.TLSCertFile = filepath.Join(dir, "server.crt")
	server.cfg.TLSKeyFile = filepath.Join(dir, "server.key")
	return server
}

func TestHostIPHandlerRejectsInvalid(t *testing.T) {
	server := newHostIPServer(t)
	for _, body := range []string{`{"ip":"1.2.3.4;reboot"}`, `{"ip":"127.0.0.1"}`} {
		req := httptest.NewRequest(http.MethodPost, "/api/host-ip", strings.NewReader(body))
		rec := httptest.NewRecorder()
		server.handleHostIP(rec, req)
		if rec.Code != http.StatusUnprocessableEntity {
			t.Errorf("body %s -> %d, mau 422", body, rec.Code)
		}
	}
}

func TestHostIPHandlerGeneratesCert(t *testing.T) {
	server := newHostIPServer(t)
	req := httptest.NewRequest(http.MethodPost, "/api/host-ip", strings.NewReader(`{"ip":"203.0.113.77","add_acl":false}`))
	rec := httptest.NewRecorder()
	server.handleHostIP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}

	var response struct {
		HostIP         string   `json:"host_ip"`
		CertSAN        []string `json:"cert_san"`
		RebootRequired bool     `json:"reboot_required"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.HostIP != "203.0.113.77" || !response.RebootRequired {
		t.Fatalf("respons tidak sesuai: %+v", response)
	}
	if server.cfg.HostIP != "203.0.113.77" {
		t.Fatalf("host_ip tidak tersimpan di config: %q", server.cfg.HostIP)
	}

	// Sertifikat harus benar-benar dibuat dan memuat IP tujuan di SAN.
	sans := readCertSAN(server.cfg.TLSCertFile)
	joined := strings.Join(sans, ",")
	if !strings.Contains(joined, "203.0.113.77") {
		t.Fatalf("SAN sertifikat tidak memuat IP baru: %v", sans)
	}
	if info, err := os.Stat(server.cfg.TLSKeyFile); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("file key tidak 0600: %v %v", err, info)
	}

	// GET harus melaporkan IP tujuan belum aktif (menunggu reboot).
	get := httptest.NewRequest(http.MethodGet, "/api/host-ip", nil)
	getRec := httptest.NewRecorder()
	server.handleHostIP(getRec, get)
	var view struct {
		PendingIP bool     `json:"pending_ip"`
		CertSAN   []string `json:"cert_san"`
	}
	if err := json.Unmarshal(getRec.Body.Bytes(), &view); err != nil {
		t.Fatal(err)
	}
	if !view.PendingIP {
		t.Fatal("IP 203.0.113.77 seharusnya dianggap pending (belum ada di host)")
	}
}
