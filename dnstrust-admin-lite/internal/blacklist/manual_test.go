package blacklist

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"dnstrust-admin-lite/internal/config"
)

func manualFixture(t *testing.T) (*Manager, *config.Config) {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	fake := filepath.Join(bin, "systemctl")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))

	cfg := &config.Config{}
	cfg.WhitelistConfig = filepath.Join(dir, "whitelist.conf")
	cfg.ManualFile = filepath.Join(dir, "manual-blacklist.tsv")
	cfg.ManualStatus = filepath.Join(dir, "manual-blacklist.status")
	cfg.ManualPending = filepath.Join(dir, "manual.pending")
	cfg.ManualUnit = "unbound-blacklist-manual.service"
	cfg.TrustMetadataFile = filepath.Join(dir, "trust.metadata")
	cfg.TrustCountFile = filepath.Join(dir, "trust.count")
	cfg.TrustLastcheckFile = filepath.Join(dir, "trust.lastcheck")
	if err := os.WriteFile(cfg.WhitelistConfig, []byte("local-zone: \"google.com.\" whitelist\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.ManualFile, []byte(""), 0o640); err != nil {
		t.Fatal(err)
	}
	return New(cfg), cfg
}

func TestNormalizeURLToDomain(t *testing.T) {
	cases := map[string]string{
		"https://Situs-Judi.Example/promo?x=1":  "situs-judi.example",
		"http://user:pass@www.foo.co.id:8080/a": "www.foo.co.id",
		"*.bar.example":                         "bar.example",
		"bar.example.":                          "bar.example",
	}
	for input, expected := range cases {
		got, err := NormalizeURLToDomain(input)
		if err != nil || got != expected {
			t.Fatalf("%q -> %q, %v", input, got, err)
		}
	}
	for _, input := range []string{"http://1.2.3.4/x", "localhost", "ftp://x.example", "/path", "http://ユニコード.jp"} {
		if _, err := NormalizeURLToDomain(input); err == nil {
			t.Fatalf("harusnya ditolak: %q", input)
		}
	}
}

func TestAddDeleteManual(t *testing.T) {
	manager, cfg := manualFixture(t)
	result, err := manager.AddManualURLs("https://contoh-a.example/promo\nhttp://contoh-b.example:8080/x\ncontoh-a.example", "tes")
	if err != nil {
		t.Fatal(err)
	}
	// Input memuat contoh-a.example dua kali (URL + domain polos): duplikat
	// di dalam satu kiriman harus DIHITUNG, bukan didiamkan.
	if result.Added != 2 || result.Duplicates != 1 {
		t.Fatalf("result = %#v", result)
	}
	data, _ := os.ReadFile(cfg.ManualFile)
	text := string(data)
	if !strings.Contains(text, "contoh-a.example") || !strings.Contains(text, "contoh-b.example") {
		t.Fatalf("isi TSV: %q", text)
	}
	if _, err := os.Stat(cfg.ManualPending); err != nil {
		t.Fatal("marker pending tidak dibuat")
	}
	if err := manager.DeleteManual("contoh-a.example"); err != nil {
		t.Fatal(err)
	}
	data, _ = os.ReadFile(cfg.ManualFile)
	if strings.Contains(string(data), "contoh-a.example") {
		t.Fatal("entri gagal dihapus")
	}
	if err := manager.DeleteManual("tidak-ada.example"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("err = %v", err)
	}
}

func TestWhitelistConflict(t *testing.T) {
	manager, cfg := manualFixture(t)
	// exact match: sub.google.com TIDAK konflik dengan whitelist google.com
	if _, err := manager.AddManualURLs("https://sub.google.com/x", ""); err != nil {
		t.Fatalf("subdomain seharusnya tidak konflik (exact match), err=%v", err)
	}
	// tapi google.com persis konflik
	_, err := manager.AddManualURLs("https://google.com/x", "")
	var conflict *ConflictError
	if !errors.As(err, &conflict) {
		t.Fatalf("google.com seharusnya conflict, err=%v", err)
	}
	_ = cfg
}

func TestRejectedInput(t *testing.T) {
	manager, _ := manualFixture(t)
	result, err := manager.AddManualURLs("1.2.3.4\nlocalhost\nhttps://valid.example/x", "")
	if err != nil {
		t.Fatal(err)
	}
	if result.Added != 1 || len(result.Rejected) != 2 {
		t.Fatalf("result = %#v", result)
	}
}
