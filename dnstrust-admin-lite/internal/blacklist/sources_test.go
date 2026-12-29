package blacklist

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"dnstrust-admin-lite/internal/config"
)

// Sumber bawaan produksi memakai prefiks urutan (10-komdigi.conf). Sebelum
// perbaikan, WriteSource/DeleteSource menebak name+".conf" sehingga Edit dan
// Hapus sumber bawaan selalu gagal ("nama sumber sudah dipakai oleh 10-...".
func sourcesFixture(t *testing.T) (*Manager, *config.Config) {
	t.Helper()
	dir := t.TempDir()
	cfg := &config.Config{}
	cfg.SourcesDir = filepath.Join(dir, "sources")
	if err := os.MkdirAll(cfg.SourcesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeSourceFile(t, cfg.SourcesDir, "10-komdigi.conf", "komdigi", "https://example.com/komdigi.txt")
	return New(cfg), cfg
}

func writeSourceFile(t *testing.T, dir, file, name, url string) {
	t.Helper()
	content := "SOURCE_NAME=" + name + "\nSOURCE_URL=" + url + "\nSOURCE_FORMAT=domains\nSOURCE_ENABLED=1\n"
	if err := os.WriteFile(filepath.Join(dir, file), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// URL sumber tidak boleh menunjuk ke host internal (SSRF): loopback, privat,
// link-local, atau localhost.
func TestValidateSourceURLBlocksInternalHosts(t *testing.T) {
	blocked := []string{
		"http://127.0.0.1:5000/api/v1/health",
		"http://localhost/x.txt",
		"http://169.254.169.254/latest/meta-data/",
		"http://10.0.0.5/x.txt",
		"http://192.168.1.1/x.txt",
		"http://[::1]/x.txt",
		"file:///etc/passwd",
		"ftp://example.com/x.txt",
	}
	for _, raw := range blocked {
		if err := validateSourceURL(raw); err == nil {
			t.Fatalf("URL %q seharusnya ditolak", raw)
		}
	}
	if err := validateSourceURL("https://example.com/list.txt"); err != nil {
		t.Fatalf("URL publik ditolak: %v", err)
	}
}

// Pin SHA-256 dipertahankan saat edit dashboard dengan URL sama, dan dilepas
// saat URL berubah supaya sumber tidak selamanya degraded.
func TestWriteSourcePreservesSHA256OnlyForSameURL(t *testing.T) {
	manager, cfg := sourcesFixture(t)
	dir := cfg.SourcesDir
	writeSourceFile(t, dir, "10-komdigi.conf", "komdigi", "https://example.com/komdigi.txt")
	path := filepath.Join(dir, "10-komdigi.conf")
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	hash := strings.Repeat("a", 64)
	if err := os.WriteFile(path, append(content, []byte("SOURCE_SHA256="+hash+"\n")...), 0o644); err != nil {
		t.Fatal(err)
	}
	// Edit tanpa sha256, URL sama -> pin dipertahankan.
	if err := manager.WriteSource(Source{Name: "komdigi", URL: "https://example.com/komdigi.txt", Format: "domains", Enabled: true}, true); err != nil {
		t.Fatal(err)
	}
	updated, _ := os.ReadFile(path)
	if !strings.Contains(string(updated), "SOURCE_SHA256="+hash) {
		t.Fatalf("pin sha256 hilang padahal URL sama:\n%s", updated)
	}
	// URL berubah -> pin lama dilepas.
	if err := manager.WriteSource(Source{Name: "komdigi", URL: "https://example.com/komdigi-v2.txt", Format: "domains", Enabled: true}, true); err != nil {
		t.Fatal(err)
	}
	updated, _ = os.ReadFile(path)
	if strings.Contains(string(updated), "SOURCE_SHA256=") {
		t.Fatalf("pin sha256 lama masih tertulis padahal URL berubah:\n%s", updated)
	}
	// sha256 tidak valid ditolak.
	if err := manager.WriteSource(Source{Name: "komdigi", URL: "https://example.com/komdigi-v2.txt", Format: "domains", Enabled: true, SHA256: "zz"}, true); err == nil {
		t.Fatal("sha256 tidak valid seharusnya ditolak")
	}
}

func TestWriteSourceEditsPrefixedFile(t *testing.T) {
	manager, cfg := sourcesFixture(t)

	src := Source{Name: "komdigi", URL: "https://example.com/komdigi-v2.txt", Format: "domains", Enabled: true}
	if err := manager.WriteSource(src, true); err != nil {
		t.Fatalf("edit sumber dengan file berprefiks harus berhasil: %v", err)
	}
	if _, err := os.Stat(filepath.Join(cfg.SourcesDir, "komdigi.conf")); err == nil {
		t.Fatal("tidak boleh membuat file duplikat komdigi.conf")
	}
	data, err := os.ReadFile(filepath.Join(cfg.SourcesDir, "10-komdigi.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "komdigi-v2.txt") {
		t.Fatalf("URL baru tidak tertulis ke file berprefiks:\n%s", data)
	}
}

func TestWriteSourceCreateRejectsDuplicateName(t *testing.T) {
	manager, _ := sourcesFixture(t)
	src := Source{Name: "komdigi", URL: "https://example.com/lain.txt", Format: "domains", Enabled: true}
	if err := manager.WriteSource(src, false); err == nil {
		t.Fatal("create dengan nama yang sudah dipakai harus ditolak")
	}
}

func TestDeleteSourceResolvesPrefixedFile(t *testing.T) {
	manager, cfg := sourcesFixture(t)
	if err := manager.DeleteSource("komdigi"); err != nil {
		t.Fatalf("hapus sumber berprefiks gagal: %v", err)
	}
	if _, err := os.Stat(filepath.Join(cfg.SourcesDir, "10-komdigi.conf")); err == nil {
		t.Fatal("file sumber masih ada setelah dihapus")
	}
	if err := manager.DeleteSource("komdigi"); err == nil {
		t.Fatal("hapus kedua harus mengembalikan ErrNotExist")
	}
}

// Sumber AXFR tidak punya URL HTTP: API tidak boleh menampilkannya, dan sumber
// itu tidak boleh diubah/dihapus dari daftar sumber (dikelola komdigi-sync).
func TestSourceAXFRHidesURLAndIsReadOnly(t *testing.T) {
	manager, cfg := sourcesFixture(t)
	axfr := "SOURCE_NAME=komdigi\nSOURCE_URL=https://trustpositif.komdigi.go.id/assets/db/domains_isp\n" +
		"SOURCE_FORMAT=domains\nSOURCE_ENABLED=1\nSOURCE_KIND=axfr\n"
	if err := os.WriteFile(filepath.Join(cfg.SourcesDir, "10-komdigi.conf"), []byte(axfr), 0o644); err != nil {
		t.Fatal(err)
	}
	sources, err := manager.Sources()
	if err != nil {
		t.Fatal(err)
	}
	if len(sources) != 1 {
		t.Fatalf("jumlah sumber = %d", len(sources))
	}
	if sources[0].Kind != "axfr" {
		t.Fatalf("kind = %q, mau axfr", sources[0].Kind)
	}
	if sources[0].URL != "" {
		t.Fatalf("URL sumber axfr harus kosong di API, dapat %q", sources[0].URL)
	}
	if err := manager.WriteSource(Source{Name: "komdigi", URL: "https://example.com/x.txt", Format: "domains", Enabled: true}, true); err == nil {
		t.Fatal("mengubah sumber axfr harus ditolak")
	}
	if err := manager.DeleteSource("komdigi"); err == nil {
		t.Fatal("menghapus sumber axfr harus ditolak")
	}
}
