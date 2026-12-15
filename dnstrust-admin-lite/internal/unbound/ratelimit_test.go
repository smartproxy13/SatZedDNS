package unbound

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestRateLimitValidate(t *testing.T) {
	bad := Settings{UpdateIntervalMinutes: 60, RateLimit: RateLimit{Enabled: true}}
	if err := bad.Validate(); err == nil {
		t.Fatal("enabled tanpa batas harus ditolak")
	}
	ok := Settings{UpdateIntervalMinutes: 60, RateLimit: RateLimit{Enabled: true, IPRPS: 5000, IPFactor: 10, DomainRPS: 2000, DomainFactor: 10}}
	if err := ok.Validate(); err != nil {
		t.Fatalf("valid: %v", err)
	}
	if err := (RateLimit{IPRPS: 200000, IPFactor: 10, DomainFactor: 10}).validate(); err == nil {
		t.Fatal("ip_rps di luar batas harus ditolak")
	}
	if err := (RateLimit{IPRPS: 10, IPFactor: 500, DomainFactor: 10}).validate(); err == nil {
		t.Fatal("factor > 100 harus ditolak")
	}
	// Factor 0 = "belum diisi" (default 10) supaya Settings tanpa rate limit valid.
	if err := (RateLimit{IPRPS: 10}).validate(); err != nil {
		t.Fatalf("factor 0 harus dianggap default: %v", err)
	}
}

// Default sizing = maksimum 5.000 pelanggan: ip 1000/s, domain 2000/s.
// Angka ini yang dipakai form dan berkas seed; jangan diubah tanpa mengukur
// ulang beban (lihat komentar di ratelimit.go).
func TestRateLimitDefaultSizing(t *testing.T) {
	def := defaultRateLimit()
	if def.IPRPS != 1000 || def.DomainRPS != 2000 || def.IPFactor != 10 || def.DomainFactor != 10 {
		t.Fatalf("default sizing salah: %+v", def)
	}
	if def.Enabled {
		t.Fatal("default harus nonaktif")
	}
}

func TestRateLimitWriteRead(t *testing.T) {
	m, dir := fixture(t)
	path := filepath.Join(dir, "ratelimit.conf")

	on := RateLimit{Enabled: true, IPRPS: 5000, IPFactor: 10, IPBackoff: false, DomainRPS: 2000, DomainFactor: 10}
	if err := m.writeRateLimit(on); err != nil {
		t.Fatalf("tulis aktif: %v", err)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ip-ratelimit: 5000", "ip-ratelimit-factor: 10", "ip-ratelimit-backoff: no", "ratelimit: 2000", "ratelimit-factor: 10"} {
		if !strings.Contains(string(content), want) {
			t.Fatalf("berkas tidak memuat %q:\n%s", want, content)
		}
	}
	got := m.rateLimitFromFile()
	if !got.Enabled || got.IPRPS != 5000 || got.DomainRPS != 2000 || got.IPFactor != 10 || got.DomainFactor != 10 {
		t.Fatalf("baca balik salah: %+v", got)
	}

	off := on
	off.Enabled = false
	if err := m.writeRateLimit(off); err != nil {
		t.Fatalf("tulis nonaktif: %v", err)
	}
	content, _ = os.ReadFile(path)
	if !strings.Contains(string(content), "ip-ratelimit: 0") || !strings.Contains(string(content), "ratelimit: 0") {
		t.Fatalf("nonaktif harus menulis 0:\n%s", content)
	}
	got = m.rateLimitFromFile()
	if got.Enabled {
		t.Fatal("harus terbaca nonaktif")
	}
	if got.IPRPS != 5000 || got.DomainRPS != 2000 {
		t.Fatalf("angka tersimpan harus bertahan saat nonaktif: %+v", got)
	}

	// Isi sama -> tidak menulis ulang (tidak ada backup baru).
	backups := func() int {
		matches, _ := filepath.Glob(path + ".bak-*")
		return len(matches)
	}
	before := backups()
	if err := m.writeRateLimit(off); err != nil {
		t.Fatal(err)
	}
	if backups() != before {
		t.Fatal("penulisan tanpa perubahan tidak boleh membuat backup")
	}
}

// Include harus masuk SEKALI ke dalam blok server:, bukan ke bagian klausa.
func TestEnsureIncludesIdempotent(t *testing.T) {
	m, _ := fixture(t)
	for i := 0; i < 2; i++ {
		if err := m.EnsureIncludes(); err != nil {
			t.Fatalf("EnsureIncludes: %v", err)
		}
	}
	content := readOrEmpty(m.Cfg.UnboundConfig)
	want := `include: "` + m.Cfg.RateLimitConfig + `"`
	if strings.Count(content, want) != 1 {
		t.Fatalf("include muncul %d kali, mau 1:\n%s", strings.Count(content, want), content)
	}
	lines := strings.Split(content, "\n")
	serverLine, includeLine := -1, -1
	for i, line := range lines {
		if strings.TrimSpace(line) == "server:" {
			serverLine = i
		}
		if strings.Contains(line, want) {
			includeLine = i
		}
	}
	if serverLine < 0 || includeLine < serverLine {
		t.Fatalf("include tidak berada di dalam blok server: (server=%d include=%d)", serverLine, includeLine)
	}
	// Prefix indentasi menandakan berada di dalam blok, bukan level atas.
	if !strings.HasPrefix(lines[includeLine], "    ") {
		t.Fatalf("include tidak ter-indentasi: %q", lines[includeLine])
	}
}

// Apply harus ikut menulis ratelimit.conf dan mereload; kalau checkconf gagal,
// berkas lama dikembalikan.
func TestApplyWritesRateLimitAndRollsBack(t *testing.T) {
	m, dir := fixture(t)
	path := filepath.Join(dir, "ratelimit.conf")
	original := "# Managed by DNS Trust Admin Lite.\nip-ratelimit: 0\nratelimit: 0\n"
	writeFile(t, path, original)

	// checkconf/control/helper diarahkan ke berkas yang selalu sukses supaya Apply
	// bisa diuji tanpa daemon unbound atau systemd.
	m.Cfg.UnboundCheckconf = "/usr/bin/true"
	m.Cfg.UnboundControl = "/usr/bin/true"
	m.Cfg.AliasResolverHelper = "/usr/bin/true"
	m.Cfg.SafesearchSource = m.Cfg.SafesearchZonefile
	m.Cfg.UpdaterTimer = "unbound-blacklist-update.timer"
	m.Cfg.UpdaterService = "unbound-blacklist-update.service"
	origExec := execCommand
	defer func() { execCommand = origExec }()
	execCommand = func(name string, args ...string) *exec.Cmd {
		if len(args) > 0 && args[0] == "list-timers" {
			return exec.Command("sh", "-c", `printf '[{"next":1797030081785225}]'`)
		}
		return exec.Command("/usr/bin/true")
	}

	// Settings nyata (ACL/whitelist ikut) supaya guard penghapusan massal tidak
	// menolak Apply — dashboard selalu menyimpan daftar yang sedang berlaku.
	settings, err := m.Settings()
	if err != nil {
		t.Fatalf("Settings: %v", err)
	}
	settings.RateLimit = RateLimit{Enabled: true, IPRPS: 3000, IPFactor: 10, DomainRPS: 1500, DomainFactor: 10}
	if err := m.Apply(settings); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	content := readOrEmpty(path)
	if !strings.Contains(content, "ip-ratelimit: 3000") || !strings.Contains(content, "ratelimit: 1500") {
		t.Fatalf("Apply tidak menulis rate limit:\n%s", content)
	}
	if !strings.Contains(readOrEmpty(m.Cfg.UnboundConfig), "include: \""+path+"\"") {
		t.Fatal("Apply harus menyisipkan include ratelimit.conf")
	}

	// checkconf gagal -> seluruh perubahan dikembalikan.
	m.Cfg.UnboundCheckconf = "/usr/bin/false"
	if err := m.Apply(settings); err == nil {
		t.Fatal("Apply harus gagal saat checkconf gagal")
	}
	if got := readOrEmpty(path); !strings.Contains(got, "ip-ratelimit: 3000") {
		t.Fatalf("isi sebelum kegagalan harus tetap utuh: %s", got)
	}
}
