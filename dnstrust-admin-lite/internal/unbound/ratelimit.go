package unbound

import (
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// RateLimit adalah isi /etc/unbound/ratelimit.conf yang dikelola dashboard.
//
// Unbound tidak punya saklar "enabled" untuk fitur ini: nilai 0 berarti mati.
// Supaya angka pilihan admin tidak hilang saat fitur dimatikan, nilai terakhir
// selalu ditulis sebagai komentar `# values: ...` dan dibaca kembali oleh
// Settings(); baris direktif tetap memakai nilai efektif (0 saat nonaktif).
type RateLimit struct {
	Enabled      bool `json:"enabled"`
	IPRPS        int  `json:"ip_rps"`        // ip-ratelimit, 0 = off
	IPFactor     int  `json:"ip_factor"`     // ip-ratelimit-factor, default 10
	IPBackoff    bool `json:"ip_backoff"`    // ip-ratelimit-backoff
	DomainRPS    int  `json:"domain_rps"`    // ratelimit, 0 = off
	DomainFactor int  `json:"domain_factor"` // ratelimit-factor, default 10
}

const (
	// Default diturunkan dari beban resolver untuk MAKSIMUM 5.000 pelanggan
	// (2026-12): rata-rata ~87 qps, puncak ~1.400 qps, top talker ~96 qps per
	// IP. ip 1000/s = ~10x headroom klien terberat sekaligus 71% puncak
	// agregat, jadi satu IP tidak bisa menelan seluruh kapasitas resolver.
	// Domain 2000/s = ~1,4x puncak, menahan banjir random-name/DGA.
	// Bukan angka kecil seperti 50/s karena satu IP bisa mewakili banyak
	// pelanggan (CGNAT).
	rateLimitDefaultIPRPS     = 1000
	rateLimitDefaultDomainRPS = 2000
	rateLimitDefaultFactor    = 10
	rateLimitMaxRPS           = 100000
	rateLimitMaxFactor        = 100
)

var (
	reRateValues = regexp.MustCompile(`(?m)^#\s*values:\s*(.+)$`)
	reRateIP     = regexp.MustCompile(`(?m)^\s*ip-ratelimit:\s*(\d+)`)
	reRateIPFac  = regexp.MustCompile(`(?m)^\s*ip-ratelimit-factor:\s*(\d+)`)
	reRateIPBack = regexp.MustCompile(`(?m)^\s*ip-ratelimit-backoff:\s*(yes|no)`)
	reRateDom    = regexp.MustCompile(`(?m)^\s*ratelimit:\s*(\d+)`)
	reRateDomFac = regexp.MustCompile(`(?m)^\s*ratelimit-factor:\s*(\d+)`)
)

// defaultRateLimit = angka yang dipakai form dan berkas bawaan (nonaktif).
func defaultRateLimit() RateLimit {
	return RateLimit{
		Enabled:      false,
		IPRPS:        rateLimitDefaultIPRPS,
		DomainRPS:    rateLimitDefaultDomainRPS,
		IPFactor:     rateLimitDefaultFactor,
		DomainFactor: rateLimitDefaultFactor,
	}
}

func yesNo(value bool) string {
	if value {
		return "yes"
	}
	return "no"
}

func atoiOr(value string, fallback int) int {
	parsed, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil {
		return fallback
	}
	return parsed
}

// validate menjaga angka tetap masuk akal. Dipanggil dari Settings.Validate().
// Factor 0 dianggap "belum diisi" (default 10) supaya Settings yang dibuat
// programatik tanpa rate limit tetap valid.
func (r RateLimit) validate() error {
	if r.IPRPS < 0 || r.IPRPS > rateLimitMaxRPS {
		return fmt.Errorf("ip_rps harus 0..%d", rateLimitMaxRPS)
	}
	if r.DomainRPS < 0 || r.DomainRPS > rateLimitMaxRPS {
		return fmt.Errorf("domain_rps harus 0..%d", rateLimitMaxRPS)
	}
	if r.IPFactor < 0 || r.IPFactor > rateLimitMaxFactor {
		return fmt.Errorf("ip_factor harus 1..%d", rateLimitMaxFactor)
	}
	if r.DomainFactor < 0 || r.DomainFactor > rateLimitMaxFactor {
		return fmt.Errorf("domain_factor harus 1..%d", rateLimitMaxFactor)
	}
	if r.Enabled && r.IPRPS == 0 && r.DomainRPS == 0 {
		return fmt.Errorf("rate limit aktif tapi kedua batas 0 — isi minimal satu atau matikan toggle")
	}
	return nil
}

// writeRateLimit menulis berkas direktif. Isi identik = tidak menulis apa pun.
func (m *Manager) writeRateLimit(r RateLimit) error {
	// Factor 0 berarti "belum diisi": unbound menolak factor 0, jadi pakai nilai
	// bawaan alih-alih menulis angka tidak valid.
	if r.IPFactor < 1 {
		r.IPFactor = rateLimitDefaultFactor
	}
	if r.DomainFactor < 1 {
		r.DomainFactor = rateLimitDefaultFactor
	}
	ip, domain := 0, 0
	if r.Enabled {
		ip, domain = r.IPRPS, r.DomainRPS
	}
	var b strings.Builder
	b.WriteString("# Managed by DNS Trust Admin Lite.\n")
	fmt.Fprintf(&b, "# values: ip_rps=%d domain_rps=%d ip_factor=%d domain_factor=%d ip_backoff=%s\n",
		r.IPRPS, r.DomainRPS, r.IPFactor, r.DomainFactor, yesNo(r.IPBackoff))
	fmt.Fprintf(&b, "ip-ratelimit: %d\n", ip)
	fmt.Fprintf(&b, "ip-ratelimit-factor: %d\n", r.IPFactor)
	fmt.Fprintf(&b, "ip-ratelimit-backoff: %s\n", yesNo(r.IPBackoff))
	fmt.Fprintf(&b, "ratelimit: %d\n", domain)
	fmt.Fprintf(&b, "ratelimit-factor: %d\n", r.DomainFactor)
	content := b.String()
	if content == readOrEmpty(m.Cfg.RateLimitConfig) {
		return nil
	}
	backupManagedFile(m.Cfg.RateLimitConfig)
	return atomicWrite(m.Cfg.RateLimitConfig, content, 0o644)
}

// rateLimitFromFile membaca nilai efektif + nilai terakhir dari komentar.
func (m *Manager) rateLimitFromFile() RateLimit {
	r := defaultRateLimit()
	content := readOrEmpty(m.Cfg.RateLimitConfig)

	// Nilai pilihan admin (bertahan walau fitur dimatikan).
	if match := reRateValues.FindStringSubmatch(content); match != nil {
		for _, pair := range strings.Fields(match[1]) {
			key, value, found := strings.Cut(pair, "=")
			if !found {
				continue
			}
			switch key {
			case "ip_rps":
				r.IPRPS = atoiOr(value, r.IPRPS)
			case "domain_rps":
				r.DomainRPS = atoiOr(value, r.DomainRPS)
			case "ip_factor":
				r.IPFactor = atoiOr(value, r.IPFactor)
			case "domain_factor":
				r.DomainFactor = atoiOr(value, r.DomainFactor)
			case "ip_backoff":
				r.IPBackoff = value == "yes"
			}
		}
	}

	// Nilai efektif yang sedang berlaku di unbound.
	ip, domain := 0, 0
	if match := reRateIP.FindStringSubmatch(content); match != nil {
		ip = atoiOr(match[1], 0)
	}
	if match := reRateDom.FindStringSubmatch(content); match != nil {
		domain = atoiOr(match[1], 0)
	}
	r.Enabled = ip > 0 || domain > 0
	if r.Enabled {
		r.IPRPS, r.DomainRPS = ip, domain
	}
	if match := reRateIPFac.FindStringSubmatch(content); match != nil {
		r.IPFactor = atoiOr(match[1], r.IPFactor)
	}
	if match := reRateDomFac.FindStringSubmatch(content); match != nil {
		r.DomainFactor = atoiOr(match[1], r.DomainFactor)
	}
	if match := reRateIPBack.FindStringSubmatch(content); match != nil {
		r.IPBackoff = match[1] == "yes"
	}
	if r.IPFactor < 1 {
		r.IPFactor = rateLimitDefaultFactor
	}
	if r.DomainFactor < 1 {
		r.DomainFactor = rateLimitDefaultFactor
	}
	return r
}

// EnsureIncludes memastikan unbound.conf meng-include ratelimit.conf di dalam
// blok server:. Idempoten: baris yang sudah ada tidak ditambah lagi.
func (m *Manager) EnsureIncludes() error {
	path := m.Cfg.UnboundConfig
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	want := "include: " + strconv.Quote(m.Cfg.RateLimitConfig)
	lines := strings.Split(string(data), "\n")
	insertAt := -1
	serverAt := -1
	whitelistInclude := "include: " + strconv.Quote(m.Cfg.WhitelistConfig)
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == want {
			return nil
		}
		if trimmed == "server:" && serverAt < 0 {
			serverAt = i
		}
		if trimmed == whitelistInclude {
			insertAt = i
		}
	}
	if insertAt < 0 {
		insertAt = serverAt
	}
	if insertAt < 0 {
		return fmt.Errorf("blok server: tidak ditemukan di %s", path)
	}
	out := make([]string, 0, len(lines)+2)
	out = append(out, lines[:insertAt+1]...)
	out = append(out, "    "+want)
	out = append(out, lines[insertAt+1:]...)
	return atomicWrite(path, strings.Join(out, "\n"), 0o644)
}
