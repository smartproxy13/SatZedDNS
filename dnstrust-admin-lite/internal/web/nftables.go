package web

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Batas ukuran berkas nftables dari dashboard; ruleset normal hanya beberapa KB.
const maxNftablesBytes = 256 << 10

// nftBinary dapat diganti pada test.
var nftBinary = "nft"

// checkNftablesSyntaxFunc dipisah supaya handler bisa diuji tanpa binary nft.
var checkNftablesSyntaxFunc = checkNftablesSyntax

// NftablesSettings adalah formulir terstruktur (seperti IPv4/IPv6 host) yang
// dirender menjadi /etc/nftables.conf. Default: izinkan semua port aktif di
// host (policy accept) + rate limiting per IP sumber.
type NftablesSettings struct {
	TCPNewPerMinute   int      `json:"tcp_new_per_minute"` // koneksi TCP baru (SYN) per IP per menit; 0 = nonaktif
	TCPBurst          int      `json:"tcp_burst"`
	UDPPerSecond      int      `json:"udp_per_second"` // paket UDP per IP per detik (termasuk DNS/53); 0 = nonaktif
	UDPBurst          int      `json:"udp_burst"`
	ICMPPerSecond     int      `json:"icmp_per_second"` // echo-request per IP per detik; 0 = nonaktif
	ICMPBurst         int      `json:"icmp_burst"`
	BanTimeoutMinutes int      `json:"ban_timeout_minutes"` // durasi IP dibanned setelah melampaui batas
	ExemptCIDRs       []string `json:"exempt_cidrs"`        // CIDR yang tidak kena rate limit
	// Default policy untuk chain input: "drop" (hanya port di daftar yang
	// diizinkan; default) atau "accept" (izinkan semua port aktif di host).
	DefaultPolicy string `json:"default_policy"`
	// Port tujuan yang dibatasi/diizinkan. Kosong = semua port protokol itu.
	TCPPorts []int `json:"tcp_ports"`
	UDPPorts []int `json:"udp_ports"`
}

func defaultNftablesSettings() NftablesSettings {
	return NftablesSettings{
		TCPNewPerMinute:   60,
		TCPBurst:          20,
		UDPPerSecond:      500,
		UDPBurst:          200,
		ICMPPerSecond:     10,
		ICMPBurst:         5,
		BanTimeoutMinutes: 15,
		ExemptCIDRs:       []string{"127.0.0.0/8", "::1/128"},
		DefaultPolicy:     "drop",
		TCPPorts:          []int{53, 179, 2244, 9080},
		UDPPorts:          []int{53},
	}
}

func (s *Server) nftablesPath() string {
	if s.cfg.NftablesConfig != "" {
		return s.cfg.NftablesConfig
	}
	return "/etc/nftables.conf"
}

func (s *Server) nftablesSettingsPath() string {
	if s.cfg.NftablesSettingsFile != "" {
		return s.cfg.NftablesSettingsFile
	}
	if s.cfg.ActionsFile != "" {
		return filepath.Join(filepath.Dir(s.cfg.ActionsFile), "nftables.json")
	}
	return "/var/lib/dnstrust-admin-lite/nftables.json"
}

func (s *Server) loadNftablesSettings() NftablesSettings {
	settings := defaultNftablesSettings()
	data, err := os.ReadFile(s.nftablesSettingsPath())
	if err != nil {
		return settings
	}
	if err := json.Unmarshal(data, &settings); err != nil {
		return defaultNftablesSettings()
	}
	if settings.ExemptCIDRs == nil {
		settings.ExemptCIDRs = []string{}
	}
	// File settings lama belum punya tcp_ports/udp_ports: nil berarti belum ada
	// (pakai default), sedangkan array kosong berarti sengaja semua port.
	if settings.TCPPorts == nil {
		settings.TCPPorts = []int{53, 179, 2244, 9080}
	}
	if settings.UDPPorts == nil {
		settings.UDPPorts = []int{53}
	}
	if settings.DefaultPolicy == "" {
		settings.DefaultPolicy = "drop"
	}
	return settings
}

// normalizePortList membersihkan daftar port: valid 1..65535, unik, terurut.
// Daftar kosong valid dan berarti semua port.
func normalizePortList(ports []int, field string, allowAll bool) ([]int, error) {
	if ports == nil {
		ports = []int{}
	}
	seen := map[int]bool{}
	out := make([]int, 0, len(ports))
	for _, port := range ports {
		if port < 1 || port > 65535 {
			return nil, fmt.Errorf("%s: port %d tidak valid (harus 1..65535)", field, port)
		}
		if seen[port] {
			continue
		}
		seen[port] = true
		out = append(out, port)
	}
	if len(out) > 256 {
		return nil, fmt.Errorf("%s: maksimum 256 port", field)
	}
	if len(out) == 0 && !allowAll {
		return nil, fmt.Errorf("%s: minimal satu port", field)
	}
	sort.Ints(out)
	return out, nil
}

func (s *Server) saveNftablesSettings(settings NftablesSettings) error {
	path := s.nftablesSettingsPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	data, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func validateNftablesSettings(settings *NftablesSettings) error {
	if settings.TCPNewPerMinute < 0 || settings.TCPNewPerMinute > 100000 {
		return fmt.Errorf("tcp_new_per_minute harus 0..100000")
	}
	if settings.UDPPerSecond < 0 || settings.UDPPerSecond > 1000000 {
		return fmt.Errorf("udp_per_second harus 0..1000000")
	}
	if settings.ICMPPerSecond < 0 || settings.ICMPPerSecond > 100000 {
		return fmt.Errorf("icmp_per_second harus 0..100000")
	}
	if settings.TCPBurst < 0 || settings.TCPBurst > 100000 {
		return fmt.Errorf("tcp_burst harus 0..100000")
	}
	if settings.UDPBurst < 0 || settings.UDPBurst > 1000000 {
		return fmt.Errorf("udp_burst harus 0..1000000")
	}
	if settings.ICMPBurst < 0 || settings.ICMPBurst > 100000 {
		return fmt.Errorf("icmp_burst harus 0..100000")
	}
	if settings.BanTimeoutMinutes < 1 || settings.BanTimeoutMinutes > 1440 {
		return fmt.Errorf("ban_timeout_minutes harus 1..1440")
	}
	enabled := settings.TCPNewPerMinute > 0 || settings.UDPPerSecond > 0 || settings.ICMPPerSecond > 0
	if !enabled {
		return nil
	}
	if settings.TCPNewPerMinute > 0 && settings.TCPBurst < 1 {
		return fmt.Errorf("tcp_burst harus >= 1 saat rate limit TCP aktif")
	}
	if settings.UDPPerSecond > 0 && settings.UDPBurst < 1 {
		return fmt.Errorf("udp_burst harus >= 1 saat rate limit UDP aktif")
	}
	if settings.ICMPPerSecond > 0 && settings.ICMPBurst < 1 {
		return fmt.Errorf("icmp_burst harus >= 1 saat rate limit ICMP aktif")
	}
	clean := make([]string, 0, len(settings.ExemptCIDRs))
	seen := map[string]bool{}
	for _, raw := range settings.ExemptCIDRs {
		value := strings.TrimSpace(raw)
		if value == "" {
			continue
		}
		_, network, err := net.ParseCIDR(value)
		if err != nil {
			return fmt.Errorf("CIDR dikecualikan tidak valid: %s", raw)
		}
		normalized := network.String()
		if seen[normalized] {
			continue
		}
		seen[normalized] = true
		clean = append(clean, normalized)
	}
	settings.ExemptCIDRs = clean
	if settings.DefaultPolicy == "" {
		settings.DefaultPolicy = "drop"
	}
	if settings.DefaultPolicy != "drop" && settings.DefaultPolicy != "accept" {
		return fmt.Errorf("default_policy harus 'drop' atau 'accept'")
	}
	if settings.TCPPorts == nil {
		settings.TCPPorts = []int{53, 179, 2244, 9080}
	}
	if settings.UDPPorts == nil {
		settings.UDPPorts = []int{53}
	}
	tcpPorts, err := normalizePortList(settings.TCPPorts, "tcp_ports", true)
	if err != nil {
		return err
	}
	udpPorts, err := normalizePortList(settings.UDPPorts, "udp_ports", true)
	if err != nil {
		return err
	}
	settings.TCPPorts = tcpPorts
	settings.UDPPorts = udpPorts
	return nil
}

// portSuffix menghasilkan match `dport { ... }` untuk daftar port; daftar
// kosong berarti semua port (tanpa match dport).
func portSuffix(proto string, ports []int) string {
	if len(ports) == 0 {
		return ""
	}
	parts := make([]string, 0, len(ports))
	for _, port := range ports {
		parts = append(parts, fmt.Sprintf("%d", port))
	}
	return fmt.Sprintf(" %s dport { %s }", proto, strings.Join(parts, ", "))
}

func joinPortNumbers(ports []int) string {
	parts := make([]string, 0, len(ports))
	for _, port := range ports {
		parts = append(parts, fmt.Sprintf("%d", port))
	}
	return strings.Join(parts, ", ")
}

// splitAliasIPs memisahkan IP alias resolver menjadi IPv4 dan IPv6 valid.
func splitAliasIPs(values []string) (v4, v6 []string) {
	seen := map[string]bool{}
	for _, raw := range values {
		ip := net.ParseIP(strings.TrimSpace(raw))
		if ip == nil {
			continue
		}
		normalized := ip.String()
		if seen[normalized] {
			continue
		}
		seen[normalized] = true
		if ip.To4() != nil {
			v4 = append(v4, normalized)
		} else {
			v6 = append(v6, normalized)
		}
	}
	sort.Strings(v4)
	sort.Strings(v6)
	return v4, v6
}

func splitCIDRsByFamily(cidrs []string) (v4, v6 []string) {
	for _, raw := range cidrs {
		_, network, err := net.ParseCIDR(raw)
		if err != nil {
			continue
		}
		if network.IP.To4() != nil {
			v4 = append(v4, network.String())
		} else {
			v6 = append(v6, network.String())
		}
	}
	return v4, v6
}

// loadAliasIPs membaca daftar IP publik yang di-hijack alias resolver
// (/etc/unbound/alias-resolver.ips). Lalu lintas pelanggan ke IP tersebut
// (ICMP ping 8.8.8.8, TCP 443 ke 1.1.1.1, dst) ikut masuk input hook host;
// daftar ini dipakai untuk mengecualikan ICMP ke IP alias dari rate limit.
func (s *Server) loadAliasIPs() []string {
	path := s.cfg.AliasResolverList
	if path == "" {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var out []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if net.ParseIP(line) != nil {
			out = append(out, line)
		}
	}
	return out
}

// renderNftables menghasilkan isi /etc/nftables.conf dari formulir tanpa daftar
// alias resolver (dipakai test / pemanggil tanpa konteks server).
func renderNftables(settings NftablesSettings) string {
	return renderNftablesWithAliases(settings, nil)
}

// renderNftablesWithAliases: rate limit dibatasi ke layanan yang benar-benar
// dilayani host:
//   - UDP hanya port 53 (DNS; termasuk DNS ke IP alias)
//   - TCP hanya port 53, 9080, 2244 (DNS TCP, dashboard, SSH)
//   - ICMP echo hanya untuk dst bukan IP alias resolver (ping ke 8.8.8.8 milik
//     pelanggan ikut terkirim ke host karena IP alias terpasang di lo).
func renderNftablesWithAliases(settings NftablesSettings, aliasIPs []string) string {
	var b strings.Builder
	w := func(format string, args ...any) { fmt.Fprintf(&b, format, args...) }
	policy := settings.DefaultPolicy
	if policy != "accept" {
		policy = "drop"
	}
	dropMode := policy == "drop"
	w("#!/usr/sbin/nft -f\n")
	w("# Managed by DNS Trust Admin Lite (form Network interfaces > Firewall nftables).\n")
	if dropMode {
		w("# Default policy: DROP (hanya port TCP/UDP di daftar + ICMP yang diizinkan).\n")
	} else {
		w("# Default policy: ACCEPT (izinkan semua port aktif di host).\n")
	}
	w("flush ruleset\n\n")
	w("table inet filter {\n")

	type protoLimit struct {
		proto   string
		enabled bool
		limit   string
	}
	limits := []protoLimit{
		// Urutan tetap icmp, udp, tcp supaya output deterministik.
		{"icmp", settings.ICMPPerSecond > 0, fmt.Sprintf("limit rate over %d/second burst %d packets", settings.ICMPPerSecond, settings.ICMPBurst)},
		{"udp", settings.UDPPerSecond > 0, fmt.Sprintf("limit rate over %d/second burst %d packets", settings.UDPPerSecond, settings.UDPBurst)},
		{"tcp", settings.TCPNewPerMinute > 0, fmt.Sprintf("limit rate over %d/minute burst %d packets", settings.TCPNewPerMinute, settings.TCPBurst)},
	}
	hasProto := func(items []protoLimit, name string) bool {
		for _, item := range items {
			if item.proto == name && item.enabled {
				return true
			}
		}
		return false
	}
	rateEnabled := false
	for _, item := range limits {
		if item.enabled {
			rateEnabled = true
		}
	}
	exemptV4, exemptV6 := splitCIDRsByFamily(settings.ExemptCIDRs)
	aliasV4, aliasV6 := splitAliasIPs(aliasIPs)
	if rateEnabled {
		timeout := settings.BanTimeoutMinutes
		if timeout < 1 {
			timeout = 15
		}
		if len(exemptV4) > 0 {
			w("\tset exempt_v4 {\n\t\ttype ipv4_addr\n\t\tflags interval\n\t\telements = { %s }\n\t}\n", strings.Join(exemptV4, ", "))
		}
		if len(exemptV6) > 0 {
			w("\tset exempt_v6 {\n\t\ttype ipv6_addr\n\t\tflags interval\n\t\telements = { %s }\n\t}\n", strings.Join(exemptV6, ", "))
		}
		// Satu set meter + satu set ban per protokol, supaya ban bisa
		// ditelusuri (Activity log mencatat proto yang melampaui batas).
		for _, item := range limits {
			if !item.enabled {
				continue
			}
			for _, prefix := range []string{"meter_" + item.proto, "ban_" + item.proto} {
				w("\tset %s_v4 {\n\t\ttype ipv4_addr\n\t\tflags dynamic,timeout\n\t\ttimeout %dm\n\t}\n", prefix, timeout)
				w("\tset %s_v6 {\n\t\ttype ipv6_addr\n\t\tflags dynamic,timeout\n\t\ttimeout %dm\n\t}\n", prefix, timeout)
			}
		}
	}

	w("\tchain input {\n")
	w("\t\ttype filter hook input priority filter; policy %s;\n\n", policy)
	w("\t\tiifname \"lo\" accept\n")
	w("\t\tct state invalid drop\n")
	w("\t\tct state established,related accept\n")
	if rateEnabled {
		if !dropMode {
			// Pada policy accept, CIDR exempt boleh lewat semua port (perilaku lama).
			if len(exemptV4) > 0 {
				w("\t\tip saddr @exempt_v4 accept\n")
			}
			if len(exemptV6) > 0 {
				w("\t\tip6 saddr @exempt_v6 accept\n")
			}
		}
		// ban_<proto>_v4/v6 HANYA berisi IP yang melampaui batas protokol itu
		// (ditambah statement `add` pada rule rate limit di bawah). Drop-nya
		// dibatasi ke protokol yang sama supaya ban TCP (mis. klien yang
		// retry DoT 853) tidak ikut memblokir DNS UDP dari IP tersebut.
		if hasProto(limits, "tcp") {
			w("\t\tmeta l4proto tcp ip saddr @ban_tcp_v4 drop\n")
			w("\t\tmeta l4proto tcp ip6 saddr @ban_tcp_v6 drop\n")
		}
		if hasProto(limits, "udp") {
			w("\t\tmeta l4proto udp ip saddr @ban_udp_v4 drop\n")
			w("\t\tmeta l4proto udp ip6 saddr @ban_udp_v6 drop\n")
		}
		if hasProto(limits, "icmp") {
			w("\t\ticmp type echo-request ip saddr @ban_icmp_v4 drop\n")
			w("\t\ticmpv6 type echo-request ip6 saddr @ban_icmp_v6 drop\n")
		}
		w("\n")
		// Pada policy drop, CIDR exempt tidak boleh dapat blanket accept;
		// cukup dilewati dari rate limit lewat kondisi `saddr != @exempt_*`.
		v4Skip := ""
		if dropMode && len(exemptV4) > 0 {
			v4Skip = " ip saddr != @exempt_v4"
		}
		v6Skip := ""
		if dropMode && len(exemptV6) > 0 {
			v6Skip = " ip6 saddr != @exempt_v6"
		}
		for _, item := range limits {
			if !item.enabled {
				continue
			}
			switch item.proto {
			case "icmp":
				w("\t\t# ICMP echo: per IP per detik, lewat batas -> masuk ban sementara + drop\n")
				v4Match, v6Match := "icmp type echo-request", "icmpv6 type echo-request"
				if len(aliasV4) > 0 {
					v4Match += " ip daddr != { " + strings.Join(aliasV4, ", ") + " }"
				}
				if len(aliasV6) > 0 {
					v6Match += " ip6 daddr != { " + strings.Join(aliasV6, ", ") + " }"
				}
				w("\t\t%s%s update @meter_icmp_v4 { ip saddr %s } add @ban_icmp_v4 { ip saddr } counter drop\n", v4Match, v4Skip, item.limit)
				w("\t\t%s%s update @meter_icmp_v6 { ip6 saddr %s } add @ban_icmp_v6 { ip6 saddr } counter drop\n\n", v6Match, v6Skip, item.limit)
			case "udp":
				w("\t\t# UDP (port dari daftar udp_ports; kosong = semua port)\n")
				udpMatch := "meta l4proto udp" + portSuffix("udp", settings.UDPPorts)
				w("\t\t%s%s update @meter_udp_v4 { ip saddr %s } add @ban_udp_v4 { ip saddr } counter drop\n", udpMatch, v4Skip, item.limit)
				w("\t\t%s%s update @meter_udp_v6 { ip6 saddr %s } add @ban_udp_v6 { ip6 saddr } counter drop\n\n", udpMatch, v6Skip, item.limit)
			case "tcp":
				w("\t\t# Koneksi TCP baru (SYN) ke layanan host (port dari daftar tcp_ports).\n")
				tcpMatch := "tcp flags syn ct state new" + portSuffix("tcp", settings.TCPPorts)
				w("\t\t%s%s update @meter_tcp_v4 { ip saddr %s } add @ban_tcp_v4 { ip saddr } counter drop\n", tcpMatch, v4Skip, item.limit)
				w("\t\t%s%s update @meter_tcp_v6 { ip6 saddr %s } add @ban_tcp_v6 { ip6 saddr } counter drop\n\n", tcpMatch, v6Skip, item.limit)
			}
		}
	}
	if dropMode {
		w("\t\t# Allowlist policy drop: ICMP error/NDP penting + echo ke host (bukan IP alias).\n")
		w("\t\ticmp type { destination-unreachable, time-exceeded, parameter-problem } accept\n")
		w("\t\ticmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept\n")
		echoV4, echoV6 := "icmp type echo-request", "icmpv6 type echo-request"
		if len(aliasV4) > 0 {
			echoV4 += " ip daddr != { " + strings.Join(aliasV4, ", ") + " }"
		}
		if len(aliasV6) > 0 {
			echoV6 += " ip6 daddr != { " + strings.Join(aliasV6, ", ") + " }"
		}
		w("\t\t%s accept\n", echoV4)
		w("\t\t%s accept\n", echoV6)
		if len(settings.TCPPorts) > 0 {
			w("\t\ttcp dport { %s } accept\n", joinPortNumbers(settings.TCPPorts))
		} else {
			w("\t\tmeta l4proto tcp accept\n")
		}
		if len(settings.UDPPorts) > 0 {
			w("\t\tudp dport { %s } accept\n", joinPortNumbers(settings.UDPPorts))
		} else {
			w("\t\tmeta l4proto udp accept\n")
		}
	}
	w("\t}\n")
	w("}\n")
	return b.String()
}

func validateNftablesContent(content string) error {
	if len(content) > maxNftablesBytes {
		return fmt.Errorf("isi terlalu besar (maksimum %d byte)", maxNftablesBytes)
	}
	if strings.ContainsRune(content, 0) {
		return fmt.Errorf("isi memuat karakter NUL")
	}
	return nil
}

// checkNftablesSyntax menulis isi ke berkas sementara di direktori yang sama
// dengan target lalu menjalankan `nft -c -f`. `nft -c` hanya memvalidasi
// sintaks/ekspresi tanpa mengubah ruleset aktif.
func checkNftablesSyntax(path, content string) error {
	if err := validateNftablesContent(content); err != nil {
		return err
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".nft-check-*.conf")
	if err != nil {
		return fmt.Errorf("buat berkas cek nftables: %w", err)
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.WriteString(content); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	out, err := exec.Command(nftBinary, "-c", "-f", name).CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		if len(msg) > 400 {
			msg = msg[:400] + "…"
		}
		return fmt.Errorf("konfigurasi nftables tidak valid: %s", msg)
	}
	return nil
}

// nftablesBackupPath membuat nama backup dengan pola sama seperti interfaces:
// <path>.bak.<YYYYMMDD-HHMMSS> (dengan sufiks -N bila tabrakan).
func nftablesBackupPath(path string) string {
	base := fmt.Sprintf("%s.bak.%s", path, time.Now().Format("20060102-150405"))
	candidate := base
	for index := 1; fileExists(candidate); index++ {
		candidate = fmt.Sprintf("%s-%d", base, index)
	}
	return candidate
}

func (s *Server) backupNftables() (string, error) {
	current, err := os.ReadFile(s.nftablesPath())
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", err
	}
	backup := nftablesBackupPath(s.nftablesPath())
	if err := os.WriteFile(backup, current, 0o644); err != nil {
		return "", fmt.Errorf("gagal membuat backup: %w", err)
	}
	if err := os.Chmod(backup, 0o644); err != nil {
		return "", err
	}
	s.pruneNftablesBackups(10)
	return backup, nil
}

func (s *Server) writeNftables(content string) (string, error) {
	path := s.nftablesPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return "", err
	}
	backup, err := s.backupNftables()
	if err != nil {
		return "", err
	}
	tmp := path + ".new"
	if err := os.WriteFile(tmp, []byte(content), 0o644); err != nil {
		return "", err
	}
	if err := os.Chmod(tmp, 0o644); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, path); err != nil {
		return "", err
	}
	return backup, nil
}

func (s *Server) restoreNftablesBackup(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	tmp := path + ".restore"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (s *Server) listNftablesBackups() []map[string]any {
	path := s.nftablesPath()
	base := filepath.Base(path)
	pattern := filepath.Join(filepath.Dir(path), base+".bak.*")
	matches, _ := filepath.Glob(pattern)
	sort.Sort(sort.Reverse(sort.StringSlice(matches)))
	backups := make([]map[string]any, 0, len(matches))
	for _, match := range matches {
		info, err := os.Stat(match)
		if err != nil {
			continue
		}
		backups = append(backups, map[string]any{
			"name":     filepath.Base(match),
			"size":     info.Size(),
			"modified": info.ModTime().UTC().Format(time.RFC3339),
		})
	}
	return backups
}

func (s *Server) pruneNftablesBackups(keep int) {
	path := s.nftablesPath()
	base := filepath.Base(path)
	matches, _ := filepath.Glob(filepath.Join(filepath.Dir(path), base+".bak.*"))
	sort.Sort(sort.Reverse(sort.StringSlice(matches)))
	for index, match := range matches {
		if index >= keep {
			_ = os.Remove(match)
		}
	}
}

// systemctlCommand dipisah supaya toggle enable/disable bisa diuji.
var systemctlCommand = func(args ...string) ([]byte, error) {
	return exec.Command("systemctl", args...).CombinedOutput()
}

func nftablesServiceState() string {
	out, err := systemctlCommand("is-active", "nftables.service")
	state := strings.TrimSpace(string(out))
	if state == "" {
		if err != nil {
			return "unknown"
		}
		return "unknown"
	}
	return state
}

// nftablesUnitState melaporkan status boot unit: enabled/disabled/static.
func nftablesUnitState() string {
	out, _ := systemctlCommand("is-enabled", "nftables.service")
	state := strings.TrimSpace(string(out))
	if state == "" {
		return "unknown"
	}
	return state
}

// setNftablesEnabled menyalakan/mematikan firewall: enable/disable unit untuk
// boot sekaligus start/stop sekarang. Saat disable, systemd menjalankan
// ExecStop `nft flush ruleset` sehingga semua aturan dan set ban terhapus.
func (s *Server) setNftablesEnabled(enabled bool) (map[string]any, error) {
	if enabled {
		content, err := os.ReadFile(s.nftablesPath())
		if err != nil {
			return nil, fmt.Errorf("baca konfigurasi nftables: %w", err)
		}
		if err := checkNftablesSyntaxFunc(s.nftablesPath(), string(content)); err != nil {
			return nil, err
		}
		if out, err := systemctlCommand("enable", "--now", "nftables.service"); err != nil {
			return nil, fmt.Errorf("systemctl enable --now nftables.service: %v: %s", err, strings.TrimSpace(string(out)))
		}
	} else {
		if out, err := systemctlCommand("disable", "--now", "nftables.service"); err != nil {
			return nil, fmt.Errorf("systemctl disable --now nftables.service: %v: %s", err, strings.TrimSpace(string(out)))
		}
	}
	state := nftablesServiceState()
	unit := nftablesUnitState()
	if enabled && state != "active" {
		return nil, fmt.Errorf("nftables.service berakhir %s setelah diaktifkan", state)
	}
	if !enabled && state == "active" {
		return nil, fmt.Errorf("nftables.service masih %s setelah dinonaktifkan", state)
	}
	message := "Firewall nftables dinonaktifkan"
	if enabled {
		message = "Firewall nftables diaktifkan"
	}
	detail := fmt.Sprintf("enabled=%t unit=%s state=%s", enabled, unit, state)
	s.actions.Record("nftables_service", "success", message, detail)
	return map[string]any{
		"ok": true, "enabled": enabled, "service": state, "unit": unit,
		"message": message,
	}, nil
}

// syncNftablesAfterAliasChange me-render ulang /etc/nftables.conf memakai
// daftar alias resolver terbaru. Reload hanya bila nftables.service aktif.
func (s *Server) syncNftablesAfterAliasChange() (bool, error) {
	s.nftablesMu.Lock()
	defer s.nftablesMu.Unlock()
	if _, err := os.Stat(s.nftablesPath()); err != nil {
		return false, nil
	}
	settings := s.loadNftablesSettings()
	content := renderNftablesWithAliases(settings, s.loadAliasIPs())
	current, _ := os.ReadFile(s.nftablesPath())
	if content == string(current) {
		return false, nil
	}
	if err := checkNftablesSyntaxFunc(s.nftablesPath(), content); err != nil {
		return false, err
	}
	backup, err := s.writeNftables(content)
	if err != nil {
		return false, err
	}
	applied := false
	if nftablesServiceState() == "active" {
		if _, applyErr := s.applyNftables(); applyErr != nil {
			if backup != "" {
				_ = s.restoreNftablesBackup(backup)
				_, _ = s.applyNftables()
			}
			return false, applyErr
		}
		applied = true
	}
	s.actions.Record("nftables_change", "success",
		"Konfigurasi nftables disinkronkan dari daftar alias resolver",
		fmt.Sprintf("backup=%s diterapkan=%t", filepath.Base(backup), applied))
	return applied, nil
}

func (s *Server) handleNftablesService(w http.ResponseWriter, r *http.Request) {
	s.nftablesMu.Lock()
	defer s.nftablesMu.Unlock()
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		Enabled *bool `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Enabled == nil {
		writeError(w, http.StatusBadRequest, "body JSON wajib berisi enabled=true/false")
		return
	}
	result, err := s.setNftablesEnabled(*body.Enabled)
	if err != nil {
		s.actions.Record("nftables_service", "error", "Gagal mengubah status nftables.service",
			fmt.Sprintf("enabled=%t error=%s", *body.Enabled, err.Error()))
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, result)
}

// nftListSetFunc dijalankan untuk membaca isi set dinamis; diganti pada test.
var nftListSetFunc = func(setName string) ([]byte, error) {
	return exec.Command(nftBinary, "-j", "list", "set", "inet", "filter", setName).Output()
}

// parseBanSetElements mengekstrak daftar IP dari output `nft -j list set`.
func parseBanSetElements(raw []byte) ([]string, error) {
	var payload struct {
		Nftables []struct {
			Set *struct {
				Name string `json:"name"`
				Elem []struct {
					Elem struct {
						Val string `json:"val"`
					} `json:"elem"`
				} `json:"elem"`
			} `json:"set"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, err
	}
	var out []string
	for _, item := range payload.Nftables {
		if item.Set == nil {
			continue
		}
		for _, elem := range item.Set.Elem {
			if value := strings.TrimSpace(elem.Elem.Val); value != "" {
				out = append(out, value)
			}
		}
	}
	return out, nil
}

// nftBanSetDef memetakan nama set ban ke protokol yang memicu ban tersebut.
var nftBanSetDefs = []struct {
	setName string
	proto   string
	family  string
}{
	{"ban_tcp_v4", "tcp", "v4"},
	{"ban_tcp_v6", "tcp", "v6"},
	{"ban_udp_v4", "udp", "v4"},
	{"ban_udp_v6", "udp", "v6"},
	{"ban_icmp_v4", "icmp", "v4"},
	{"ban_icmp_v6", "icmp", "v6"},
}

type nftBanEntry struct {
	IP     string
	Proto  string
	Family string
	Set    string
}

// currentBanEntries membaca semua set ban per protokol. ok=false bila nftables
// tidak bisa dibaca (mis. service nonaktif / belum ada set ban).
func currentBanEntries() (entries []nftBanEntry, ok bool) {
	for _, def := range nftBanSetDefs {
		raw, err := nftListSetFunc(def.setName)
		if err != nil {
			continue
		}
		parsed, parseErr := parseBanSetElements(raw)
		if parseErr != nil {
			continue
		}
		ok = true
		for _, ip := range parsed {
			entries = append(entries, nftBanEntry{IP: ip, Proto: def.proto, Family: def.family, Set: def.setName})
		}
	}
	return entries, ok
}

// bannedIPSummaries meringkas ban aktif untuk ditampilkan di UI:
// "1.2.3.4 (tcp,udp)".
func bannedIPSummaries() ([]string, bool) {
	entries, ok := currentBanEntries()
	if !ok {
		return nil, false
	}
	byIP := map[string]map[string]bool{}
	for _, entry := range entries {
		if net.ParseIP(entry.IP) == nil {
			continue
		}
		if byIP[entry.IP] == nil {
			byIP[entry.IP] = map[string]bool{}
		}
		byIP[entry.IP][entry.Proto] = true
	}
	ips := make([]string, 0, len(byIP))
	for ip := range byIP {
		ips = append(ips, ip)
	}
	sort.Strings(ips)
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		protos := make([]string, 0, len(byIP[ip]))
		for proto := range byIP[ip] {
			protos = append(protos, proto)
		}
		sort.Strings(protos)
		out = append(out, fmt.Sprintf("%s (%s)", ip, strings.Join(protos, ",")))
	}
	return out, true
}

// pollNftablesBans mencatat ban baru (ip + protokol) dari set ban nftables ke
// Activity log. Kunci knownBans = proto|ip; bila IP keluar dari set, kunci
// dihapus sehingga ban berikutnya dicatat lagi.
func (s *Server) pollNftablesBans() {
	entries, ok := currentBanEntries()
	if !ok {
		return
	}
	active := map[string]bool{}
	byKey := map[string]nftBanEntry{}
	for _, entry := range entries {
		if net.ParseIP(entry.IP) == nil {
			continue
		}
		key := entry.Proto + "|" + entry.IP
		active[key] = true
		byKey[key] = entry
	}
	settings := s.loadNftablesSettings()
	timeout := settings.BanTimeoutMinutes
	if timeout < 1 {
		timeout = 15
	}
	s.banMu.Lock()
	if s.knownBans == nil {
		s.knownBans = map[string]time.Time{}
	}
	var fresh []string
	for key := range active {
		if _, seen := s.knownBans[key]; !seen {
			fresh = append(fresh, key)
		}
		s.knownBans[key] = time.Now()
	}
	for key := range s.knownBans {
		if !active[key] {
			delete(s.knownBans, key)
		}
	}
	if len(s.knownBans) > 4096 {
		for key := range s.knownBans {
			if !active[key] {
				delete(s.knownBans, key)
			}
		}
	}
	s.banMu.Unlock()
	sort.Strings(fresh)
	for _, key := range fresh {
		entry := byKey[key]
		s.actions.Record("nftables_ban", "warning",
			"IP diblokir rate limit nftables",
			fmt.Sprintf("ip=%s proto=%s family=%s timeout=%dm set=%s", entry.IP, entry.Proto, entry.Family, timeout, entry.Set))
	}
}

// watchNftablesBans memantau set ban secara berkala dan menulis event ke
// Activity log. Dipanggil dari StartCollector.
func (s *Server) watchNftablesBans() {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	s.pollNftablesBans()
	for range ticker.C {
		s.pollNftablesBans()
	}
}

// nftablesSettingsSummary merangkum settings untuk detail Activity log.
func nftablesSettingsSummary(settings NftablesSettings) string {
	exempt := "none"
	if len(settings.ExemptCIDRs) > 0 {
		exempt = strings.Join(settings.ExemptCIDRs, ",")
	}
	joinPorts := func(ports []int) string {
		if len(ports) == 0 {
			return "all"
		}
		parts := make([]string, 0, len(ports))
		for _, port := range ports {
			parts = append(parts, fmt.Sprintf("%d", port))
		}
		return strings.Join(parts, ",")
	}
	policy := settings.DefaultPolicy
	if policy == "" {
		policy = "drop"
	}
	return fmt.Sprintf("policy=%s tcp=%d/m burst=%d ports=%s udp=%d/s burst=%d ports=%s icmp=%d/s burst=%d timeout=%dm exempt=%s",
		policy,
		settings.TCPNewPerMinute, settings.TCPBurst, joinPorts(settings.TCPPorts),
		settings.UDPPerSecond, settings.UDPBurst, joinPorts(settings.UDPPorts),
		settings.ICMPPerSecond, settings.ICMPBurst,
		settings.BanTimeoutMinutes, exempt)
}

// applyNftables memuat ulang nftables.service: reload bila service aktif,
// selain itu start (me-apply /etc/nftables.conf lewat ExecStart nft -f).
func (s *Server) applyNftables() (string, error) {
	verb := "reload"
	if nftablesServiceState() != "active" {
		verb = "start"
	}
	if out, err := systemctlCommand(verb, "nftables.service"); err != nil {
		return "", fmt.Errorf("systemctl %s nftables.service: %v: %s", verb, err, strings.TrimSpace(string(out)))
	}
	state := nftablesServiceState()
	if state != "active" {
		return "", fmt.Errorf("nftables.service berakhir %s setelah %s", state, verb)
	}
	return verb, nil
}

func (s *Server) nftablesView() map[string]any {
	path := s.nftablesPath()
	content, err := os.ReadFile(path)
	settings := s.loadNftablesSettings()
	view := map[string]any{
		"path":       path,
		"content":    string(content),
		"exists":     err == nil,
		"service":    nftablesServiceState(),
		"unit_state": nftablesUnitState(),
		"backups":    s.listNftablesBackups(),
		"settings":   settings,
	}
	rendered := renderNftablesWithAliases(settings, s.loadAliasIPs())
	view["in_sync"] = strings.TrimSpace(rendered) == strings.TrimSpace(string(content))
	if banned, ok := bannedIPSummaries(); ok {
		if banned == nil {
			banned = []string{}
		}
		view["banned_ips"] = banned
	}
	if _, lookErr := exec.LookPath(nftBinary); lookErr == nil {
		view["has_nft"] = true
	}
	if err != nil && !os.IsNotExist(err) {
		view["error"] = err.Error()
	}
	if info, statErr := os.Stat(path); statErr == nil {
		view["size"] = info.Size()
		view["modified"] = info.ModTime().UTC().Format(time.RFC3339)
	}
	if err == nil {
		if checkErr := checkNftablesSyntaxFunc(path, string(content)); checkErr != nil {
			view["valid"] = false
			view["validation_error"] = checkErr.Error()
		} else {
			view["valid"] = true
		}
	}
	return view
}

func (s *Server) handleNftables(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, s.nftablesView())
	case http.MethodPost:
		s.saveNftables(w, r)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) saveNftables(w http.ResponseWriter, r *http.Request) {
	s.nftablesMu.Lock()
	defer s.nftablesMu.Unlock()
	var body struct {
		Settings *NftablesSettings `json:"settings"`
		Apply    bool              `json:"apply"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "body JSON tidak valid")
		return
	}
	if body.Settings == nil {
		// Jalur raw `content` dimatikan: konfigurasi hanya boleh lewat form
		// terstruktur agar policy/port/alias guardrail tidak bisa dilewati.
		writeError(w, http.StatusBadRequest, "settings wajib diisi (editor raw dinonaktifkan)")
		return
	}
	normalized := *body.Settings
	normalized.ExemptCIDRs = append([]string{}, body.Settings.ExemptCIDRs...)
	if body.Settings.TCPPorts != nil {
		normalized.TCPPorts = append([]int{}, body.Settings.TCPPorts...)
	}
	if body.Settings.UDPPorts != nil {
		normalized.UDPPorts = append([]int{}, body.Settings.UDPPorts...)
	}
	if err := validateNftablesSettings(&normalized); err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	content := renderNftablesWithAliases(normalized, s.loadAliasIPs())
	settings := &normalized
	current, _ := os.ReadFile(s.nftablesPath())
	if content == string(current) && !body.Apply {
		if err := s.saveNftablesSettings(*settings); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "unchanged": true,
			"message": "Isi tidak berubah; settings disimpan.", "settings": *settings})
		return
	}
	if err := checkNftablesSyntaxFunc(s.nftablesPath(), content); err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	if settings != nil {
		if err := s.saveNftablesSettings(*settings); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	backup, err := s.writeNftables(content)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	sum := sha256.Sum256([]byte(content))
	detail := fmt.Sprintf("sha256=%x backup=%s", sum[:8], filepath.Base(backup))
	if backup == "" {
		detail = fmt.Sprintf("sha256=%x backup=-", sum[:8])
	}
	if settings != nil {
		detail += "; " + nftablesSettingsSummary(*settings)
	}
	message := "Konfigurasi nftables disimpan"
	applied := false
	if body.Apply {
		verb, applyErr := s.applyNftables()
		if applyErr != nil {
			// Pulihkan berkas lama lalu terapkan ulang supaya ruleset aktif
			// tidak tertinggal setengah jadi.
			var restoreErr error
			if backup != "" {
				restoreErr = s.restoreNftablesBackup(backup)
			} else {
				restoreErr = os.Remove(s.nftablesPath())
			}
			if restoreErr == nil {
				_, _ = s.applyNftables()
			}
			detail += "; penerapan gagal: " + applyErr.Error()
			s.actions.Record("nftables_change", "error", "Konfigurasi nftables gagal diterapkan", detail)
			writeError(w, http.StatusUnprocessableEntity,
				"gagal menerapkan konfigurasi nftables (isi lama dipulihkan): "+applyErr.Error())
			return
		}
		applied = true
		message = "Konfigurasi nftables disimpan & diterapkan"
		detail += "; diterapkan via systemctl " + verb + " nftables.service"
	} else {
		detail += "; belum diterapkan (jalankan Terapkan atau systemctl reload nftables.service)"
	}
	s.actions.Record("nftables_change", "success", message, detail)
	response := map[string]any{
		"ok": true, "applied": applied, "backup": filepath.Base(backup),
		"message": message, "service": nftablesServiceState(), "content": content,
	}
	if settings != nil {
		response["settings"] = *settings
	}
	writeJSON(w, http.StatusOK, response)
}

func (s *Server) handleNftablesRestore(w http.ResponseWriter, r *http.Request) {
	s.nftablesMu.Lock()
	defer s.nftablesMu.Unlock()
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		Name  string `json:"name"`
		Apply bool   `json:"apply"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "body JSON tidak valid")
		return
	}
	path := s.nftablesPath()
	name := filepath.Base(strings.TrimSpace(body.Name))
	if !strings.HasPrefix(name, filepath.Base(path)+".bak.") {
		writeError(w, http.StatusUnprocessableEntity, "nama backup tidak valid")
		return
	}
	backupPath := filepath.Join(filepath.Dir(path), name)
	data, err := os.ReadFile(backupPath)
	if err != nil {
		writeError(w, http.StatusNotFound, "backup tidak ditemukan")
		return
	}
	if len(data) > maxNftablesBytes {
		writeError(w, http.StatusUnprocessableEntity, "backup terlalu besar")
		return
	}
	if err := checkNftablesSyntaxFunc(path, string(data)); err != nil {
		writeError(w, http.StatusUnprocessableEntity, "backup tidak valid: "+err.Error())
		return
	}
	backup, err := s.writeNftables(string(data))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	applied := false
	if body.Apply {
		if _, applyErr := s.applyNftables(); applyErr != nil {
			writeError(w, http.StatusUnprocessableEntity, "gagal menerapkan: "+applyErr.Error())
			return
		}
		applied = true
	}
	s.actions.Record("nftables_restore", "success",
		"Konfigurasi nftables dipulihkan dari "+name,
		fmt.Sprintf("backup-baru=%s diterapkan=%t", filepath.Base(backup), applied))
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "applied": applied, "content": string(data),
		"backup": filepath.Base(backup), "service": nftablesServiceState(),
	})
}
