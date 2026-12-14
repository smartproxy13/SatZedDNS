package unbound

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"dnstrust-admin-lite/internal/config"
)

type ForwardZone struct {
	Name  string   `json:"name"`
	Addrs []string `json:"addrs"`
}

type Settings struct {
	UpdateIntervalMinutes int           `json:"update_interval_minutes"`
	Whitelist             []string      `json:"whitelist"`
	RecursiveClients      []string      `json:"recursive_clients"`
	SafeSearchEngines     []string      `json:"safesearch_engines"`
	BlockIPs              []string      `json:"block_ips"`
	HostRecords           []string      `json:"host_records"`
	EnableECS             bool          `json:"ecs_enabled"`
	EnableIPv6            bool          `json:"ipv6_enabled"`
	EnableDNSSEC          bool          `json:"dnssec_enabled"`
	ForwardZones          []ForwardZone `json:"forward_zones"`
	AliasResolverIPs      []string      `json:"alias_resolver_ips"`
	// Master BIND9 untuk sinkronisasi AXFR Komdigi; disimpan di
	// /etc/unbound/komdigi-masters.conf (dibaca dnstrust-komdigi-sync).
	KomdigiMasters []string `json:"komdigi_masters"`
	// ConfirmRemove hanya dipakai jalur penulisan daftar (whitelist/ACL): bila
	// false, penghapusan massal ditolak dengan MassRemovalError. Nilainya tidak
	// pernah ditulis ke berkas mana pun.
	ConfirmRemove bool `json:"confirm_remove,omitempty"`
	// RateLimit = isi /etc/unbound/ratelimit.conf (lihat ratelimit.go).
	RateLimit RateLimit `json:"rate_limit"`
}

type Manager struct {
	Cfg *config.Config
}

func New(cfg *config.Config) *Manager { return &Manager{Cfg: cfg} }

var (
	reWhitelist   = regexp.MustCompile(`(?m)^\s*local-zone:\s*"([^"]+)"\s+whitelist\s*$`)
	reACL         = regexp.MustCompile(`(?m)^\s*access-control:\s*(\S+)\s+allow\s*$`)
	reBlockIP     = regexp.MustCompile(`(?m)^\s*local-data:\s*"blacklist\.\s+\d+\s+IN\s+A\s+([^"]+)"`)
	reLocalData   = regexp.MustCompile(`(?m)^\s*local-data:\s*"([^"]+)"`)
	reDoIP6       = regexp.MustCompile(`(?m)^([ \t]*)do-ip6:[ \t]*\S+[ \t]*$`)
	reInterface6  = regexp.MustCompile(`(?m)^[ \t]*interface:[ \t]*::0[ \t]*$`)
	reInterval    = regexp.MustCompile(`(?m)^OnUnitActiveSec=([0-9]+)min[ 	]*$`)
	reDomainChars = regexp.MustCompile(`^[a-z0-9._-]+$`)
)

// execCommand adalah satu-satunya jalur eksekusi perintah pada blok timer di
// Apply, supaya guard jadwal bisa diuji tanpa systemd sungguhan.
var execCommand = exec.Command

var errNoTimerSchedule = errors.New("timer tidak punya jadwal berikutnya")

// clauseMarker menandai awal include klausa top-level (forward-zone:/rpz:) yang
// harus berada paling akhir unbound.conf.
const clauseMarker = "# Klausa top-level (forward-zone:/rpz:) — harus paling akhir."

func readOrEmpty(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return string(data)
}

func atomicWrite(path, content string, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-"+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.WriteString(content); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

func uniqSorted(items []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(items))
	for _, item := range items {
		item = strings.TrimSpace(item)
		if item == "" || seen[item] {
			continue
		}
		seen[item] = true
		out = append(out, item)
	}
	sort.Strings(out)
	return out
}

func NormalizeDomain(value string) (string, error) {
	if strings.TrimSpace(value) == "." {
		return ".", nil
	}
	domain := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(value, ".")))
	if domain == "" {
		return "", fmt.Errorf("domain kosong")
	}
	if len(domain) > 253 {
		return "", fmt.Errorf("domain terlalu panjang")
	}
	if !reDomainChars.MatchString(domain) {
		return "", fmt.Errorf("karakter domain tidak valid: %s", value)
	}
	labels := strings.Split(domain, ".")
	for _, label := range labels {
		if label == "" {
			return "", fmt.Errorf("label kosong pada %s", value)
		}
		if len(label) > 63 {
			return "", fmt.Errorf("label >63 karakter pada %s", value)
		}
		if strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return "", fmt.Errorf("hyphen di tepi label: %s", value)
		}
	}
	return domain, nil
}

func NormalizeCIDR(value string) (string, error) {
	_, network, err := net.ParseCIDR(strings.TrimSpace(value))
	if err != nil {
		return "", fmt.Errorf("CIDR tidak valid: %s", value)
	}
	return network.String(), nil
}

func normalizeForwardAddr(value string) (string, error) {
	value = strings.TrimSpace(value)
	// Unbound menulis forward-addr sebagai "IP@port"; net.SplitHostPort hanya
	// menerima "host:port", sehingga bentuk @ harus ditangani lebih dulu —
	// tanpa ini Settings.Validate() menolak forwarder produksi dan simpan
	// setelan apa pun gagal 422.
	if host, port, ok := strings.Cut(value, "@"); ok {
		if net.ParseIP(host) == nil {
			return "", fmt.Errorf("forward-addr bukan IP: %s", value)
		}
		if _, err := strconv.Atoi(port); err != nil {
			return "", fmt.Errorf("port forward-addr tidak valid: %s", value)
		}
		return host + "@" + port, nil
	}
	host, port, err := net.SplitHostPort(value)
	if err == nil {
		if net.ParseIP(host) == nil {
			return "", fmt.Errorf("forward-addr bukan IP: %s", value)
		}
		if _, err := strconv.Atoi(port); err != nil {
			return "", fmt.Errorf("port forward-addr tidak valid: %s", value)
		}
		return host + "@" + port, nil
	}
	if net.ParseIP(value) == nil {
		return "", fmt.Errorf("forward-addr bukan IP: %s", value)
	}
	return value, nil
}

func (s Settings) Validate() error {
	if s.UpdateIntervalMinutes < 1 || s.UpdateIntervalMinutes > 525600 {
		return fmt.Errorf("update_interval_minutes harus 1..525600")
	}
	for _, domain := range s.Whitelist {
		if _, err := NormalizeDomain(domain); err != nil {
			return err
		}
	}
	for _, cidr := range s.RecursiveClients {
		if _, err := NormalizeCIDR(cidr); err != nil {
			return err
		}
	}
	for _, ip := range s.BlockIPs {
		if net.ParseIP(strings.TrimSpace(ip)) == nil {
			return fmt.Errorf("block IP tidak valid: %s", ip)
		}
	}
	for _, record := range s.HostRecords {
		fields := strings.Fields(record)
		if len(fields) != 2 || net.ParseIP(fields[0]) == nil {
			return fmt.Errorf("record harus 'IP domain': %s", record)
		}
		if _, err := NormalizeDomain(fields[1]); err != nil {
			return err
		}
	}
	for _, ip := range s.AliasResolverIPs {
		if net.ParseIP(strings.TrimSpace(ip)) == nil {
			return fmt.Errorf("IP alias resolver tidak valid: %s", ip)
		}
	}
	// Daftar master Komdigi opsional dalam satu penyimpanan settings: kosong
	// berarti "jangan diubah" (mis. instalasi lama yang belum punya berkasnya),
	// bukan permintaan mengosongkan master.
	if len(s.KomdigiMasters) > 4 {
		return fmt.Errorf("master Komdigi maksimal 4 alamat, dapat %d", len(s.KomdigiMasters))
	}
	if err := s.RateLimit.validate(); err != nil {
		return err
	}
	masterSeen := map[string]bool{}
	for _, master := range s.KomdigiMasters {
		normalized, err := normalizeKomdigiMaster(master)
		if err != nil {
			return err
		}
		if masterSeen[normalized] {
			return fmt.Errorf("master Komdigi duplikat: %s", normalized)
		}
		masterSeen[normalized] = true
	}
	seen := map[string]bool{}
	for _, zone := range s.ForwardZones {
		if _, err := NormalizeDomain(zone.Name); err != nil {
			return err
		}
		if seen[zone.Name] {
			return fmt.Errorf("forward-zone duplikat: %s", zone.Name)
		}
		seen[zone.Name] = true
		if len(zone.Addrs) == 0 {
			return fmt.Errorf("forward-zone %s tanpa forward-addr", zone.Name)
		}
		for _, addr := range zone.Addrs {
			if _, err := normalizeForwardAddr(addr); err != nil {
				return err
			}
		}
	}
	return nil
}

func (m *Manager) Settings() (Settings, error) {
	s := Settings{
		UpdateIntervalMinutes: 60,
		Whitelist:             []string{},
		RecursiveClients:      []string{},
		SafeSearchEngines:     []string{},
		BlockIPs:              []string{},
		HostRecords:           []string{},
		ForwardZones:          []ForwardZone{},
		AliasResolverIPs:      []string{},
		KomdigiMasters:        m.komdigiMastersFromFile(),
		RateLimit:             m.rateLimitFromFile(),
	}

	for _, match := range reWhitelist.FindAllStringSubmatch(readOrEmpty(m.Cfg.WhitelistConfig), -1) {
		s.Whitelist = append(s.Whitelist, match[1])
	}
	// Client access dibaca dari unbound.conf (entry inline lama) DAN acl.conf
	// yang dikelola dashboard. Keduanya digabung tanpa duplikat.
	aclSeen := map[string]bool{}
	for _, content := range []string{readOrEmpty(m.Cfg.UnboundConfig), readOrEmpty(m.Cfg.ACLConfig)} {
		for _, match := range reACL.FindAllStringSubmatch(content, -1) {
			if aclSeen[match[1]] {
				continue
			}
			aclSeen[match[1]] = true
			s.RecursiveClients = append(s.RecursiveClients, match[1])
		}
	}
	for _, match := range reBlockIP.FindAllStringSubmatch(readOrEmpty(m.Cfg.BlockConfig), -1) {
		s.BlockIPs = append(s.BlockIPs, match[1])
	}
	for _, match := range reLocalData.FindAllStringSubmatch(readOrEmpty(m.Cfg.HostsConfig), -1) {
		fields := strings.Fields(match[1])
		if len(fields) >= 5 && (fields[3] == "A" || fields[3] == "AAAA") {
			s.HostRecords = append(s.HostRecords, fields[4]+" "+strings.TrimSuffix(fields[0], "."))
		}
	}
	if match := reInterval.FindStringSubmatch(readOrEmpty(m.Cfg.UpdaterOverride)); match != nil {
		if minutes, err := strconv.Atoi(match[1]); err == nil {
			s.UpdateIntervalMinutes = minutes
		}
	}
	zonefile := readOrEmpty(m.Cfg.SafesearchZonefile)
	if strings.Contains(zonefile, "; force google safesearch") {
		s.SafeSearchEngines = append(s.SafeSearchEngines, "google")
	}
	if strings.Contains(zonefile, "; force bing safesearch") {
		s.SafeSearchEngines = append(s.SafeSearchEngines, "bing")
	}
	if strings.Contains(zonefile, "; force duckduckgo safesearch") {
		s.SafeSearchEngines = append(s.SafeSearchEngines, "duckduckgo")
	}
	if strings.Contains(zonefile, "; force yandex safesearch") {
		s.SafeSearchEngines = append(s.SafeSearchEngines, "yandex")
	}
	s.EnableECS = strings.Contains(readOrEmpty(m.Cfg.ModuleConfigECS), "subnetcache")
	// DNSSEC aktif bila daftar modul memuat validator. Trust anchor tetap ada di
	// unbound.conf; tanpa modul validator baris itu hanya diabaikan unbound.
	s.EnableDNSSEC = strings.Contains(readOrEmpty(m.Cfg.ModuleConfigECS), "validator")
	unboundConf := readOrEmpty(m.Cfg.UnboundConfig)
	// IPv6 aktif bila do-ip6: yes DAN ada listener IPv6. Dua bentuk listener:
	//  1. interface: ::0 (config lama, eksplisit)
	//  2. interface-automatic: yes (config alias-resolver — unbound bind semua
	//     alamat IPv4+IPv6 otomatis, tidak ada baris `interface:` sama sekali)
	s.EnableIPv6 = strings.Contains(unboundConf, "do-ip6: yes") &&
		(reInterface6.MatchString(unboundConf) || strings.Contains(unboundConf, "interface-automatic: yes"))
	s.ForwardZones = parseForwardZones(readOrEmpty(m.Cfg.ForwarderConfig))
	s.AliasResolverIPs = parseAliasResolverIPs(readOrEmpty(m.Cfg.AliasResolverList))
	return s, nil
}

// parseAliasResolverIPs membaca file satu-IP-per-baris (komentar # diabaikan).
func parseAliasResolverIPs(content string) []string {
	ips := []string{}
	seen := map[string]bool{}
	for _, line := range strings.Split(content, "\n") {
		ip := strings.TrimSpace(line)
		if ip == "" || strings.HasPrefix(ip, "#") {
			continue
		}
		if net.ParseIP(ip) == nil || seen[ip] {
			continue
		}
		seen[ip] = true
		ips = append(ips, ip)
	}
	return ips
}

func parseForwardZones(content string) []ForwardZone {
	zones := []ForwardZone{}
	scanner := bufio.NewScanner(strings.NewReader(content))
	var current *ForwardZone
	flush := func() {
		if current != nil {
			zones = append(zones, *current)
			current = nil
		}
	}
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		switch {
		case line == "forward-zone:":
			flush()
			current = &ForwardZone{Addrs: []string{}}
		case strings.HasPrefix(line, "name:") && current != nil:
			current.Name = strings.Trim(strings.TrimSpace(strings.TrimPrefix(line, "name:")), `"`)
		case strings.HasPrefix(line, "forward-addr:") && current != nil:
			addr := strings.Trim(strings.TrimSpace(strings.TrimPrefix(line, "forward-addr:")), `"`)
			current.Addrs = append(current.Addrs, addr)
		}
	}
	flush()
	return zones
}

func (m *Manager) writeWhitelist(domains []string, confirmRemove bool) error {
	var b strings.Builder
	b.WriteString("# Managed by DNS Trust Admin Lite.\n")
	clean := make([]string, 0, len(domains))
	for _, domain := range domains {
		normalized, err := NormalizeDomain(domain)
		if err != nil {
			return err
		}
		clean = append(clean, normalized)
	}
	clean = uniqSorted(clean)
	// Guard penghapusan massal: snapshot browser basi / payload kosong tidak
	// boleh menghapus ratusan entri tanpa konfirmasi eksplisit.
	if err := guardMassRemoval("whitelist", m.currentWhitelistDomains(), clean, confirmRemove); err != nil {
		return err
	}
	for _, domain := range clean {
		fmt.Fprintf(&b, "local-zone: %q whitelist\n", domain)
	}
	content := b.String()
	if content == readOrEmpty(m.Cfg.WhitelistConfig) {
		return nil
	}
	backupManagedFile(m.Cfg.WhitelistConfig)
	return atomicWrite(m.Cfg.WhitelistConfig, content, 0o644)
}

func (m *Manager) writeACL(cidrs []string, confirmRemove bool) error {
	clean := make([]string, 0, len(cidrs)+2)
	for _, cidr := range cidrs {
		normalized, err := NormalizeCIDR(cidr)
		if err != nil {
			return err
		}
		clean = append(clean, normalized)
	}
	// Loopback selalu dipertahankan agar admin tidak terkunci.
	for _, required := range []string{"127.0.0.0/8", "::1/128"} {
		found := false
		for _, cidr := range clean {
			if cidr == required {
				found = true
				break
			}
		}
		if !found {
			clean = append(clean, required)
		}
	}
	final := uniqSorted(clean)
	if err := guardMassRemoval("recursive_clients", m.currentACLNetworks(), final, confirmRemove); err != nil {
		return err
	}
	var b strings.Builder
	b.WriteString("# Managed by DNS Trust Admin Lite.\n")
	for _, cidr := range final {
		fmt.Fprintf(&b, "access-control: %s allow\n", cidr)
	}
	content := b.String()
	if content != readOrEmpty(m.Cfg.ACLConfig) {
		backupManagedFile(m.Cfg.ACLConfig)
		if err := atomicWrite(m.Cfg.ACLConfig, content, 0o644); err != nil {
			return err
		}
	}

	// Entry allow inline lama dipindahkan ke acl.conf supaya tidak duplikat.
	unboundConf := readOrEmpty(m.Cfg.UnboundConfig)
	stripped := reACL.ReplaceAllString(unboundConf, "")
	stripped = strings.ReplaceAll(stripped, "\n\n\n", "\n\n")
	if stripped == unboundConf {
		return nil
	}
	return atomicWrite(m.Cfg.UnboundConfig, stripped, 0o644)
}

func (m *Manager) writeBlockIPs(ips []string) error {
	var b strings.Builder
	b.WriteString("# Managed by DNS Trust Admin Lite.\n")
	if len(ips) == 0 {
		ips = []string{"127.0.0.1"}
	}
	for _, ip := range uniqSorted(ips) {
		if net.ParseIP(ip) == nil {
			return fmt.Errorf("block IP tidak valid: %s", ip)
		}
		fmt.Fprintf(&b, "local-data: \"blacklist. 60 IN A %s\"\n", ip)
	}
	return atomicWrite(m.Cfg.BlockConfig, b.String(), 0o644)
}

func (m *Manager) writeHosts(records []string) error {
	var b strings.Builder
	b.WriteString("# Managed by DNS Trust Admin Lite.\n")
	for _, record := range records {
		fields := strings.Fields(record)
		if len(fields) != 2 {
			return fmt.Errorf("record harus 'IP domain': %s", record)
		}
		ip := net.ParseIP(fields[0])
		if ip == nil {
			return fmt.Errorf("IP tidak valid: %s", fields[0])
		}
		domain, err := NormalizeDomain(fields[1])
		if err != nil {
			return err
		}
		rrtype := "A"
		if ip.To4() == nil {
			rrtype = "AAAA"
		}
		fmt.Fprintf(&b, "local-data: \"%s. 60 IN %s %s\"\n", domain, rrtype, ip.String())
	}
	return atomicWrite(m.Cfg.HostsConfig, b.String(), 0o644)
}

// ensureClauseIncludes memastikan include untuk file yang memuat KLAUSA
// (forwarder.conf -> forward-zone:, safesearch.conf -> rpz:) berada di AKHIR
// unbound.conf. Klausa seperti `forward-zone:`/`rpz:` menutup blok `server:`,
// sehingga include sesudahnya (hosts.conf, module-config-ecs.conf, …) akan
// di-parse di level atas dan menghasilkan "syntax error" yang menunjuk file
// yang salah. Menempatkannya paling akhir membuat blok server: tetap valid.
func (m *Manager) ensureClauseIncludes() error {
	path := m.Cfg.UnboundConfig
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	wants := []string{
		"include: " + strconv.Quote(m.Cfg.ForwarderConfig),
		"include: " + strconv.Quote(m.Cfg.SafesearchConfig),
	}
	present := make([]bool, len(wants))
	out := make([]string, 0, len(wants)+8)
	for _, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		// Penanda lama dibuang di sini: dulu penanda ditambahkan setiap Apply tanpa
		// dedupe, sehingga unbound.conf tumbuh beberapa baris per penyimpanan
		// setelan (di produksi pernah menumpuk 33 blok penanda).
		if trimmed == clauseMarker {
			continue
		}
		skip := false
		for i, want := range wants {
			if trimmed == want {
				present[i] = true
				skip = true
				break
			}
		}
		if skip {
			continue
		}
		out = append(out, line)
	}
	// buang baris kosong di ujung supaya include klausa rapat di akhir file
	for len(out) > 0 && strings.TrimSpace(out[len(out)-1]) == "" {
		out = out[:len(out)-1]
	}
	out = append(out, "", clauseMarker)
	out = append(out, wants...)
	out = append(out, "")
	return atomicWrite(path, strings.Join(out, "\n"), 0o644)
}

func (m *Manager) writeForwardZones(zones []ForwardZone) error {
	var b strings.Builder
	b.WriteString("# Managed by DNS Trust Admin Lite.\n")
	if len(zones) == 0 {
		b.WriteString("# Resolver berjalan rekursif secara default.\n")
	}
	for _, zone := range zones {
		domain, err := NormalizeDomain(zone.Name)
		if err != nil {
			return err
		}
		fmt.Fprintf(&b, "forward-zone:\n    name: %q\n", domain)
		for _, addr := range zone.Addrs {
			normalized, err := normalizeForwardAddr(addr)
			if err != nil {
				return err
			}
			fmt.Fprintf(&b, "    forward-addr: %s\n", normalized)
		}
	}
	return atomicWrite(m.Cfg.ForwarderConfig, b.String(), 0o644)
}

// writeAliasResolverIPs menulis daftar IP yang di-hijack ke file state (satu IP
// per baris, komentar header). Helper dnstrust-alias-resolver membaca file ini.
func (m *Manager) writeAliasResolverIPs(ips []string) error {
	var b strings.Builder
	b.WriteString("# Managed by DNS Trust Admin Lite.\n")
	b.WriteString("# IP DNS publik yang di-hijack: satu per baris. Hapus baris = kecualikan dari hijack.\n")
	for _, ip := range ips {
		b.WriteString(strings.TrimSpace(ip))
		b.WriteString("\n")
	}
	return atomicWrite(m.Cfg.AliasResolverList, b.String(), 0o644)
}

func (m *Manager) writeSafeSearch(engines []string) error {
	source, err := os.ReadFile(m.Cfg.SafesearchSource)
	if err != nil {
		return fmt.Errorf("baca safesearch source: %w", err)
	}
	lines := strings.Split(strings.TrimRight(string(source), "\n"), "\n")
	wanted := map[string]bool{}
	for _, engine := range engines {
		wanted[strings.ToLower(strings.TrimSpace(engine))] = true
	}
	var header []string
	sections := map[string][]string{}
	order := []string{}
	current := ""
	for _, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(strings.ToLower(line)), "; force ") {
			fields := strings.Fields(strings.TrimSpace(line))
			current = strings.ToLower(fields[2])
			order = append(order, current)
			sections[current] = append(sections[current], line)
			continue
		}
		if current == "" {
			header = append(header, line)
		} else {
			sections[current] = append(sections[current], line)
		}
	}

	// Satu zona RPZ boleh memuat trigger nama (CNAME) dan trigger IP
	// (`<panjang-prefix>.<ip-terbalik>.rpz-ip.<nama-zona>`). Keduanya dipertahankan
	// apa adanya dari daftar sumber; mengubah label justru membuat trigger IP
	// tidak pernah cocok (format RPZ-IP: 32.77.255.255.5.rpz-ip.<zona>).
	var out []string
	out = append(out, header...)
	records := 0
	for _, engine := range order {
		if !wanted[engine] {
			continue
		}
		// Marker `; force <engine> safesearch` WAJIB ditulis: Settings() memakai
		// teks ini untuk mendeteksi engine aktif. Tanpa marker, dashboard
		// melaporkan SafeSearch nonaktif walau aturan sudah berjalan.
		marker := fmt.Sprintf("; force %s safesearch", engine)
		if !strings.Contains(strings.Join(header, "\n"), marker) {
			out = append(out, marker)
		}
		for _, line := range sections[engine] {
			if strings.HasPrefix(strings.TrimSpace(line), ";") {
				continue
			}
			if strings.TrimSpace(line) == "" {
				continue
			}
			out = append(out, line)
			records++
		}
	}
	if err := atomicWrite(m.Cfg.SafesearchZonefile, strings.Join(out, "\n")+"\n", 0o644); err != nil {
		return err
	}
	// Bersihkan zona IP terpisah dari versi lama (tidak dipakai lagi: trigger IP
	// berada di zona yang sama dengan trigger nama).
	_ = os.Remove(m.Cfg.SafesearchZonefile + ".ip")
	// Klaim `rpz:` hanya ditulis bila ada record. Tanpa stanza ini, zonefile
	// tidak pernah dimuat Unbound sehingga toggle tampak "tidak berefek".
	if records == 0 {
		return atomicWrite(m.Cfg.SafesearchConfig,
			"# SafeSearch disabled by DNS Trust Admin Lite.\n", 0o644)
	}
	var conf strings.Builder
	conf.WriteString("# Managed by DNS Trust Admin Lite.\n")
	conf.WriteString("# rpz: adalah klausa top-level; include ada di akhir unbound.conf.\n")
	conf.WriteString("rpz:\n")
	conf.WriteString("    name: rpz.safesearch\n")
	fmt.Fprintf(&conf, "    zonefile: %q\n", m.Cfg.SafesearchZonefile)
	return atomicWrite(m.Cfg.SafesearchConfig, conf.String(), 0o644)
}

func (m *Manager) writeModuleConfig(enableECS, enableDNSSEC bool) error {
	modules := []string{"respip"}
	if enableECS {
		modules = append(modules, "subnetcache")
	}
	// Tanpa validator, unbound tidak memvalidasi DNSSEC sama sekali (jawaban
	// yang dipalsukan diterima apa adanya) — perilaku yang diminta toggle UI.
	if enableDNSSEC {
		modules = append(modules, "validator")
	}
	modules = append(modules, "iterator")
	value := strings.Join(modules, " ")
	// Hanya file ECS yang ditulis. module-config.conf permanen kosong-komentar:
	// dua deklarasi module-config membuat unbound-checkconf menolak config saat
	// forward-zone present (verified di VPS). module-config-ecs.conf adalah
	// include paling awal sehingga nilainya yang berlaku.
	content := fmt.Sprintf("# Managed by DNS Trust Admin Lite.\nmodule-config: %q\n", value)
	return atomicWrite(m.Cfg.ModuleConfigECS, content, 0o644)
}

func (m *Manager) writeIPv6(enable bool) error {
	original, err := os.ReadFile(m.Cfg.UnboundConfig)
	if err != nil {
		return err
	}
	content := string(original)
	doIP6 := "no"
	if enable {
		doIP6 = "yes"
	}
	// Config alias-resolver memakai interface-automatic: yes — unbound bind semua
	// alamat (IPv4+IPv6) otomatis, jadi toggle cukup mengubah do-ip6. Manipulasi
	// baris `interface: ::0` lama sudah tidak relevan (tidak ada baris interface:).
	content = reDoIP6.ReplaceAllString(content, "${1}do-ip6: "+doIP6)
	return atomicWrite(m.Cfg.UnboundConfig, content, 0o644)
}

// writeTimer menulis drop-in timer dan melaporkan apakah isinya berubah.
// Baris kosong `OnUnitActiveSec=` WAJIB ada: drop-in systemd bersifat aditif,
// jadi tanpa reset nilai dari unit dasar (1h) tetap aktif dan timer memakai
// jadwal paling awal — interval dashboard tidak berlaku.
//
// `OnActiveSec` ikut ditulis sebagai jaring pengaman. Basis OnUnitActiveSec
// adalah waktu AKTIVASI service, yang belum ada tepat setelah timer di-restart
// (simpan setelan) atau setelah reboot; OnBootSec pun dibuang systemd bila
// stamp Persistent=true dari boot sebelumnya terbaca. Akibatnya timer berakhir
// `active (elapsed)` dengan NextElapseUSecMonotonic=infinity dan tidak pernah
// jalan lagi (verified systemd 257). OnActiveSec berbasis aktivasi TIMER,
// sehingga selalu menghasilkan jadwal berikutnya; setelah run pertama,
// OnUnitActiveSec mengambil alih pengulangan.
func (m *Manager) writeTimer(minutes int) (bool, error) {
	content := fmt.Sprintf("[Timer]\nOnUnitActiveSec=\nOnUnitActiveSec=%dmin\nOnActiveSec=%dmin\n", minutes, minutes)
	if readOrEmpty(m.Cfg.UpdaterOverride) == content {
		return false, nil
	}
	return true, atomicWrite(m.Cfg.UpdaterOverride, content, 0o644)
}

type backupEntry struct {
	exists bool
	data   []byte
	mode   os.FileMode
}

func (m *Manager) managedFiles() []string {
	all := []string{
		m.Cfg.WhitelistConfig, m.Cfg.ACLConfig, m.Cfg.BlockConfig, m.Cfg.HostsConfig,
		m.Cfg.ForwarderConfig, m.Cfg.SafesearchZonefile, m.Cfg.ModuleConfig,
		m.Cfg.ModuleConfigECS, m.Cfg.RateLimitConfig, m.Cfg.UnboundConfig, m.Cfg.UpdaterOverride,
		m.Cfg.AliasResolverList,
	}
	// Path kosong (config minimal di test / instalasi lama) dilewati: kalau
	// tidak, restore() mencoba menulis ke "" dan seluruh Apply gagal.
	out := make([]string, 0, len(all))
	for _, path := range all {
		if strings.TrimSpace(path) != "" {
			out = append(out, path)
		}
	}
	return out
}

func (m *Manager) backup() map[string]backupEntry {
	out := map[string]backupEntry{}
	for _, path := range m.managedFiles() {
		info, err := os.Stat(path)
		if err != nil {
			out[path] = backupEntry{}
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		out[path] = backupEntry{exists: true, data: data, mode: info.Mode().Perm()}
	}
	return out
}

func (m *Manager) restore(backup map[string]backupEntry) {
	for path, entry := range backup {
		if !entry.exists {
			os.Remove(path)
			continue
		}
		_ = atomicWrite(path, string(entry.data), entry.mode)
	}
}

func (m *Manager) reload() error {
	// Jangan restart service: dnstrust-admin-lite Requires=dnstrust-unbound,
	// sehingga restart unbound ikut memutus request dashboard. unbound-control
	// reload membaca ulang seluruh config + include, lalu melanjutkan proses.
	out, err := exec.Command(m.Cfg.UnboundControl, "-c", m.Cfg.UnboundConfig, "reload").CombinedOutput()
	if err != nil {
		return fmt.Errorf("reload unbound gagal: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

func (m *Manager) Apply(s Settings) error {
	if err := s.Validate(); err != nil {
		return err
	}
	backup := m.backup()
	safesearchBefore := readOrEmpty(m.Cfg.SafesearchConfig)
	moduleConfigBefore := readOrEmpty(m.Cfg.ModuleConfigECS)
	aliasBefore := readOrEmpty(m.Cfg.AliasResolverList)
	komdigiBefore := readOrEmpty(m.Cfg.KomdigiMastersFile)
	timerChanged := false
	writeErr := func() error {
		if err := m.writeWhitelist(s.Whitelist, s.ConfirmRemove); err != nil {
			return err
		}
		if err := m.writeACL(s.RecursiveClients, s.ConfirmRemove); err != nil {
			return err
		}
		if err := m.writeRateLimit(s.RateLimit); err != nil {
			return err
		}
		if err := m.writeBlockIPs(s.BlockIPs); err != nil {
			return err
		}
		if err := m.writeHosts(s.HostRecords); err != nil {
			return err
		}
		if err := m.writeForwardZones(s.ForwardZones); err != nil {
			return err
		}
		if err := m.writeSafeSearch(s.SafeSearchEngines); err != nil {
			return err
		}
		if err := m.writeModuleConfig(s.EnableECS, s.EnableDNSSEC); err != nil {
			return err
		}
		if err := m.writeIPv6(s.EnableIPv6); err != nil {
			return err
		}
		if err := m.writeAliasResolverIPs(s.AliasResolverIPs); err != nil {
			return err
		}
		if err := m.writeKomdigiMasters(s.KomdigiMasters); err != nil {
			return err
		}
		if err := m.ensureClauseIncludes(); err != nil {
			return err
		}
		if err := m.EnsureIncludes(); err != nil {
			return err
		}
		changed, err := m.writeTimer(s.UpdateIntervalMinutes)
		timerChanged = changed
		return err
	}()
	if writeErr != nil {
		m.restore(backup)
		return writeErr
	}

	if out, err := exec.Command(m.Cfg.UnboundCheckconf, m.Cfg.UnboundConfig).CombinedOutput(); err != nil {
		m.restore(backup)
		_ = m.reload()
		return fmt.Errorf("unbound-checkconf gagal: %s", strings.TrimSpace(string(out)))
	}
	if err := m.reload(); err != nil {
		m.restore(backup)
		_ = m.reload()
		return err
	}
	// Perubahan module-config (validator/subnetcache) dan policy RPZ hanya
	// berlaku untuk jawaban berikutnya. Jawaban lama masih tersimpan di cache
	// (serve-expired memperpanjang umurnya), sehingga domain DNSSEC-bogus tetap
	// tampak resolve setelah validator dinyalakan. Bersihkan cache agar policy
	// langsung berlaku.
	if readOrEmpty(m.Cfg.SafesearchConfig) != safesearchBefore || readOrEmpty(m.Cfg.ModuleConfigECS) != moduleConfigBefore {
		if out, err := exec.Command(m.Cfg.UnboundControl, "-c", m.Cfg.UnboundConfig, "flush_zone", ".").CombinedOutput(); err != nil {
			log.Printf("flush cache setelah perubahan policy gagal: %v %s", err, strings.TrimSpace(string(out)))
		}
	}
	// Alias resolver: perubahan daftar IP membutuhkan helper untuk menyesuaikan
	// alias loopback (pasang yang baru, lepas yang di-exclude). Restart unbound
	// ditangani action queue di web.go, bukan di sini (dashboard Requires=unbound).
	if readOrEmpty(m.Cfg.AliasResolverList) != aliasBefore {
		if out, err := exec.Command(m.Cfg.AliasResolverHelper, "start").CombinedOutput(); err != nil {
			return fmt.Errorf("terapkan alias resolver gagal: %s", strings.TrimSpace(string(out)))
		}
	}
	// Daftar master Komdigi berubah: picu satu siklus sync supaya status kedua
	// IP ter-refresh dan daftar baru langsung dipakai (timer 15 menit terlalu lama
	// untuk umpan balik UI). Kegagalan memicu tidak membatalkan penyimpanan.
	if readOrEmpty(m.Cfg.KomdigiMastersFile) != komdigiBefore {
		if out, err := execCommand("systemctl", "start", "--no-block", m.Cfg.KomdigiSyncService).CombinedOutput(); err != nil {
			log.Printf("picu %s gagal: %v %s", m.Cfg.KomdigiSyncService, err, strings.TrimSpace(string(out)))
		}
	}
	// Timer hanya disentuh bila interval berubah. Restart timer pada setiap
	// penyimpanan settings membuat StartLimitBurst systemd (5 start/10s) bisa
	// terlampaui saat user menyimpan beberapa field berurutan → unit masuk
	// status failed dan update blacklist berhenti tanpa terlihat di UI.
	if !timerChanged {
		return nil
	}
	_, _ = execCommand("systemctl", "daemon-reload").Output()
	out, err := execCommand("systemctl", "restart", m.Cfg.UpdaterTimer).CombinedOutput()
	if err != nil {
		if strings.Contains(string(out), "start-limit-hit") {
			_, _ = execCommand("systemctl", "reset-failed", m.Cfg.UpdaterTimer).Output()
			out, err = execCommand("systemctl", "restart", m.Cfg.UpdaterTimer).CombinedOutput()
		}
		if err != nil {
			return fmt.Errorf("restart timer gagal: %s", strings.TrimSpace(string(out)))
		}
	}
	// Kode keluar restart belum membuktikan ada jadwal: tanpa basis aktivasi
	// service, systemd berakhir active (elapsed) dengan
	// NextElapseUSecMonotonic=infinity dan update tidak pernah jalan walau
	// dashboard melaporkan "tersimpan". Verifikasi jadwalnya, lalu pulihkan.
	next, nextErr := m.NextElapse()
	if nextErr != nil || next.IsZero() {
		if startErr := execCommand("systemctl", "start", "--no-block", m.Cfg.UpdaterService).Run(); startErr != nil {
			return fmt.Errorf("timer %s tanpa jadwal dan run pemulihan gagal dipicu: %s", m.Cfg.UpdaterTimer, startErr)
		}
		next, nextErr = m.NextElapse()
		if nextErr != nil || next.IsZero() {
			return fmt.Errorf("timer %s tetap tanpa jadwal setelah run pemulihan (cek: systemctl status %s)", m.Cfg.UpdaterTimer, m.Cfg.UpdaterTimer)
		}
		log.Printf("timer %s dipulihkan: run pemulihan dipicu, jadwal berikutnya %s", m.Cfg.UpdaterTimer, next.Format(time.RFC3339))
	}
	log.Printf("timer %s terverifikasi: run berikutnya %s (interval %d menit)", m.Cfg.UpdaterTimer, next.Format(time.RFC3339), s.UpdateIntervalMinutes)
	return nil
}

// NextElapse membaca jadwal berikutnya langsung dari systemd (`list-timers`
// mengirim field `next` dalam mikrodetik epoch). Dipakai Apply untuk memastikan
// restart timer benar-benar menghasilkan jadwal, bukan sekadar status "active".
func (m *Manager) NextElapse() (time.Time, error) {
	out, err := execCommand("systemctl", "list-timers", m.Cfg.UpdaterTimer, "--output=json", "--no-legend").Output()
	if err != nil {
		return time.Time{}, err
	}
	return parseTimerNext(out)
}

func parseTimerNext(out []byte) (time.Time, error) {
	var items []struct {
		Next *int64 `json:"next"`
	}
	if err := json.Unmarshal(out, &items); err != nil {
		return time.Time{}, err
	}
	for _, item := range items {
		if item.Next == nil || *item.Next <= 0 {
			continue
		}
		return time.UnixMicro(*item.Next).UTC(), nil
	}
	return time.Time{}, errNoTimerSchedule
}

func (m *Manager) ApplyPartial(change func(*Settings)) (Settings, error) {
	s, err := m.Settings()
	if err != nil {
		return s, err
	}
	change(&s)
	if err := m.Apply(s); err != nil {
		return s, err
	}
	return s, nil
}

func Timestamp() string { return time.Now().UTC().Format(time.RFC3339) }

// MergeJSON menerapkan hanya field yang dikirim klien, sehingga menyimpan satu
// halaman tidak menimpa setelan halaman lain (ECS/IPv6/forward-zone).
func MergeJSON(current Settings, raw []byte) (Settings, error) {
	var values map[string]json.RawMessage
	if err := json.Unmarshal(raw, &values); err != nil {
		return current, err
	}
	for key, value := range values {
		var err error
		switch key {
		case "update_interval_minutes":
			err = json.Unmarshal(value, &current.UpdateIntervalMinutes)
		case "whitelist":
			err = json.Unmarshal(value, &current.Whitelist)
		case "recursive_clients":
			err = json.Unmarshal(value, &current.RecursiveClients)
		case "safesearch_engines":
			err = json.Unmarshal(value, &current.SafeSearchEngines)
		case "block_ips":
			err = json.Unmarshal(value, &current.BlockIPs)
		case "host_records":
			err = json.Unmarshal(value, &current.HostRecords)
		case "ecs_enabled":
			err = json.Unmarshal(value, &current.EnableECS)
		case "ipv6_enabled":
			err = json.Unmarshal(value, &current.EnableIPv6)
		case "dnssec_enabled":
			err = json.Unmarshal(value, &current.EnableDNSSEC)
		case "forward_zones":
			err = json.Unmarshal(value, &current.ForwardZones)
		case "alias_resolver_ips":
			err = json.Unmarshal(value, &current.AliasResolverIPs)
		case "komdigi_masters":
			err = json.Unmarshal(value, &current.KomdigiMasters)
		case "rate_limit":
			err = json.Unmarshal(value, &current.RateLimit)
		case "confirm_remove":
			err = json.Unmarshal(value, &current.ConfirmRemove)
		default:
			// Field tak dikenal sebelumnya diabaikan diam-diam, sehingga API
			// membalas 200 seolah tersimpan padahal tidak berefek apa pun.
			return current, fmt.Errorf("field tidak dikenal: %s", key)
		}
		if err != nil {
			return current, err
		}
	}
	return current, nil
}
