package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newNftablesServer(t *testing.T) *Server {
	t.Helper()
	server := newLoginServer(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "nftables.conf")
	if err := os.WriteFile(path, []byte("#!/usr/sbin/nft -f\nflush ruleset\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	server.cfg.NftablesConfig = path
	return server
}

func stubNftSyntax(t *testing.T, check func(path, content string) error) {
	t.Helper()
	orig := checkNftablesSyntaxFunc
	checkNftablesSyntaxFunc = check
	t.Cleanup(func() { checkNftablesSyntaxFunc = orig })
}

func TestNftablesViewReturnsContentAndValidity(t *testing.T) {
	server := newNftablesServer(t)
	stubNftSyntax(t, func(string, string) error { return nil })
	rec := httptest.NewRecorder()
	server.handleNftables(rec, httptest.NewRequest(http.MethodGet, "/api/network/nftables", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	var view map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &view); err != nil {
		t.Fatal(err)
	}
	if view["path"] != server.cfg.NftablesConfig {
		t.Fatalf("path = %v", view["path"])
	}
	if !strings.Contains(fmt.Sprint(view["content"]), "flush ruleset") {
		t.Fatalf("content = %v", view["content"])
	}
	if view["valid"] != true {
		t.Fatalf("valid = %v", view["valid"])
	}
}

// bodySettings membuat payload settings dari default + mutasi.
func settingsPayload(mutate func(*NftablesSettings)) map[string]any {
	settings := defaultNftablesSettings()
	if mutate != nil {
		mutate(&settings)
	}
	return map[string]any{"settings": settings, "apply": false}
}

func TestNftablesSaveWritesBackupAndFile(t *testing.T) {
	server := newNftablesServer(t)
	stubNftSyntax(t, func(string, string) error { return nil })
	body, _ := json.Marshal(settingsPayload(func(s *NftablesSettings) {
		s.TCPNewPerMinute = 77
		s.TCPBurst = 10
	}))
	rec := httptest.NewRecorder()
	server.handleNftables(rec, httptest.NewRequest(http.MethodPost, "/api/network/nftables", strings.NewReader(string(body))))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	onDisk, err := os.ReadFile(server.cfg.NftablesConfig)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(onDisk), "limit rate over 77/minute burst 10 packets") ||
		!strings.Contains(string(onDisk), "policy accept;") {
		t.Fatalf("isi berkas nftables tidak sesuai:\n%s", onDisk)
	}
	info, err := os.Stat(server.cfg.NftablesConfig)
	if err != nil || info.Mode().Perm() != 0o644 {
		t.Fatalf("mode berkas harus 0644: %v %v", err, info)
	}
	backups, _ := filepath.Glob(server.cfg.NftablesConfig + ".bak.*")
	if len(backups) != 1 {
		t.Fatalf("backup = %d, mau 1", len(backups))
	}
}

func TestNftablesSaveRejectsInvalidSyntax(t *testing.T) {
	server := newNftablesServer(t)
	stubNftSyntax(t, func(string, string) error {
		return fmt.Errorf("konfigurasi nftables tidak valid: syntax error")
	})
	before, _ := os.ReadFile(server.cfg.NftablesConfig)
	body, _ := json.Marshal(settingsPayload(nil))
	rec := httptest.NewRecorder()
	server.handleNftables(rec, httptest.NewRequest(http.MethodPost, "/api/network/nftables", strings.NewReader(string(body))))
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status %d, mau 422", rec.Code)
	}
	after, _ := os.ReadFile(server.cfg.NftablesConfig)
	if string(after) != string(before) {
		t.Fatal("berkas berubah padahal syntax invalid")
	}
}

func TestNftablesSaveRequiresSettingsAndValidatesPorts(t *testing.T) {
	server := newNftablesServer(t)
	stubNftSyntax(t, func(string, string) error { return nil })
	// Jalur raw content sudah dinonaktifkan.
	for name, payload := range map[string]string{
		"raw content": `{"content":"#!/usr/sbin/nft -f\nflush ruleset\n"}`,
		"body kosong": `{}`,
	} {
		rec := httptest.NewRecorder()
		server.handleNftables(rec, httptest.NewRequest(http.MethodPost, "/api/network/nftables", strings.NewReader(payload)))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: status %d, mau 400", name, rec.Code)
		}
	}
	badPort, _ := json.Marshal(settingsPayload(func(s *NftablesSettings) { s.TCPPorts = []int{70000} }))
	rec := httptest.NewRecorder()
	server.handleNftables(rec, httptest.NewRequest(http.MethodPost, "/api/network/nftables", strings.NewReader(string(badPort))))
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("port invalid status %d, mau 422", rec.Code)
	}
	negativeRate, _ := json.Marshal(settingsPayload(func(s *NftablesSettings) { s.UDPPerSecond = -1 }))
	rec = httptest.NewRecorder()
	server.handleNftables(rec, httptest.NewRequest(http.MethodPost, "/api/network/nftables", strings.NewReader(string(negativeRate))))
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("rate negatif status %d, mau 422", rec.Code)
	}
}

func TestRenderNftablesDefaultPolicyAcceptAndRateLimits(t *testing.T) {
	out := renderNftables(defaultNftablesSettings())
	for _, want := range []string{
		"flush ruleset",
		"type filter hook input priority filter; policy accept;",
		"ip saddr @exempt_v4 accept",
		"ip6 saddr @exempt_v6 accept",
		"set exempt_v4", "127.0.0.0/8",
		"set exempt_v6", "::1/128",
		"set meter_tcp_v4", "set meter_tcp_v6",
		"set meter_udp_v4", "set meter_udp_v6",
		"set meter_icmp_v4", "set meter_icmp_v6",
		"set ban_tcp_v4", "set ban_udp_v4", "set ban_icmp_v4",
		"set ban_tcp_v6", "set ban_udp_v6", "set ban_icmp_v6",
		"meta l4proto udp ip saddr @ban_udp_v4 drop", "meta l4proto udp ip6 saddr @ban_udp_v6 drop",
		"meta l4proto tcp ip saddr @ban_tcp_v4 drop", "icmp type echo-request ip saddr @ban_icmp_v4 drop",
		"add @ban_udp_v4 { ip saddr }", "add @ban_tcp_v4 { ip saddr }", "add @ban_icmp_v4 { ip saddr }",
		"add @ban_udp_v6 { ip6 saddr }",
		"counter drop",
		"limit rate over 60/minute burst 20 packets",
		"limit rate over 500/second burst 200 packets",
		"limit rate over 10/second burst 5 packets",
		"timeout 15m",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("ruleset tidak memuat %q:\n%s", want, out)
		}
	}
	// Set rl_* adalah meter per IP; membership rule akan men-drop semua klien.
	for _, forbidden := range []string{
		"ip saddr @rl_tcp_v4 drop", "ip6 saddr @rl_udp_v6 drop",
		"tcp dport { 53, 179, 2244, 9080 } accept",
	} {
		if strings.Contains(out, forbidden) {
			t.Fatalf("ruleset memuat aturan yang salah %q:\n%s", forbidden, out)
		}
	}
}

func TestRenderNftablesWithoutRateLimits(t *testing.T) {
	settings := defaultNftablesSettings()
	settings.DefaultPolicy = "drop"
	settings.TCPNewPerMinute = 0
	settings.UDPPerSecond = 0
	settings.ICMPPerSecond = 0
	out := renderNftables(settings)
	if !strings.Contains(out, "policy drop;") {
		t.Fatal("policy drop hilang")
	}
	if strings.Contains(out, "meter_") || strings.Contains(out, "@ban_v") || strings.Contains(out, "limit rate") {
		t.Fatalf("rate limit masih muncul padahal semua 0:\n%s", out)
	}
	// Allowlist tetap ada walau rate limit dimatikan.
	for _, want := range []string{
		"tcp dport { 53, 179, 2244, 9080 } accept",
		"udp dport { 53 } accept",
		"icmp type echo-request accept",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("allowlist drop tidak memuat %q:\n%s", want, out)
		}
	}
}

// Trafik pelanggan ke IP publik yang di-hijack (8.8.8.8/1.1.1.1) ikut masuk
// host; rate limit wajib dibatasi ke port layanan + ICMP ke IP non-alias.
// Allowlist echo tetap menerima ping ke IP alias selama sumber tidak di-ban.
func TestRenderNftablesScopesLimitsAndExcludesAliases(t *testing.T) {
	settings := defaultNftablesSettings()
	settings.DefaultPolicy = "drop"
	out := renderNftablesWithAliases(settings, []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"})
	for _, want := range []string{
		"icmp type echo-request ip daddr != { 1.1.1.1, 8.8.8.8 } ip saddr != @exempt_v4 update @meter_icmp_v4",
		"icmpv6 type echo-request ip6 daddr != { 2606:4700:4700::1111 } ip6 saddr != @exempt_v6 update @meter_icmp_v6",
		"meta l4proto udp udp dport { 53 } ip saddr != @exempt_v4 update @meter_udp_v4",
		"tcp flags syn ct state new tcp dport { 53, 179, 2244, 9080 } ip saddr != @exempt_v4 update @meter_tcp_v4",
		"icmp type echo-request accept",
		"icmpv6 type echo-request accept",
		"tcp dport { 53, 179, 2244, 9080 } accept",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("ruleset tidak memuat %q:\n%s", want, out)
		}
	}
	for _, forbidden := range []string{
		"icmp type echo-request ip daddr != { 1.1.1.1, 8.8.8.8 } accept",
		"icmpv6 type echo-request ip6 daddr != { 2606:4700:4700::1111 } accept",
	} {
		if strings.Contains(out, forbidden) {
			t.Fatalf("allowlist echo tidak boleh mengecualikan IP alias %q:\n%s", forbidden, out)
		}
	}
	withoutAliases := renderNftables(settings)
	if strings.Contains(withoutAliases, "daddr != ") {
		t.Fatalf("tanpa alias seharusnya tidak ada daddr !=:\n%s", withoutAliases)
	}
}

// Port listing dari form: custom, dedupe/urut, kosong = semua port, dan nilai
// di luar 1..65535 ditolak.
func TestNftablesPortListSettings(t *testing.T) {
	settings := defaultNftablesSettings()
	settings.DefaultPolicy = "drop"
	settings.TCPPorts = []int{443, 22, 443}
	settings.UDPPorts = []int{123, 53}
	if err := validateNftablesSettings(&settings); err != nil {
		t.Fatalf("port custom ditolak: %v", err)
	}
	if strings.Join([]string{fmt.Sprint(settings.TCPPorts)}, "") != "[22 443]" {
		t.Fatalf("tcp_ports tidak dinormalisasi: %v", settings.TCPPorts)
	}
	out := renderNftables(settings)
	for _, want := range []string{
		"tcp flags syn ct state new tcp dport { 22, 443 } ip saddr != @exempt_v4 update @meter_tcp_v4",
		"meta l4proto udp udp dport { 53, 123 } ip saddr != @exempt_v4 update @meter_udp_v4",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("ruleset tidak memuat %q:\n%s", want, out)
		}
	}
	// Kosong = semua port (tanpa match dport).
	allPorts := defaultNftablesSettings()
	allPorts.DefaultPolicy = "drop"
	allPorts.TCPPorts = []int{}
	allPorts.UDPPorts = []int{}
	if err := validateNftablesSettings(&allPorts); err != nil {
		t.Fatalf("port kosong ditolak: %v", err)
	}
	out = renderNftables(allPorts)
	if strings.Contains(out, "tcp dport") || strings.Contains(out, "udp dport") {
		t.Fatalf("daftar kosong seharusnya tanpa match dport:\n%s", out)
	}
	if !strings.Contains(out, "tcp flags syn ct state new ip saddr != @exempt_v4 update @meter_tcp_v4") ||
		!strings.Contains(out, "meta l4proto udp ip saddr != @exempt_v4 update @meter_udp_v4") {
		t.Fatalf("rule tanpa dport tidak ditemukan:\n%s", out)
	}
	for _, bad := range [][]int{{0}, {65536}, {-1}} {
		invalid := defaultNftablesSettings()
		invalid.TCPPorts = bad
		if err := validateNftablesSettings(&invalid); err == nil {
			t.Fatalf("tcp_ports %v seharusnya ditolak", bad)
		}
		invalid = defaultNftablesSettings()
		invalid.UDPPorts = bad
		if err := validateNftablesSettings(&invalid); err == nil {
			t.Fatalf("udp_ports %v seharusnya ditolak", bad)
		}
	}
	tooMany := defaultNftablesSettings()
	for port := 1; port <= 257; port++ {
		tooMany.TCPPorts = append(tooMany.TCPPorts, port)
	}
	if err := validateNftablesSettings(&tooMany); err == nil {
		t.Fatal("daftar >256 port seharusnya ditolak")
	}
}

func TestNftablesDefaultPolicyDropAndAccept(t *testing.T) {
	if d := defaultNftablesSettings(); d.DefaultPolicy != "accept" {
		t.Fatalf("default policy = %q, mau accept", d.DefaultPolicy)
	}
	settings := defaultNftablesSettings()
	out := renderNftables(settings)
	if !strings.Contains(out, "policy accept;") || strings.Contains(out, "tcp dport { 53, 179, 2244, 9080 } accept") {
		t.Fatalf("render accept tidak sesuai: %s", out)
	}
	// Policy drop: allowlist eksplisit + ICMP echo untuk semua tujuan.
	drop := defaultNftablesSettings()
	drop.DefaultPolicy = "drop"
	if err := validateNftablesSettings(&drop); err != nil {
		t.Fatalf("policy drop ditolak: %v", err)
	}
	out = renderNftables(drop)
	if !strings.Contains(out, "policy drop;") || !strings.Contains(out, "tcp dport { 53, 179, 2244, 9080 } accept") {
		t.Fatalf("policy drop tidak dirender: %s", out)
	}
	if !strings.Contains(out, "icmp type echo-request accept") {
		t.Fatalf("drop mode harus menerima echo ke semua tujuan: %s", out)
	}
	bad := defaultNftablesSettings()
	bad.DefaultPolicy = "permit"
	if err := validateNftablesSettings(&bad); err == nil {
		t.Fatal("default_policy tidak dikenal seharusnya ditolak")
	}
}

func TestValidateNftablesSettings(t *testing.T) {
	valid := defaultNftablesSettings()
	if err := validateNftablesSettings(&valid); err != nil {
		t.Fatalf("default ditolak: %v", err)
	}
	cases := map[string]func(*NftablesSettings){
		"cidr invalid": func(s *NftablesSettings) { s.ExemptCIDRs = []string{"bukan-cidr"} },
		"tcp negatif":  func(s *NftablesSettings) { s.TCPNewPerMinute = -1 },
		"burst nol":    func(s *NftablesSettings) { s.TCPBurst = 0 },
		"timeout nol":  func(s *NftablesSettings) { s.BanTimeoutMinutes = 0 },
	}
	for name, mutate := range cases {
		settings := defaultNftablesSettings()
		mutate(&settings)
		if err := validateNftablesSettings(&settings); err == nil {
			t.Errorf("%s: seharusnya ditolak", name)
		}
	}
}

func TestNftablesSaveSettingsEndpoint(t *testing.T) {
	server := newNftablesServer(t)
	stubNftSyntax(t, func(string, string) error { return nil })
	body, _ := json.Marshal(map[string]any{"settings": map[string]any{
		"tcp_new_per_minute": 30, "tcp_burst": 10,
		"udp_per_second": 250, "udp_burst": 50,
		"icmp_per_second": 5, "icmp_burst": 3,
		"ban_timeout_minutes": 20,
		"exempt_cidrs":        []string{"127.0.0.0/8", "10.0.0.0/8"},
	}, "apply": false})
	rec := httptest.NewRecorder()
	server.handleNftables(rec, httptest.NewRequest(http.MethodPost, "/api/network/nftables", strings.NewReader(string(body))))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	onDisk, err := os.ReadFile(server.cfg.NftablesConfig)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"limit rate over 30/minute burst 10 packets", "limit rate over 250/second burst 50 packets", "timeout 20m", "10.0.0.0/8"} {
		if !strings.Contains(string(onDisk), want) {
			t.Fatalf("berkas nftables tidak memuat %q:\n%s", want, onDisk)
		}
	}
	saved := server.loadNftablesSettings()
	if saved.TCPNewPerMinute != 30 || saved.BanTimeoutMinutes != 20 {
		t.Fatalf("settings tersimpan salah: %#v", saved)
	}
	// Perubahan nftables wajib tercatat di Activity log beserta ringkasan settings.
	logged := false
	for _, item := range server.actions.List() {
		if item.Action == "nftables_change" && item.Status == "success" {
			logged = true
			if !strings.Contains(item.Detail, "tcp=30/m") || !strings.Contains(item.Detail, "timeout=20m") {
				t.Fatalf("detail activity log tidak memuat ringkasan settings: %q", item.Detail)
			}
		}
	}
	if !logged {
		t.Fatal("aksi nftables_change tidak tercatat di Activity log")
	}
}

// Toggle enable/disable: memicu systemctl enable/disable --now, memverifikasi
// state akhir, dan mencatat nftables_service di Activity log.
func TestNftablesToggleEnableDisableRecordsActivity(t *testing.T) {
	server := newNftablesServer(t)
	stubNftSyntax(t, func(string, string) error { return nil })
	origSystemctl := systemctlCommand
	t.Cleanup(func() { systemctlCommand = origSystemctl })
	state := "inactive"
	unit := "disabled"
	var calls []string
	systemctlCommand = func(args ...string) ([]byte, error) {
		calls = append(calls, strings.Join(args, " "))
		switch {
		case len(args) >= 2 && args[0] == "is-active":
			return []byte(state + "\n"), nil
		case len(args) >= 2 && args[0] == "is-enabled":
			return []byte(unit + "\n"), nil
		case len(args) >= 2 && args[0] == "enable":
			state, unit = "active", "enabled"
			return nil, nil
		case len(args) >= 2 && args[0] == "disable":
			state, unit = "inactive", "disabled"
			return nil, nil
		}
		return nil, fmt.Errorf("perintah tidak diharapkan: %v", args)
	}
	// Enable
	body, _ := json.Marshal(map[string]any{"enabled": true})
	rec := httptest.NewRecorder()
	server.handleNftablesService(rec, httptest.NewRequest(http.MethodPost, "/api/network/nftables/service", strings.NewReader(string(body))))
	if rec.Code != http.StatusOK {
		t.Fatalf("enable status %d: %s", rec.Code, rec.Body.String())
	}
	if state != "active" || unit != "enabled" {
		t.Fatalf("state setelah enable: %s/%s", state, unit)
	}
	// Disable
	body, _ = json.Marshal(map[string]any{"enabled": false})
	rec = httptest.NewRecorder()
	server.handleNftablesService(rec, httptest.NewRequest(http.MethodPost, "/api/network/nftables/service", strings.NewReader(string(body))))
	if rec.Code != http.StatusOK {
		t.Fatalf("disable status %d: %s", rec.Code, rec.Body.String())
	}
	if state != "inactive" || unit != "disabled" {
		t.Fatalf("state setelah disable: %s/%s", state, unit)
	}
	joined := strings.Join(calls, "; ")
	for _, want := range []string{"enable --now nftables.service", "disable --now nftables.service"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("systemctl tidak dipanggil dengan %q: %s", want, joined)
		}
	}
	count := 0
	for _, item := range server.actions.List() {
		if item.Action == "nftables_service" && item.Status == "success" {
			count++
		}
	}
	if count != 2 {
		t.Fatalf("aksi nftables_service = %d, mau 2", count)
	}
	// Kegagalan systemctl tercatat error dan handler membalas 422.
	systemctlCommand = func(args ...string) ([]byte, error) {
		return []byte("Failed to enable unit"), fmt.Errorf("exit status 1")
	}
	body, _ = json.Marshal(map[string]any{"enabled": true})
	rec = httptest.NewRecorder()
	server.handleNftablesService(rec, httptest.NewRequest(http.MethodPost, "/api/network/nftables/service", strings.NewReader(string(body))))
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("gagal enable status %d, mau 422", rec.Code)
	}
	failed := false
	for _, item := range server.actions.List() {
		if item.Action == "nftables_service" && item.Status == "error" {
			failed = true
		}
	}
	if !failed {
		t.Fatal("kegagalan nftables_service tidak tercatat")
	}
}

func TestParseBanSetElementsAndPollLogsOnce(t *testing.T) {
	server := newNftablesServer(t)
	origList := nftListSetFunc
	t.Cleanup(func() { nftListSetFunc = origList })
	empty := []byte(`{"nftables":[{"set":{"elem":[]}}]}`)
	jsonBan := []byte(`{"nftables":[{"metainfo":{"version":"1.1.3"}},{"set":{"name":"ban_udp_v4","elem":[{"elem":{"val":"203.0.113.7","expires":500}},{"elem":{"val":"198.51.100.9","expires":400}}]}}]}`)
	nftListSetFunc = func(name string) ([]byte, error) {
		if name == "ban_udp_v4" {
			return jsonBan, nil
		}
		return empty, nil
	}
	server.pollNftablesBans()
	server.pollNftablesBans() // poll kedua tidak boleh mencatat ulang IP yang sama
	items := server.actions.List()
	count := 0
	found := map[string]bool{}
	for _, item := range items {
		if item.Action != "nftables_ban" {
			continue
		}
		count++
		if item.Status != "warning" {
			t.Fatalf("status aksi nftables_ban = %q, mau warning", item.Status)
		}
		if !strings.Contains(item.Detail, "proto=udp") || !strings.Contains(item.Detail, "set=ban_udp_v4") {
			t.Fatalf("detail tidak memuat proto/set: %q", item.Detail)
		}
		for _, want := range []string{"203.0.113.7", "198.51.100.9"} {
			if strings.Contains(item.Detail, "ip="+want) {
				found[want] = true
			}
		}
	}
	if count != 2 {
		t.Fatalf("aksi nftables_ban = %d, mau 2: %#v", count, items)
	}
	if !found["203.0.113.7"] || !found["198.51.100.9"] {
		t.Fatalf("detail IP tidak lengkap: %#v", items)
	}
	// Set kosong -> known dihapus; saat IP muncul lagi harus dicatat lagi.
	jsonBan = []byte(`{"nftables":[{"set":{"name":"ban_udp_v4","elem":[]}}]}`)
	server.pollNftablesBans()
	jsonBan = []byte(`{"nftables":[{"set":{"name":"ban_udp_v4","elem":[{"elem":{"val":"203.0.113.7"}}]}}]}`)
	server.pollNftablesBans()
	again := 0
	for _, item := range server.actions.List() {
		if item.Action == "nftables_ban" && strings.Contains(item.Detail, "ip=203.0.113.7") {
			again++
		}
	}
	if again != 2 {
		t.Fatalf("ban ulang setelah keluar set tidak tercatat ulang: %d", again)
	}
}

func TestNftablesAliasChangeSync(t *testing.T) {
	server := newNftablesServer(t)
	stubNftSyntax(t, func(string, string) error { return nil })
	origSystemctl := systemctlCommand
	t.Cleanup(func() { systemctlCommand = origSystemctl })
	systemctlCommand = func(args ...string) ([]byte, error) {
		if len(args) >= 2 && args[0] == "is-active" {
			return []byte("inactive\n"), fmt.Errorf("exit status 3")
		}
		return nil, nil
	}
	aliasPath := filepath.Join(t.TempDir(), "alias-resolver.ips")
	if err := os.WriteFile(aliasPath, []byte("# alias\n8.8.8.8\n2606:4700:4700::1111\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	server.cfg.AliasResolverList = aliasPath
	// Tulis settings awal supaya render memakai default + alias baru.
	if err := server.saveNftablesSettings(defaultNftablesSettings()); err != nil {
		t.Fatal(err)
	}
	reloaded, err := server.syncNftablesAfterAliasChange()
	if err != nil {
		t.Fatalf("sync gagal: %v", err)
	}
	if reloaded {
		t.Fatal("service inactive seharusnya tidak reload")
	}
	onDisk, _ := os.ReadFile(server.cfg.NftablesConfig)
	for _, want := range []string{
		"ip daddr != { 8.8.8.8 }",
		"ip6 daddr != { 2606:4700:4700::1111 }",
	} {
		if !strings.Contains(string(onDisk), want) {
			t.Fatalf("config tidak memuat %q:\n%s", want, onDisk)
		}
	}
	backups, _ := filepath.Glob(server.cfg.NftablesConfig + ".bak.*")
	if len(backups) != 1 {
		t.Fatalf("backup setelah sinkron alias = %d, mau 1", len(backups))
	}
	// Panggilan kedua tidak menulis apa-apa lagi.
	reloaded, err = server.syncNftablesAfterAliasChange()
	if err != nil || reloaded {
		t.Fatalf("sync kedua: reloaded=%v err=%v", reloaded, err)
	}
	backups, _ = filepath.Glob(server.cfg.NftablesConfig + ".bak.*")
	if len(backups) != 1 {
		t.Fatalf("sync tanpa perubahan tidak boleh menambah backup: %d", len(backups))
	}
}

func TestNftablesRestoreValidatesNameAndRestores(t *testing.T) {
	server := newNftablesServer(t)
	stubNftSyntax(t, func(string, string) error { return nil })
	backup := server.cfg.NftablesConfig + ".bak.20260101-000000"
	old := "#!/usr/sbin/nft -f\nflush ruleset\n# old\n"
	if err := os.WriteFile(backup, []byte(old), 0o644); err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]any{"name": "../etc/shadow"})
	rec := httptest.NewRecorder()
	server.handleNftablesRestore(rec, httptest.NewRequest(http.MethodPost, "/api/network/nftables/restore", strings.NewReader(string(body))))
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("traversal status %d, mau 422", rec.Code)
	}
	body, _ = json.Marshal(map[string]any{"name": filepath.Base(backup)})
	rec = httptest.NewRecorder()
	server.handleNftablesRestore(rec, httptest.NewRequest(http.MethodPost, "/api/network/nftables/restore", strings.NewReader(string(body))))
	if rec.Code != http.StatusOK {
		t.Fatalf("restore status %d: %s", rec.Code, rec.Body.String())
	}
	onDisk, _ := os.ReadFile(server.cfg.NftablesConfig)
	if string(onDisk) != old {
		t.Fatal("isi berkas tidak kembali ke backup")
	}
}
