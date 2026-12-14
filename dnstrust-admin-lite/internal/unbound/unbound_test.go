package unbound

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"dnstrust-admin-lite/internal/config"
)

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func fixture(t *testing.T) (*Manager, string) {
	t.Helper()
	dir := t.TempDir()
	cfg := &config.Config{}
	cfg.UnboundConfig = filepath.Join(dir, "unbound.conf")
	cfg.WhitelistConfig = filepath.Join(dir, "whitelist.conf")
	cfg.ACLConfig = filepath.Join(dir, "acl.conf")
	cfg.BlockConfig = filepath.Join(dir, "lamanlabuh.conf")
	cfg.HostsConfig = filepath.Join(dir, "hosts.conf")
	cfg.ForwarderConfig = filepath.Join(dir, "forwarder.conf")
	cfg.SafesearchConfig = filepath.Join(dir, "safesearch.conf")
	cfg.SafesearchSource = filepath.Join(dir, "rpz.safesearch.source")
	cfg.SafesearchZonefile = filepath.Join(dir, "rpz.safesearch")
	cfg.ModuleConfig = filepath.Join(dir, "module-config.conf")
	_ = cfg.ModuleConfig
	cfg.ModuleConfigECS = filepath.Join(dir, "module-config-ecs.conf")
	cfg.RateLimitConfig = filepath.Join(dir, "ratelimit.conf")
	cfg.UpdaterOverride = filepath.Join(dir, "override.conf")
	cfg.AliasResolverList = filepath.Join(dir, "alias-resolver.ips")
	cfg.KomdigiMastersFile = filepath.Join(dir, "komdigi-masters.conf")
	cfg.KomdigiMetaFile = filepath.Join(dir, "komdigi.meta")
	cfg.KomdigiMastersStatus = filepath.Join(dir, "komdigi.masters")
	cfg.KomdigiAppliedAtFile = filepath.Join(dir, "komdigi.applied_at")
	cfg.KomdigiSyncService = "dnstrust-komdigi-sync.service"
	writeFile(t, cfg.KomdigiMastersFile, "# master Komdigi\n139.255.196.202\n182.23.79.202\n")

	writeFile(t, cfg.UnboundConfig, "server:\n    access-control: 127.0.0.0/8 allow\n    access-control: 10.0.0.0/8 allow\n    access-control: 0.0.0.0/0 refuse\n    do-ip6: no\n    interface: 0.0.0.0\n")
	writeFile(t, cfg.WhitelistConfig, "local-zone: \"google.com.\" whitelist\nlocal-zone: \"abuseat.org.\" whitelist\n")
	writeFile(t, cfg.ACLConfig, "access-control: 192.168.0.0/16 allow\naccess-control: 2001:db8::/32 allow\n")
	writeFile(t, cfg.BlockConfig, "local-data: \"blacklist. 60 IN A 127.0.0.1\"\n")
	writeFile(t, cfg.HostsConfig, "# Managed by DNS Trust Admin Lite.\nlocal-data: \"router.lan. 60 IN A 192.168.1.1\"\n")
	writeFile(t, cfg.ForwarderConfig, "forward-zone:\n    name: \".\"\n    forward-addr: 1.1.1.1\nforward-zone:\n    name: \"internal.lan\"\n    forward-addr: 10.0.0.1@5353\n")
	writeFile(t, cfg.SafesearchZonefile, "$TTL 128\n; force google safesearch\ngoogle.com CNAME forcesafesearch.google.com.\n; force bing safesearch\nbing.com CNAME strict.bing.com.\n")
	writeFile(t, cfg.ModuleConfigECS, "module-config: \"respip subnetcache validator iterator\"\n")
	writeFile(t, cfg.UpdaterOverride, "[Timer]\nOnUnitActiveSec=180min\n")
	writeFile(t, cfg.AliasResolverList, "# Managed by DNS Trust Admin Lite.\n8.8.8.8\n1.1.1.1\n# komentar\n\n9.9.9.9\n8.8.8.8\n")
	return New(cfg), dir
}

// Include untuk file berisi KLAUSA (forwarder.conf -> forward-zone:,
// safesearch.conf -> rpz:) harus berada paling akhir. Klausa itu menutup blok
// server:, jadi include sesudahnya (hosts.conf, module-config-ecs.conf) akan
// di-parse di level atas dan memicu "syntax error" yang menunjuk file salah —
// inilah yang membuat instalasi baru gagal di unbound-checkconf.
func TestEnsureClauseIncludesAtEnd(t *testing.T) {
	manager, dir := fixture(t)
	conf := "server:\n" +
		"    include: \"" + manager.Cfg.SafesearchConfig + "\"\n" +
		"    include: \"" + manager.Cfg.HostsConfig + "\"\n" +
		"    include: \"" + manager.Cfg.ForwarderConfig + "\"\n" +
		"    do-ip6: no\n"
	if err := os.WriteFile(manager.Cfg.UnboundConfig, []byte(conf), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := manager.ensureClauseIncludes(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(manager.Cfg.UnboundConfig)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	last := lines[len(lines)-2:]
	wantForwarder := "include: \"" + manager.Cfg.ForwarderConfig + "\""
	wantSafesearch := "include: \"" + manager.Cfg.SafesearchConfig + "\""
	if last[0] != wantForwarder || last[1] != wantSafesearch {
		t.Fatalf("include klausa tidak di akhir file: %v\n%s", last, data)
	}
	if n := strings.Count(string(data), wantForwarder); n != 1 {
		t.Fatalf("include forwarder muncul %d kali (harus 1):\n%s", n, data)
	}
	if !strings.Contains(string(data), "    include: \""+manager.Cfg.HostsConfig+"\"") {
		t.Fatalf("include hosts (server-only) harus tetap di dalam server:\n%s", data)
	}
	if again, err := os.ReadFile(filepath.Join(dir, "forwarder.conf")); err != nil || len(again) == 0 {
		t.Fatalf("writeForwardZones seharusnya ikut menulis forwarder.conf: %v", err)
	}
}

// Penanda include tidak boleh menumpuk: dulu setiap Apply menambahkan penanda
// baru tanpa membuang yang lama sehingga unbound.conf terus membesar (33 blok di
// produksi) dan setiap penyimpanan setelan mengubah file.
func TestEnsureClauseIncludesIsIdempotent(t *testing.T) {
	manager, _ := fixture(t)
	marker := "# Klausa top-level (forward-zone:/rpz:) — harus paling akhir."
	conf := "server:\n    do-ip6: no\n" +
		"\n" + marker + "\n" +
		"include: \"" + manager.Cfg.ForwarderConfig + "\"\n" +
		"include: \"" + manager.Cfg.SafesearchConfig + "\"\n" +
		"\n" + marker + "\n" +
		"include: \"" + manager.Cfg.ForwarderConfig + "\"\n" +
		"include: \"" + manager.Cfg.SafesearchConfig + "\"\n" +
		"\n" + marker + "\n" +
		"include: \"" + manager.Cfg.ForwarderConfig + "\"\n" +
		"include: \"" + manager.Cfg.SafesearchConfig + "\"\n"
	if err := os.WriteFile(manager.Cfg.UnboundConfig, []byte(conf), 0o644); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := manager.ensureClauseIncludes(); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(manager.Cfg.UnboundConfig)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if n := strings.Count(text, marker); n != 1 {
		t.Fatalf("penanda muncul %d kali (harus 1):\n%s", n, text)
	}
	if n := strings.Count(text, "include: \""+manager.Cfg.ForwarderConfig+"\""); n != 1 {
		t.Fatalf("include forwarder muncul %d kali (harus 1):\n%s", n, text)
	}
}

// Drop-in systemd bersifat aditif: tanpa baris reset, OnUnitActiveSec=1h dari
// unit dasar tetap aktif dan timer memakai jadwal paling awal, sehingga setting
// interval dari dashboard tidak pernah berlaku.
func TestWriteTimerResetsBaseSchedule(t *testing.T) {
	manager, dir := fixture(t)
	if _, err := manager.writeTimer(1440); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "override.conf"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if !strings.Contains(text, "OnUnitActiveSec=\n") {
		t.Fatalf("drop-in harus me-reset OnUnitActiveSec: %q", text)
	}
	if !strings.Contains(text, "OnUnitActiveSec=1440min") {
		t.Fatalf("drop-in tidak memuat interval baru: %q", text)
	}
	// Tanpa OnActiveSec timer bisa berakhir `active (elapsed)` (next elapse
	// infinity) setelah timer di-restart, karena OnUnitActiveSec butuh aktivasi
	// service sebagai basis. OnActiveSec berbasis aktivasi timer.
	if !strings.Contains(text, "OnActiveSec=1440min") {
		t.Fatalf("drop-in harus memuat OnActiveSec agar timer tidak mati setelah restart: %q", text)
	}
	settings, err := manager.Settings()
	if err != nil {
		t.Fatal(err)
	}
	if settings.UpdateIntervalMinutes != 1440 {
		t.Fatalf("interval terbaca = %d, mau 1440", settings.UpdateIntervalMinutes)
	}
}

// Interval yang sama tidak boleh memicu restart timer: setiap restart adalah
// satu "start" bagi systemd, dan 6 penyimpanan settings berurutan cukup untuk
// memicu StartLimitBurst -> timer failed (start-limit-hit).
func TestWriteTimerReportsChange(t *testing.T) {
	manager, _ := fixture(t)
	first, err := manager.writeTimer(1440)
	if err != nil {
		t.Fatal(err)
	}
	if !first {
		t.Fatal("penulisan pertama harus dilaporkan berubah")
	}
	second, err := manager.writeTimer(1440)
	if err != nil {
		t.Fatal(err)
	}
	if second {
		t.Fatal("nilai sama tidak boleh dilaporkan berubah (mencegah restart timer)")
	}
}

// Unbound menulis forward-addr sebagai IP@port; dulu Validate hanya menerima
// host:port sehingga forwarder "10.0.0.1@5353" (sah bagi unbound) ditolak 422.
func TestNormalizeForwardAddrAcceptsAtPort(t *testing.T) {
	for _, input := range []string{"10.0.0.1@5353", "10.0.0.1:5353", "1.1.1.1", "2606:4700:4700::1111"} {
		if _, err := normalizeForwardAddr(input); err != nil {
			t.Fatalf("%s harus diterima: %v", input, err)
		}
	}
	if _, err := normalizeForwardAddr("dns.example@53"); err == nil {
		t.Fatal("hostname (bukan IP) harus ditolak")
	}
	if _, err := normalizeForwardAddr("10.0.0.1@abc"); err == nil {
		t.Fatal("port non-angka harus ditolak")
	}
}

// parseTimerNext membaca field `next` (mikrodetik epoch) dari output
// `systemctl list-timers --output=json`. `next` null = timer tidak punya jadwal
// (mis. sedang berjalan atau berakhir active (elapsed)).
func TestParseTimerNext(t *testing.T) {
	next, err := parseTimerNext([]byte(`[{"next":1797030081785225,"left":43200000000,"last":1796986749148258,"unit":"unbound-blacklist-update.timer","activates":"unbound-blacklist-update.service"}]`))
	if err != nil {
		t.Fatal(err)
	}
	if next.Unix() != 1797030081 {
		t.Fatalf("next = %d, mau 1797030081", next.Unix())
	}
	if _, err := parseTimerNext([]byte(`[{"next":null,"unit":"unbound-blacklist-update.timer"}]`)); err == nil {
		t.Fatal("next null harus dianggap error (timer tanpa jadwal)")
	}
	if _, err := parseTimerNext([]byte(`[]`)); err == nil {
		t.Fatal("daftar kosong harus dianggap error (unit tidak dikenal)")
	}
}

// Apply harus memverifikasi jadwal setelah restart timer, bukan hanya kode keluar
// systemctl: timer tanpa jadwal (next null) dipulihkan dengan satu kali
// `systemctl start --no-block <updater_service>`.
func TestApplyTimerGuardRecoversMissingSchedule(t *testing.T) {
	manager, _ := fixture(t)
	manager.Cfg.UnboundCheckconf = "/usr/bin/true"
	manager.Cfg.UnboundControl = "/usr/bin/true"
	manager.Cfg.AliasResolverHelper = "/usr/bin/true"
	manager.Cfg.UpdaterTimer = "unbound-blacklist-update.timer"
	manager.Cfg.UpdaterService = "unbound-blacklist-update.service"
	manager.Cfg.SafesearchSource = manager.Cfg.SafesearchZonefile

	origExec := execCommand
	defer func() { execCommand = origExec }()
	probes := 0
	var calls []string
	execCommand = func(name string, args ...string) *exec.Cmd {
		calls = append(calls, name+" "+strings.Join(args, " "))
		if len(args) > 0 && args[0] == "list-timers" {
			probes++
			if probes == 1 {
				return exec.Command("sh", "-c", `printf '[{"next":null}]'`)
			}
			return exec.Command("sh", "-c", `printf '[{"next":1797030081785225}]'`)
		}
		return exec.Command("/usr/bin/true")
	}

	settings, err := manager.Settings()
	if err != nil {
		t.Fatal(err)
	}
	settings.UpdateIntervalMinutes = 720
	if err := manager.Apply(settings); err != nil {
		t.Fatal(err)
	}
	if probes != 2 {
		t.Fatalf("guard harus probe 2x (sebelum dan sesudah pemulihan), dapat %d", probes)
	}
	recovered := false
	for _, call := range calls {
		if strings.Contains(call, "start --no-block "+manager.Cfg.UpdaterService) {
			recovered = true
		}
	}
	if !recovered {
		t.Fatalf("run pemulihan tidak dipicu; perintah: %v", calls)
	}
}

// Bila run pemulihan pun tidak menghasilkan jadwal, Apply HARUS gagal supaya API
// membalas 422 — jangan pernah melaporkan "tersimpan" untuk timer yang mati.
func TestApplyTimerGuardFailsWhenScheduleStaysMissing(t *testing.T) {
	manager, _ := fixture(t)
	manager.Cfg.UnboundCheckconf = "/usr/bin/true"
	manager.Cfg.UnboundControl = "/usr/bin/true"
	manager.Cfg.AliasResolverHelper = "/usr/bin/true"
	manager.Cfg.UpdaterTimer = "unbound-blacklist-update.timer"
	manager.Cfg.UpdaterService = "unbound-blacklist-update.service"
	manager.Cfg.SafesearchSource = manager.Cfg.SafesearchZonefile

	origExec := execCommand
	defer func() { execCommand = origExec }()
	execCommand = func(name string, args ...string) *exec.Cmd {
		if len(args) > 0 && args[0] == "list-timers" {
			return exec.Command("sh", "-c", `printf '[{"next":null}]'`)
		}
		return exec.Command("/usr/bin/true")
	}

	settings, err := manager.Settings()
	if err != nil {
		t.Fatal(err)
	}
	settings.UpdateIntervalMinutes = 720
	err = manager.Apply(settings)
	if err == nil {
		t.Fatal("Apply harus gagal bila timer tetap tanpa jadwal")
	}
	if !strings.Contains(err.Error(), "tanpa jadwal") {
		t.Fatalf("error harus menyebut jadwal timer, dapat: %v", err)
	}
}

// SafeSearch hanya berlaku bila safesearch.conf memuat klausa rpz:. Tanpa itu,
// zonefile ditulis tetapi tidak pernah dimuat Unbound sehingga toggle tampak
// "tidak terdeteksi" walau file zona sudah benar.
func TestWriteSafeSearchTogglesRPZStanza(t *testing.T) {
	manager, dir := fixture(t)
	source := "; force google safesearch\ngoogle.com CNAME forcesafesearch.google.com.\n" +
		"; force yandex safesearch\n32.77.255.255.5.rpz-ip.rpz.safesearch.\tA\t213.180.193.56\n" +
		"; force bing safesearch\nbing.com CNAME strict.bing.com.\n"
	cfgSource := filepath.Join(dir, "rpz.source")
	if err := os.WriteFile(cfgSource, []byte(source), 0o644); err != nil {
		t.Fatal(err)
	}
	manager.Cfg.SafesearchSource = cfgSource

	if err := manager.writeSafeSearch([]string{"google"}); err != nil {
		t.Fatal(err)
	}
	conf, _ := os.ReadFile(manager.Cfg.SafesearchConfig)
	if !strings.Contains(string(conf), "rpz:") || !strings.Contains(string(conf), "zonefile:") {
		t.Fatalf("safesearch.conf harus memuat klausa rpz:\n%s", conf)
	}
	zone, _ := os.ReadFile(manager.Cfg.SafesearchZonefile)
	if !strings.Contains(string(zone), "forcesafesearch") || strings.Contains(string(zone), "strict.bing") {
		t.Fatalf("zonefile harus hanya memuat engine aktif:\n%s", zone)
	}
	// Marker dipakai Settings() untuk mendeteksi engine aktif di dashboard.
	if !strings.Contains(string(zone), "; force google safesearch") {
		t.Fatalf("zonefile harus memuat marker engine agar terdeteksi dashboard:\n%s", zone)
	}
	settings, err := manager.Settings()
	if err != nil {
		t.Fatal(err)
	}
	if len(settings.SafeSearchEngines) != 1 || settings.SafeSearchEngines[0] != "google" {
		t.Fatalf("deteksi engine salah: %#v", settings.SafeSearchEngines)
	}

	// Trigger IP harus dipertahankan apa adanya: format RPZ-IP adalah
	// <panjang-prefix>.<ip-terbalik>.rpz-ip.<nama-zona>; mengubah label membuat
	// aturan tidak pernah cocok.
	if err := manager.writeSafeSearch([]string{"yandex"}); err != nil {
		t.Fatal(err)
	}
	zone, _ = os.ReadFile(manager.Cfg.SafesearchZonefile)
	if !strings.Contains(string(zone), "32.77.255.255.5.rpz-ip.rpz.safesearch.") {
		t.Fatalf("trigger IP harus memakai format RPZ-IP asli:\n%s", zone)
	}

	if err := manager.writeSafeSearch(nil); err != nil {
		t.Fatal(err)
	}
	conf, _ = os.ReadFile(manager.Cfg.SafesearchConfig)
	if strings.Contains(string(conf), "rpz:") {
		t.Fatalf("klausa rpz harus hilang saat semua engine mati:\n%s", conf)
	}
}

func TestSettingsParsing(t *testing.T) {
	manager, _ := fixture(t)
	settings, err := manager.Settings()
	if err != nil {
		t.Fatal(err)
	}
	if settings.UpdateIntervalMinutes != 180 {
		t.Fatalf("interval = %d", settings.UpdateIntervalMinutes)
	}
	if len(settings.Whitelist) != 2 {
		t.Fatalf("whitelist = %#v", settings.Whitelist)
	}
	if len(settings.RecursiveClients) != 4 {
		t.Fatalf("acl = %#v", settings.RecursiveClients)
	}
	if !settings.EnableECS {
		t.Fatal("ECS tidak terdeteksi")
	}
	if settings.EnableIPv6 {
		t.Fatal("IPv6 terdeteksi padahal no")
	}
	if len(settings.ForwardZones) != 2 || settings.ForwardZones[1].Name != "internal.lan" {
		t.Fatalf("forward zones = %#v", settings.ForwardZones)
	}
	if len(settings.SafeSearchEngines) != 2 {
		t.Fatalf("safesearch = %#v", settings.SafeSearchEngines)
	}
	if len(settings.HostRecords) != 1 || settings.HostRecords[0] != "192.168.1.1 router.lan" {
		t.Fatalf("hosts = %#v", settings.HostRecords)
	}
	if len(settings.BlockIPs) != 1 || settings.BlockIPs[0] != "127.0.0.1" {
		t.Fatalf("block ip = %#v", settings.BlockIPs)
	}
}

func TestNormalizeDomain(t *testing.T) {
	valid := map[string]string{
		"Example.COM.":     "example.com",
		"sub.example.id":   "sub.example.id",
		"xn--bcher-kva.de": "xn--bcher-kva.de",
		"localhost":        "localhost",
		"nas":              "nas",
	}
	for input, expected := range valid {
		got, err := NormalizeDomain(input)
		if err != nil || got != expected {
			t.Fatalf("%s -> %s, %v", input, got, err)
		}
	}
	invalid := []string{"", "-bad.com", "bad-.com", "bad_domain..com", "spasi ada.com"}
	for _, input := range invalid {
		if _, err := NormalizeDomain(input); err == nil {
			t.Fatalf("harusnya invalid: %q", input)
		}
	}
}

// Toggle DNSSEC hanya mengubah daftar modul; urutan modul unbound bersifat
// wajib (validator sebelum iterator) dan kombinasi ECS harus tetap benar.
func TestWriteModuleConfigCombinations(t *testing.T) {
	cases := []struct {
		ecs, dnssec bool
		want        string
	}{
		{false, true, "respip validator iterator"},
		{true, true, "respip subnetcache validator iterator"},
		{false, false, "respip iterator"},
		{true, false, "respip subnetcache iterator"},
	}
	for _, tc := range cases {
		manager, _ := fixture(t)
		if err := manager.writeModuleConfig(tc.ecs, tc.dnssec); err != nil {
			t.Fatalf("ecs=%v dnssec=%v: %v", tc.ecs, tc.dnssec, err)
		}
		content, err := os.ReadFile(manager.Cfg.ModuleConfigECS)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(content), `module-config: "`+tc.want+`"`) {
			t.Fatalf("ecs=%v dnssec=%v: dapat %q, mau %q", tc.ecs, tc.dnssec, content, tc.want)
		}
	}
}

func TestSettingsDetectsDNSSECAndECS(t *testing.T) {
	manager, _ := fixture(t)
	writeFile(t, manager.Cfg.ModuleConfigECS, "module-config: \"respip subnetcache validator iterator\"\n")

	settings, err := manager.Settings()
	if err != nil {
		t.Fatal(err)
	}
	if !settings.EnableDNSSEC || !settings.EnableECS {
		t.Fatalf("deteksi salah: %+v", settings)
	}

	writeFile(t, manager.Cfg.ModuleConfigECS, "module-config: \"respip subnetcache iterator\"\n")
	settings, err = manager.Settings()
	if err != nil {
		t.Fatal(err)
	}
	if settings.EnableDNSSEC {
		t.Fatalf("deteksi nonaktif salah: %+v", settings)
	}
}

// IPv6 harus terdeteksi aktif saat config memakai interface-automatic: yes
// (tidak ada baris `interface: ::0`), selama do-ip6: yes.
func TestIPv6DetectedWithInterfaceAutomatic(t *testing.T) {
	manager, _ := fixture(t)
	// config produksi alias-resolver: interface-automatic, tanpa baris interface:
	writeFile(t, manager.Cfg.UnboundConfig, "server:\n    do-ip6: yes\n    interface-automatic: yes\n")
	s, err := manager.Settings()
	if err != nil {
		t.Fatal(err)
	}
	if !s.EnableIPv6 {
		t.Fatalf("IPv6 harus terdeteksi aktif: %+v", s)
	}

	// do-ip6: no -> nonaktif walau interface-automatic ada
	writeFile(t, manager.Cfg.UnboundConfig, "server:\n    do-ip6: no\n    interface-automatic: yes\n")
	s, err = manager.Settings()
	if err != nil {
		t.Fatal(err)
	}
	if s.EnableIPv6 {
		t.Fatalf("IPv6 harus nonaktif saat do-ip6: no: %+v", s)
	}
}

// Alias resolver: parse abaikan komentar/baris kosong + dedup, dan validasi
// tolak IP tidak valid.
func TestAliasResolverIPsParsingAndValidation(t *testing.T) {
	manager, _ := fixture(t)
	settings, err := manager.Settings()
	if err != nil {
		t.Fatal(err)
	}
	// fixture: 8.8.8.8 (duplikat dibuang), 1.1.1.1, 9.9.9.9 -> 3 IP unik
	if len(settings.AliasResolverIPs) != 3 {
		t.Fatalf("alias ips = %#v", settings.AliasResolverIPs)
	}
	if settings.AliasResolverIPs[0] != "8.8.8.8" || settings.AliasResolverIPs[2] != "9.9.9.9" {
		t.Fatalf("urutan alias salah: %#v", settings.AliasResolverIPs)
	}

	settings.AliasResolverIPs = []string{"8.8.8.8", "not-an-ip"}
	if err := settings.Validate(); err == nil {
		t.Fatal("harusnya tolak IP tidak valid")
	}

	// exclude: hapus IP dari daftar lalu tulis ulang
	settings.AliasResolverIPs = []string{"1.1.1.1"}
	if err := manager.writeAliasResolverIPs(settings.AliasResolverIPs); err != nil {
		t.Fatal(err)
	}
	got := readOrEmpty(manager.Cfg.AliasResolverList)
	if strings.Contains(got, "8.8.8.8") {
		t.Fatalf("IP yang di-exclude masih tertulis: %q", got)
	}
	if !strings.Contains(got, "1.1.1.1") {
		t.Fatalf("IP tersisa tidak ditulis: %q", got)
	}
}

// Alias resolver harus menerima IPv6 (net.ParseIP family-agnostic) dan menulisnya
// apa adanya ke file state; helper yang menentukan prefix /128 vs /32.
func TestAliasResolverIPv6(t *testing.T) {
	manager, _ := fixture(t)
	// Validasi IPv6 terisolasi: fixture forward-zone memuat 10.0.0.1@5353 yang
	// (secara historis) gagal di normalizeForwardAddr, jadi jangan jalankan
	// Validate() pada Settings penuh — cukup Settings{...} minimal.
	settings := Settings{UpdateIntervalMinutes: 60, AliasResolverIPs: []string{"2001:4860:4860::8888", "2606:4700:4700::1111"}}
	if err := settings.Validate(); err != nil {
		t.Fatalf("IPv6 valid ditolak: %v", err)
	}
	if err := manager.writeAliasResolverIPs(settings.AliasResolverIPs); err != nil {
		t.Fatal(err)
	}
	got := readOrEmpty(manager.Cfg.AliasResolverList)
	if !strings.Contains(got, "2001:4860:4860::8888") || !strings.Contains(got, "2606:4700:4700::1111") {
		t.Fatalf("IPv6 tidak tertulis: %q", got)
	}
	parsed := parseAliasResolverIPs(got)
	if len(parsed) != 2 || parsed[0] != "2001:4860:4860::8888" {
		t.Fatalf("parse IPv6 salah: %#v", parsed)
	}
}

// Master Komdigi harus bolak-balik utuh: file adalah sumber kebenaran yang juga
// dibaca script sync, jadi Settings() dan writeKomdigiMasters() wajib sepakat.
func TestKomdigiMastersRoundTrip(t *testing.T) {
	manager, _ := fixture(t)
	settings, err := manager.Settings()
	if err != nil {
		t.Fatal(err)
	}
	if len(settings.KomdigiMasters) != 2 || settings.KomdigiMasters[0] != "139.255.196.202" {
		t.Fatalf("master dari file = %v", settings.KomdigiMasters)
	}
	settings.KomdigiMasters = []string{"182.23.79.202", "10.10.10.10"}
	if err := manager.writeKomdigiMasters(settings.KomdigiMasters); err != nil {
		t.Fatal(err)
	}
	again, err := manager.Settings()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(again.KomdigiMasters, ",") != "182.23.79.202,10.10.10.10" {
		t.Fatalf("master tersimpan = %v", again.KomdigiMasters)
	}
}

// Entri bukan IP/hostname harus ditolak, bukan ditulis ke berkas yang dibaca
// dig (argumen @host di script sync).
func TestKomdigiMastersRejectInvalid(t *testing.T) {
	manager, _ := fixture(t)
	for _, bad := range []string{"1.2.3.4;reboot", "$(id)", "bukan host", "1.2.3.4 5.6.7.8"} {
		if err := manager.writeKomdigiMasters([]string{bad}); err == nil {
			t.Fatalf("entri %q seharusnya ditolak", bad)
		}
	}
	if err := manager.writeKomdigiMasters([]string{"a", "b", "c", "d", "e"}); err == nil {
		t.Fatal("lebih dari 4 master seharusnya ditolak")
	}
}

// Status dibaca dari dua berkas yang ditulis dnstrust-komdigi-sync.
func TestKomdigiStatusParsesFiles(t *testing.T) {
	manager, _ := fixture(t)
	writeFile(t, manager.Cfg.KomdigiMetaFile, strings.Join([]string{
		"serial=26121104",
		"applied_serial=26121104",
		"master=139.255.196.202",
		"mode=axfr",
		"records=20851724",
		"domains=10425862",
		"result=updated",
		"status=ok",
		"failures=0",
		"finished_at=2026-12-11T15:00:00Z",
	}, "\n")+"\n")
	writeFile(t, manager.Cfg.KomdigiMastersStatus,
		"139.255.196.202|1|26121104|18|1|1|115|2026-12-11T15:00:00Z|\n"+
			"182.23.79.202|1|26121104|14|0|0|0|2026-12-11T15:00:00Z|connection refused\n")
	status := manager.KomdigiStatus()
	if status.Serial != "26121104" || status.AppliedSerial != "26121104" || status.Domains != 10425862 {
		t.Fatalf("status meta salah: %+v", status)
	}
	if len(status.Masters) != 2 {
		t.Fatalf("master status = %d entri", len(status.Masters))
	}
	first, second := status.Masters[0], status.Masters[1]
	if !first.SOAOK || !first.AXFRPermit || !first.AXFROK || first.AXFRSeconds != 115 || first.RTTms != 18 {
		t.Fatalf("status master pertama salah: %+v", first)
	}
	if !second.SOAOK || second.AXFRPermit || second.Error == "" {
		t.Fatalf("status master kedua salah: %+v", second)
	}
}
