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
	"regexp"
	"sort"
	"strings"
	"time"

	"dnstrust-admin-lite/internal/unbound"
)

// maxInterfacesBytes membatasi ukuran berkas agar tidak ada input raksasa.
const maxInterfacesBytes = 64 << 10

// handleNetwork membaca dan menyimpan /etc/network/interfaces (ifupdown).
//
// Isi berkas divalidasi secara struktural sebelum ditulis: kesalahan sintaks di
// sini bisa memutus jaringan dan mengunci akses SSH/dashboard, jadi setiap
// penyimpanan selalu membuat backup dan penerapan langsung wajib menyertakan
// force=true bila alamat interface default-route ikut berubah.
func (s *Server) handleNetwork(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, s.networkView())
		return
	case http.MethodPost:
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var body struct {
		Content string `json:"content"`
		Apply   bool   `json:"apply"`
		Force   bool   `json:"force"`
		// SyncHost: setelah berkas disimpan, IP host utama dideteksi dari
		// interface bergateway lalu sertifikat dashboard + ACL diperbarui.
		SyncHost bool `json:"sync_host"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "body JSON tidak valid")
		return
	}

	content := body.Content
	if len(content) > maxInterfacesBytes {
		writeError(w, http.StatusRequestEntityTooLarge,
			fmt.Sprintf("isi terlalu besar (maksimum %d byte)", maxInterfacesBytes))
		return
	}
	if strings.ContainsRune(content, 0) {
		writeError(w, http.StatusUnprocessableEntity, "isi memuat karakter NUL")
		return
	}
	current, err := s.readInterfaces()
	if err != nil && !os.IsNotExist(err) {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if content == current {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "unchanged": true,
			"message": "Isi tidak berubah; tidak ada yang ditulis."})
		return
	}
	parsed, err := validateInterfaces(content)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}

	// Perubahan alamat pada interface yang sedang membawa default route bisa
	// langsung memutus sesi ini; wajib konfirmasi eksplisit.
	oldCfg, oldErr := validateInterfaces(current)
	if oldErr == nil {
		if changed, iface := activeIfaceChanged(oldCfg, parsed); changed && !body.Force {
			msg := fmt.Sprintf("Alamat interface %s yang sedang aktif akan berubah; koneksi SSH/dashboard bisa terputus. Kirim ulang dengan force=true untuk melanjutkan.", iface)
			writeJSON(w, http.StatusConflict, map[string]any{
				"error":          msg,
				"ok":             false,
				"active_iface":   iface,
				"force_required": true,
				"message":        msg,
			})
			return
		}
	}

	backup, err := s.writeInterfaces(content)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	sum := sha256.Sum256([]byte(content))
	detail := fmt.Sprintf("sha256=%x backup=%s", sum[:8], filepath.Base(backup))
	message := "Konfigurasi jaringan disimpan"
	applied := false
	if body.Apply {
		if err := s.applyNetwork(); err != nil {
			// Kembalikan konfigurasi lama agar host tidak tertinggal dalam
			// kondisi setengah jadi.
			restoreErr := s.restoreInterfaces(backup)
			if restoreErr == nil {
				_ = s.applyNetwork()
			}
			detail += "; penerapan gagal: " + err.Error()
			s.actions.Record("network_interfaces_change", "error",
				"Konfigurasi jaringan gagal diterapkan", detail)
			writeError(w, http.StatusUnprocessableEntity,
				"gagal menerapkan konfigurasi (isi lama dipulihkan): "+err.Error())
			return
		}
		applied = true
		message = "Konfigurasi jaringan disimpan & diterapkan"
		detail += "; diterapkan via " + s.cfg.NetworkingService
	} else {
		detail += "; belum diterapkan (perlu reboot atau tombol Terapkan)"
	}

	// Sinkronisasi IP host + sertifikat + ACL dalam satu simpan (opsional).
	response := map[string]any{
		"ok":         true,
		"applied":    applied,
		"backup":     filepath.Base(backup),
		"message":    message,
		"interfaces": parsed.names(),
	}
	if body.SyncHost {
		host := primaryHostIP(parsed)
		if host != "" {
			sans, aclAdded, certErr := s.syncHostCertificate(host)
			response["host_ip"] = host
			response["cert_san"] = sans
			response["acl_added"] = aclAdded
			response["dashboard_restart"] = certErr == nil && s.cfg.Listen != ""
			if certErr != nil {
				response["cert_error"] = certErr.Error()
				detail += "; sertifikat gagal: " + certErr.Error()
			} else {
				detail += fmt.Sprintf("; host_ip=%s; SAN=%d entri", host, len(sans))
				if aclAdded != "" {
					detail += "; ACL+=" + aclAdded
				}
				response["message"] = message + fmt.Sprintf(" · IP host %s & sertifikat diperbarui", host)
			}
		} else {
			response["cert_error"] = "alamat interface bergateway tidak ditemukan (DHCP?)"
			detail += "; sertifikat tidak diperbarui (IP host tidak terdeteksi)"
		}
	}
	s.actions.Record("network_interfaces_change", "success", message, detail)

	writeJSON(w, http.StatusOK, response)
}

// handleNetworkRestore mengembalikan berkas dari salah satu backup.
func (s *Server) handleNetworkRestore(w http.ResponseWriter, r *http.Request) {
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
	name := filepath.Base(strings.TrimSpace(body.Name))
	if !strings.HasPrefix(name, filepath.Base(s.cfg.InterfacesFile)+".bak.") {
		writeError(w, http.StatusUnprocessableEntity, "nama backup tidak valid")
		return
	}
	path := filepath.Join(filepath.Dir(s.cfg.InterfacesFile), name)
	data, err := os.ReadFile(path)
	if err != nil {
		writeError(w, http.StatusNotFound, "backup tidak ditemukan")
		return
	}
	if _, err := validateInterfaces(string(data)); err != nil {
		writeError(w, http.StatusUnprocessableEntity, "backup tidak valid: "+err.Error())
		return
	}
	current, err := s.writeInterfaces(string(data))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	applied := false
	if body.Apply {
		if err := s.applyNetwork(); err != nil {
			writeError(w, http.StatusUnprocessableEntity, "gagal menerapkan: "+err.Error())
			return
		}
		applied = true
	}
	s.actions.Record("network_interfaces_restore", "success",
		"Konfigurasi jaringan dipulihkan dari "+name,
		fmt.Sprintf("backup-baru=%s diterapkan=%t", filepath.Base(current), applied))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "applied": applied,
		"content": string(data), "backup": filepath.Base(current)})
}

// networkView mengembalikan isi berkas, daftar backup, dan status tool jaringan.
func (s *Server) networkView() map[string]any {
	content, err := s.readInterfaces()
	view := map[string]any{
		"path":    s.cfg.InterfacesFile,
		"content": content,
		"backups": s.listBackups(),
		"tools": map[string]bool{
			"ifup":    fileExists("/usr/sbin/ifup") || fileExists("/sbin/ifup"),
			"ifquery": fileExists("/usr/sbin/ifquery") || fileExists("/sbin/ifquery"),
		},
		"services": map[string]string{
			"networking":       serviceState(s.cfg.NetworkingService),
			"networkmanager":   serviceState("NetworkManager.service"),
			"systemd-networkd": serviceState("systemd-networkd.service"),
		},
		"missing": err != nil,
	}
	if info, statErr := os.Stat(s.cfg.InterfacesFile); statErr == nil {
		view["size"] = info.Size()
		view["modified"] = info.ModTime().UTC().Format(time.RFC3339)
	}
	if iface, addr := activeInterface(); iface != "" {
		view["active_iface"] = iface
		view["active_address"] = addr
	}
	return view
}

func (s *Server) readInterfaces() (string, error) {
	data, err := os.ReadFile(s.cfg.InterfacesFile)
	return string(data), err
}

// writeInterfaces menyimpan isi baru secara atomik dan menyimpan backup berkas
// lama lebih dulu. Mengembalikan path backup yang dibuat.
func (s *Server) writeInterfaces(content string) (string, error) {
	backup := ""
	if old, err := os.ReadFile(s.cfg.InterfacesFile); err == nil {
		// Nama backup memakai detik; beri sufiks bila sudah ada supaya backup
		// lama (mis. yang sedang dipulihkan) tidak tertimpa.
		base := fmt.Sprintf("%s.bak.%s", s.cfg.InterfacesFile, time.Now().Format("20060102-150405"))
		backup = base
		for index := 1; fileExists(backup); index++ {
			backup = fmt.Sprintf("%s-%d", base, index)
		}
		if err := os.WriteFile(backup, old, 0o644); err != nil {
			return "", fmt.Errorf("gagal membuat backup: %w", err)
		}
		if err := os.Chmod(backup, 0o644); err != nil {
			return "", err
		}
		s.pruneBackups(10)
	}
	tmp := s.cfg.InterfacesFile + ".new"
	if err := os.WriteFile(tmp, []byte(content), 0o644); err != nil {
		return "", err
	}
	if err := os.Chmod(tmp, 0o644); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, s.cfg.InterfacesFile); err != nil {
		return "", err
	}
	return backup, nil
}

func (s *Server) restoreInterfaces(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	_, err = s.writeInterfaces(string(data))
	return err
}

func (s *Server) listBackups() []map[string]any {
	base := filepath.Base(s.cfg.InterfacesFile)
	pattern := filepath.Join(filepath.Dir(s.cfg.InterfacesFile), base+".bak.*")
	matches, _ := filepath.Glob(pattern)
	sort.Sort(sort.Reverse(sort.StringSlice(matches)))
	backups := make([]map[string]any, 0, len(matches))
	for _, path := range matches {
		info, err := os.Stat(path)
		if err != nil {
			continue
		}
		backups = append(backups, map[string]any{
			"name":     filepath.Base(path),
			"size":     info.Size(),
			"modified": info.ModTime().UTC().Format(time.RFC3339),
		})
	}
	return backups
}

func (s *Server) pruneBackups(keep int) {
	base := filepath.Base(s.cfg.InterfacesFile)
	matches, _ := filepath.Glob(filepath.Join(filepath.Dir(s.cfg.InterfacesFile), base+".bak.*"))
	sort.Sort(sort.Reverse(sort.StringSlice(matches)))
	for index, path := range matches {
		if index >= keep {
			_ = os.Remove(path)
		}
	}
}

// applyNetwork me-restart layanan ifupdown. Kegagalan service dianggap gagal
// total supaya pemanggil bisa memulihkan backup.
func (s *Server) applyNetwork() error {
	if s.configPath == "" {
		return nil // test: jangan sentuh jaringan host
	}
	cmd := exec.Command("systemctl", "restart", s.cfg.NetworkingService)
	cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl restart %s: %v: %s", s.cfg.NetworkingService, err,
			strings.TrimSpace(string(out)))
	}
	time.Sleep(2 * time.Second)
	if state := serviceState(s.cfg.NetworkingService); state != "active" {
		return fmt.Errorf("%s berakhir %s setelah restart", s.cfg.NetworkingService, state)
	}
	return nil
}

// ipv6Stanza menyimpan blok `iface <name> inet6` (mode auto/static).
type ipv6Stanza struct {
	method  string
	address string
	gateway string
}

// interfacesConfig adalah hasil parsing berkas interfaces.
type interfacesConfig struct {
	// address menyimpan alamat IPv4 per interface (CIDR) untuk perbandingan.
	address map[string]string
	// ipv6 menyimpan blok inet6 per interface (auto/static + address/gateway).
	ipv6 map[string]ipv6Stanza
	// gateway menandai interface yang punya default gateway IPv4.
	gateway map[string]string
	// method menyimpan metode blok inet (static/dhcp/manual/loopback).
	method map[string]string
	// dns menyimpan dns-nameservers per interface.
	dns   map[string][]string
	order []string
}

func (c interfacesConfig) names() []string { return c.order }

var (
	ifaceStanzaRE = regexp.MustCompile(`^iface\s+(\S+)\s+(inet6?)\s+(\S+)$`)
	topKeywordRE  = regexp.MustCompile(`^(auto|allow-hotplug|allow-auto|iface|source|source-directory|mapping|alias)\b`)
	// ifaceNameRE membatasi nama interface pada karakter yang lazim di Linux
	// (IFNAMSIZ 15 karakter). Nama interface ikut ditulis ke berkas config dan
	// dipakai memanggil `ip`; tanpa allowlist, karakter shell seperti `;`, `$`,
	// atau backtick bisa lolos ke argumen perintah.
	ifaceNameRE = regexp.MustCompile(`^[A-Za-z0-9_.:@-]{1,15}$`)
)

// validIfaceName melaporkan apakah nama interface aman dipakai di config dan
// argumen perintah.
func validIfaceName(name string) bool { return ifaceNameRE.MatchString(name) }

// validateInterfaces memeriksa struktur ifupdown: keyword top-level yang
// dikenal, stanza iface lengkap, alamat CIDR valid, dan opsi hanya berada di
// dalam stanza. Kesalahan dikembalikan dengan nomor baris agar mudah diperbaiki.
func validateInterfaces(content string) (interfacesConfig, error) {
	cfg := interfacesConfig{
		address: map[string]string{},
		ipv6:    map[string]ipv6Stanza{},
		gateway: map[string]string{},
		method:  map[string]string{},
		dns:     map[string][]string{},
	}
	lines := strings.Split(content, "\n")
	stanza := ""
	method := ""
	family := ""
	sawAddress := false
	seen := map[string]bool{}
	finish := func() error {
		if stanza == "" {
			return nil
		}
		if method == "static" && !sawAddress {
			return fmt.Errorf("iface %s inet static wajib punya baris address", stanza)
		}
		return nil
	}
	for index, raw := range lines {
		lineNo := index + 1
		line := strings.TrimRight(raw, " \t\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indented := line != strings.TrimLeft(line, " \t")
		if !indented {
			if err := finish(); err != nil {
				return cfg, err
			}
			stanza, method, family, sawAddress = "", "", "", false
			if !topKeywordRE.MatchString(trimmed) {
				return cfg, fmt.Errorf("baris %d: keyword tidak dikenal: %q", lineNo, firstField(trimmed))
			}
			if strings.HasPrefix(trimmed, "iface ") {
				match := ifaceStanzaRE.FindStringSubmatch(trimmed)
				if match == nil {
					return cfg, fmt.Errorf("baris %d: format iface harus 'iface <nama> inet|inet6 static|dhcp|manual|loopback'", lineNo)
				}
				stanza, method, family = match[1], match[3], match[2]
				// Satu interface boleh punya dua stanza (inet dan inet6) — pola
				// ifupdown standar. Duplikat hanya bila keluarga yang sama diulang.
				key := stanza + "/" + family
				if seen[key] {
					return cfg, fmt.Errorf("baris %d: iface %s %s didefinisikan dua kali", lineNo, stanza, family)
				}
				seen[key] = true
				if family == "inet6" {
					cfg.ipv6[stanza] = ipv6Stanza{method: method}
				} else {
					cfg.address[stanza] = ""
					cfg.method[stanza] = method
				}
				if !containsString(cfg.order, stanza) {
					cfg.order = append(cfg.order, stanza)
				}
			}
			continue
		}
		if stanza == "" {
			return cfg, fmt.Errorf("baris %d: opsi tanpa blok iface", lineNo)
		}
		fields := strings.Fields(trimmed)
		if len(fields) == 0 {
			continue
		}
		key := fields[0]
		values := fields[1:]
		switch key {
		case "address":
			if len(values) != 1 {
				return cfg, fmt.Errorf("baris %d: address butuh satu nilai", lineNo)
			}
			ip, _, err := net.ParseCIDR(values[0])
			if err != nil {
				return cfg, fmt.Errorf("baris %d: address %q bukan CIDR valid (contoh 192.0.2.10/24)", lineNo, values[0])
			}
			if family == "inet6" && ip.To4() != nil {
				return cfg, fmt.Errorf("baris %d: address %q bukan IPv6 (blok inet6)", lineNo, values[0])
			}
			if family == "inet" && ip.To4() == nil {
				return cfg, fmt.Errorf("baris %d: address %q bukan IPv4 (blok inet)", lineNo, values[0])
			}
			if family == "inet6" {
				entry := cfg.ipv6[stanza]
				entry.address = values[0]
				entry.method = method
				cfg.ipv6[stanza] = entry
			} else {
				cfg.address[stanza] = values[0]
			}
			sawAddress = true
		case "gateway":
			if len(values) != 1 || net.ParseIP(values[0]) == nil {
				return cfg, fmt.Errorf("baris %d: gateway %q bukan IP valid", lineNo, strings.Join(values, " "))
			}
			if family == "inet6" {
				entry := cfg.ipv6[stanza]
				entry.gateway = values[0]
				cfg.ipv6[stanza] = entry
			} else {
				cfg.gateway[stanza] = values[0]
			}
		case "netmask":
			if len(values) != 1 || net.ParseIP(values[0]) == nil {
				return cfg, fmt.Errorf("baris %d: netmask %q bukan IP valid", lineNo, strings.Join(values, " "))
			}
		case "dns-nameservers":
			for _, value := range values {
				if net.ParseIP(strings.TrimSuffix(value, ",")) == nil {
					return cfg, fmt.Errorf("baris %d: dns-nameservers %q bukan IP valid", lineNo, value)
				}
				cfg.dns[stanza] = append(cfg.dns[stanza], strings.TrimSuffix(value, ","))
			}
		}
	}
	if err := finish(); err != nil {
		return cfg, err
	}
	if len(cfg.order) == 0 {
		return cfg, fmt.Errorf("tidak ada blok iface sama sekali")
	}
	return cfg, nil
}

func firstField(line string) string {
	if fields := strings.Fields(line); len(fields) > 0 {
		return fields[0]
	}
	return ""
}

// primaryHostIP memilih alamat interface yang punya gateway (default route).
// Dipakai untuk mengisi IP host + SAN sertifikat setelah konfigurasi disimpan.
func primaryHostIP(cfg interfacesConfig) string {
	for _, name := range cfg.order {
		if _, hasGateway := cfg.gateway[name]; !hasGateway {
			continue
		}
		address := strings.TrimSpace(cfg.address[name])
		if ip, _, err := net.ParseCIDR(address); err == nil {
			return ip.String()
		}
	}
	if iface, _ := activeInterface(); iface != "" {
		if address := strings.TrimSpace(cfg.address[iface]); address != "" {
			if ip, _, err := net.ParseCIDR(address); err == nil {
				return ip.String()
			}
		}
	}
	return ""
}

// syncHostCertificate menyimpan IP host, membuat ulang sertifikat, menambah
// subnet ke Client access bila perlu, lalu memuat ulang dashboard. Whitelist
// sengaja tidak disentuh di sini.
func (s *Server) syncHostCertificate(host string) ([]string, string, error) {
	if host == "" {
		return nil, "", fmt.Errorf("IP host kosong")
	}
	if s.cfg.HostIP != host {
		s.cfg.HostIP = host
		if s.configPath != "" {
			if err := s.cfg.Save(s.configPath); err != nil {
				return nil, "", err
			}
		}
	}
	sans := certSANs(s.hostIPList(host))
	if err := writeSelfSignedCert(s.cfg.TLSCertFile, s.cfg.TLSKeyFile, sans); err != nil {
		return nil, "", err
	}
	aclAdded := ""
	if settings, err := s.unbound.Settings(); err == nil && !aclCovers(settings.RecursiveClients, host) {
		subnet := subnetOf(host)
		if _, err := s.unbound.ApplyPartial(func(st *unbound.Settings) {
			st.RecursiveClients = append(st.RecursiveClients, subnet)
		}); err == nil {
			aclAdded = subnet
		}
	}
	s.restartDashboardAsync()
	return sans, aclAdded, nil
}

// activeIfaceChanged membandingkan alamat interface yang membawa default route
// antara konfigurasi lama dan baru. Jika alamatnya berubah/hilang, perubahan
// dianggap berisiko memutus koneksi.
func activeIfaceChanged(oldCfg, next interfacesConfig) (bool, string) {
	iface, _ := activeInterface()
	if iface == "" {
		return false, ""
	}
	oldAddr, hasOld := oldCfg.address[iface]
	newAddr, hasNew := next.address[iface]
	if !hasOld {
		return false, ""
	}
	if !hasNew {
		return true, iface
	}
	if oldAddr != newAddr {
		return true, iface
	}
	return false, ""
}

// activeInterface membaca interface + alamat IPv4 yang dipakai default route.
func activeInterface() (string, string) {
	out, err := exec.Command("ip", "-4", "route", "show", "default").Output()
	if err != nil {
		return "", ""
	}
	fields := strings.Fields(string(out))
	iface := ""
	for index, field := range fields {
		if field == "dev" && index+1 < len(fields) {
			iface = fields[index+1]
		}
	}
	if iface == "" {
		return "", ""
	}
	// exec tanpa shell: nama interface berasal dari output kernel, tetapi
	// membangun perintah lewat `sh -c` tetap membuka celah injeksi bila nilainya
	// berubah. Ambil kolom alamat langsung dari `ip -o`.
	addrOut, err := exec.Command("ip", "-4", "-o", "addr", "show", "dev", iface).Output()
	if err != nil {
		return iface, ""
	}
	for _, line := range strings.Split(strings.TrimSpace(string(addrOut)), "\n") {
		columns := strings.Fields(line)
		if len(columns) >= 4 {
			return iface, columns[3]
		}
	}
	return iface, ""
}

func serviceState(unit string) string {
	out, err := exec.Command("systemctl", "is-active", unit).Output()
	if err != nil && len(out) == 0 {
		return "unknown"
	}
	return strings.TrimSpace(string(out))
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
