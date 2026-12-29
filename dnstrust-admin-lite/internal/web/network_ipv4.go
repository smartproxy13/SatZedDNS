package web

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"
)

// IPv4 host: kartu terstruktur (bukan editor berkas mentah). Menulis blok
// `iface <name> inet static|dhcp` beserta address/gateway/dns-nameservers.
//
// Menyimpan tanpa apply hanya mengubah berkas (berlaku saat reboot/ifup);
// menyimpan dengan apply merestart layanan networking sehingga SESI INI bisa
// terputus — karena itu perubahan alamat pada interface aktif wajib force=true.

func (s *Server) handleNetworkIPv4(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, s.ipv4View())
		return
	case http.MethodPost:
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var body struct {
		Iface    string `json:"iface"`
		Mode     string `json:"mode"`
		Address  string `json:"address"`
		Gateway  string `json:"gateway"`
		DNS      string `json:"dns"`
		Apply    bool   `json:"apply"`
		Force    bool   `json:"force"`
		SyncHost bool   `json:"sync_host"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "body JSON tidak valid")
		return
	}
	content, err := s.readInterfaces()
	if err != nil && !os.IsNotExist(err) {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	next, err := setIPv4Stanza(content, body.Iface, body.Mode, body.Address, body.Gateway, body.DNS)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	parsed, err := validateInterfaces(next)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}

	// Alamat interface yang sedang aktif berubah -> sesi SSH/dashboard bisa putus.
	if old, oldErr := validateInterfaces(content); oldErr == nil {
		if changed, iface := activeIfaceChanged(old, parsed); changed && !body.Force {
			msg := fmt.Sprintf("Alamat interface %s yang sedang aktif akan berubah; koneksi SSH/dashboard bisa terputus. Kirim ulang dengan force=true untuk melanjutkan.", iface)
			writeJSON(w, http.StatusConflict, map[string]any{
				"error": msg, "ok": false, "active_iface": iface, "force_required": true, "message": msg,
			})
			return
		}
	}

	backup, err := s.writeInterfaces(next)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	applied := false
	message := "Konfigurasi IPv4 disimpan"
	detail := fmt.Sprintf("iface=%s mode=%s backup=%s", body.Iface, body.Mode, safeBase(backup))
	response := map[string]any{"ok": true, "backup": safeBase(backup), "message": message}
	if body.Apply {
		if err := s.applyNetwork(); err != nil {
			restoreErr := s.restoreInterfaces(backup)
			if restoreErr == nil {
				_ = s.applyNetwork()
			}
			s.actions.Record("network_ipv4_change", "error", "Konfigurasi IPv4 gagal diterapkan",
				detail+"; "+err.Error())
			writeError(w, http.StatusUnprocessableEntity,
				"gagal menerapkan konfigurasi IPv4 (isi lama dipulihkan): "+err.Error())
			return
		}
		applied = true
		message = "Konfigurasi IPv4 disimpan & diterapkan"
		detail += "; diterapkan via " + s.cfg.NetworkingService
		time.Sleep(time.Second)
		if body.Mode == "static" && s.configPath != "" && !ipv4AddressPresent(body.Iface, body.Address) {
			_ = s.restoreInterfaces(backup)
			_ = s.applyNetwork()
			s.actions.Record("network_ipv4_change", "error", "Alamat IPv4 tidak aktif",
				detail+"; address tidak muncul di "+body.Iface)
			writeError(w, http.StatusUnprocessableEntity,
				"alamat IPv4 "+body.Address+" tidak muncul di "+body.Iface+"; konfigurasi lama dipulihkan")
			return
		}
	} else {
		detail += "; belum diterapkan (perlu reboot atau tombol terapkan)"
	}
	response["applied"] = applied
	response["message"] = message

	if body.SyncHost {
		host := primaryHostIP(parsed)
		if host != "" {
			sans, aclAdded, certErr := s.syncHostCertificate(host)
			response["host_ip"] = host
			response["cert_san"] = sans
			response["acl_added"] = aclAdded
			if certErr != nil {
				response["cert_error"] = certErr.Error()
				detail += "; sertifikat gagal: " + certErr.Error()
			} else {
				detail += fmt.Sprintf("; host_ip=%s; SAN=%d entri", host, len(sans))
				response["message"] = message + fmt.Sprintf(" · IP host %s & sertifikat diperbarui", host)
			}
		}
	}
	s.actions.Record("network_ipv4_change", "success", message, detail)
	response["view"] = s.ipv4View()
	writeJSON(w, http.StatusOK, response)
}

// ipv4View merangkum blok inet (IPv4) dari berkas + alamat runtime.
func (s *Server) ipv4View() map[string]any {
	content, _ := s.readInterfaces()
	cfg, _ := validateInterfaces(content)
	iface, runtimeAddr := activeInterface()
	view := map[string]any{
		"path":         s.cfg.InterfacesFile,
		"interfaces":   cfg.names(),
		"active_iface": iface,
		"runtime":      runtimeAddr,
	}
	// Interface yang punya stanza inet dipilih; kalau tidak ada, pakai iface aktif.
	target := ""
	if _, ok := cfg.address[iface]; ok {
		target = iface
	} else if len(cfg.order) > 0 {
		for _, name := range cfg.order {
			if _, ok := cfg.address[name]; ok {
				target = name
				break
			}
		}
	}
	view["iface"] = target
	view["present"] = target != ""
	view["address"] = cfg.address[target]
	view["gateway"] = cfg.gateway[target]
	view["dns"] = strings.Join(cfg.dns[target], " ")
	view["mode"] = cfg.method[target]
	if view["mode"] == "" {
		view["mode"] = "static"
	}
	return view
}

// setIPv4Stanza menulis ulang blok `iface <name> inet <method>`.
func setIPv4Stanza(content, iface, mode, address, gateway, dns string) (string, error) {
	iface = strings.TrimSpace(iface)
	if !validIfaceName(iface) {
		return "", fmt.Errorf("nama interface tidak valid")
	}
	mode = strings.ToLower(strings.TrimSpace(mode))
	address = strings.TrimSpace(address)
	gateway = strings.TrimSpace(gateway)
	if mode != "static" && mode != "dhcp" {
		return "", fmt.Errorf("mode harus 'static' atau 'dhcp'")
	}
	dnsList := strings.Fields(dns)
	if mode == "static" {
		ip, _, err := net.ParseCIDR(address)
		if err != nil || ip == nil || ip.To4() == nil {
			return "", fmt.Errorf("address IPv4 tidak valid (contoh 192.0.2.10/24)")
		}
		if gateway != "" {
			gw := net.ParseIP(gateway)
			if gw == nil || gw.To4() == nil {
				return "", fmt.Errorf("gateway bukan IPv4 valid (contoh 192.0.2.1)")
			}
		}
	}
	for _, server := range dnsList {
		if net.ParseIP(server) == nil {
			return "", fmt.Errorf("dns %q bukan IP valid", server)
		}
	}

	block := []string{}
	if mode == "static" {
		block = append(block, fmt.Sprintf("iface %s inet static", iface), "\taddress "+address)
		if gateway != "" {
			block = append(block, "\tgateway "+gateway)
		}
	} else {
		block = append(block, fmt.Sprintf("iface %s inet dhcp", iface))
	}
	if len(dnsList) > 0 {
		block = append(block, "\tdns-nameservers "+strings.Join(dnsList, " "))
	}

	lines := strings.Split(content, "\n")
	start := -1
	for index, raw := range lines {
		match := ifaceStanzaRE.FindStringSubmatch(strings.TrimSpace(raw))
		if match != nil && match[1] == iface && match[2] == "inet" {
			start = index
			break
		}
	}
	if start >= 0 {
		end := stanzaEnd(lines, start)
		out := append([]string{}, lines[:start]...)
		out = append(out, block...)
		out = append(out, lines[end:]...)
		return ensureIfupLine(strings.Join(out, "\n"), iface), nil
	}

	insertAt := len(lines)
	for index, raw := range lines {
		match := ifaceStanzaRE.FindStringSubmatch(strings.TrimSpace(raw))
		if match == nil || match[1] != iface {
			continue
		}
		insertAt = stanzaEnd(lines, index)
		break
	}
	out := append([]string{}, lines[:insertAt]...)
	out = append(out, block...)
	out = append(out, lines[insertAt:]...)
	return ensureIfupLine(strings.Join(out, "\n"), iface), nil
}

// stanzaEnd mencari akhir blok yang mulai di `start`: berhenti pada baris kosong
// atau baris non-indentasi. Komentar/opsi ter-indentasi masih bagian blok.
func stanzaEnd(lines []string, start int) int {
	end := start + 1
	for end < len(lines) {
		trimmed := strings.TrimSpace(lines[end])
		if trimmed == "" {
			return end
		}
		if lines[end] != strings.TrimLeft(lines[end], " \t") {
			end++
			continue
		}
		return end
	}
	return end
}

func ipv4AddressPresent(iface, address string) bool {
	want := address
	if ip, _, err := net.ParseCIDR(address); err == nil {
		want = ip.String()
	}
	if !validIfaceName(iface) {
		return false
	}
	out, err := exec.Command("ip", "-4", "-o", "addr", "show", "dev", iface).Output()
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(out), "\n") {
		columns := strings.Fields(line)
		if len(columns) < 4 {
			continue
		}
		have := columns[3]
		if ip, _, err := net.ParseCIDR(have); err == nil && ip.String() == want {
			return true
		}
		if have == want {
			return true
		}
	}
	return false
}
