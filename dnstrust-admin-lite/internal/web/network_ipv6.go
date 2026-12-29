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

// IPv6 host: satu kartu terstruktur di halaman Network, bukan mengedit blok
// `iface <name> inet6` secara manual. Dua mode yang didukung:
//   - auto   : SLAAC dari RA router (`iface <name> inet6 auto`, accept_ra 2)
//   - static : alamat tetap (`iface <name> inet6 static` + address/gateway)
//
// IPv4 tidak pernah disentuh di sini; penerapan memakai jalur yang sama dengan
// penyimpanan manual (backup + rollback bila layanan networking gagal naik).

func (s *Server) handleNetworkIPv6(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, s.ipv6View())
		return
	case http.MethodPost:
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var body struct {
		Iface   string `json:"iface"`
		Mode    string `json:"mode"`
		Address string `json:"address"`
		Gateway string `json:"gateway"`
		Apply   bool   `json:"apply"`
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
	next, err := setIPv6Stanza(content, body.Iface, body.Mode, body.Address, body.Gateway)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	if _, err := validateInterfaces(next); err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}

	backup, err := s.writeInterfaces(next)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	applied := false
	message := "Konfigurasi IPv6 disimpan"
	detail := fmt.Sprintf("iface=%s mode=%s backup=%s", body.Iface, body.Mode, safeBase(backup))
	if body.Apply {
		if err := s.applyNetwork(); err != nil {
			restoreErr := s.restoreInterfaces(backup)
			if restoreErr == nil {
				_ = s.applyNetwork()
			}
			s.actions.Record("network_ipv6_change", "error", "Konfigurasi IPv6 gagal diterapkan",
				detail+"; "+err.Error())
			writeError(w, http.StatusUnprocessableEntity,
				"gagal menerapkan konfigurasi IPv6 (isi lama dipulihkan): "+err.Error())
			return
		}
		applied = true
		message = "Konfigurasi IPv6 disimpan & diterapkan"
		// Alamat statis harus benar-benar muncul di interface; kalau tidak,
		// kembalikan konfigurasi lama supaya host tidak diam-diam tanpa IPv6.
		if body.Mode == "static" && s.configPath != "" {
			time.Sleep(time.Second)
			if !ipv6AddressPresent(body.Iface, body.Address) {
				_ = s.restoreInterfaces(backup)
				_ = s.applyNetwork()
				s.actions.Record("network_ipv6_change", "error", "Alamat IPv6 tidak aktif",
					detail+"; address tidak muncul di "+body.Iface)
				writeError(w, http.StatusUnprocessableEntity,
					"alamat IPv6 "+body.Address+" tidak muncul di "+body.Iface+
						"; konfigurasi lama dipulihkan")
				return
			}
		}
		detail += "; diterapkan via " + s.cfg.NetworkingService
	} else {
		detail += "; belum diterapkan (perlu reboot atau tombol terapkan)"
	}
	s.actions.Record("network_ipv6_change", "success", message, detail)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"applied": applied,
		"message": message,
		"backup":  safeBase(backup),
		"view":    s.ipv6View(),
	})
}

// ipv6View merangkum konfigurasi IPv6 di berkas + keadaan runtime.
func (s *Server) ipv6View() map[string]any {
	content, _ := s.readInterfaces()
	cfg, _ := validateInterfaces(content)
	view := map[string]any{
		"path": s.cfg.InterfacesFile,
	}
	if cfg.address != nil {
		view["interfaces"] = cfg.names()
	}
	iface, _ := activeInterface()
	if stanza, ok := cfg.ipv6[iface]; ok {
		view["iface"] = iface
		view["present"] = true
		view["mode"] = stanza.method
		view["address"] = stanza.address
		view["gateway"] = stanza.gateway
	} else {
		view["iface"] = iface
		view["present"] = false
		view["mode"] = "auto"
		view["address"] = ""
		view["gateway"] = ""
	}
	if s.configPath == "" {
		return view
	}
	view["runtime"] = map[string]any{
		"addresses":     ipv6GlobalAddresses(iface),
		"default_route": ipv6DefaultRoute(),
		"accept_ra":     sysctlValue("net.ipv6.conf." + iface + ".accept_ra"),
	}
	return view
}

// setIPv6Stanza menulis ulang (atau menyisipkan) blok `iface <name> inet6`.
func setIPv6Stanza(content, iface, mode, address, gateway string) (string, error) {
	iface = strings.TrimSpace(iface)
	if !validIfaceName(iface) {
		return "", fmt.Errorf("nama interface tidak valid")
	}
	mode = strings.ToLower(strings.TrimSpace(mode))
	address = strings.TrimSpace(address)
	gateway = strings.TrimSpace(gateway)
	if mode != "auto" && mode != "static" {
		return "", fmt.Errorf("mode harus 'auto' atau 'static'")
	}
	if mode == "static" {
		ip, _, err := net.ParseCIDR(address)
		if err != nil || ip == nil || ip.To4() != nil {
			return "", fmt.Errorf("address IPv6 tidak valid (contoh 2001:db8::10/64)")
		}
		if gateway != "" {
			gw := net.ParseIP(gateway)
			if gw == nil || gw.To4() != nil {
				return "", fmt.Errorf("gateway bukan IPv6 valid (contoh fe80::1)")
			}
		}
	}

	block := []string{}
	if mode == "static" {
		block = append(block, fmt.Sprintf("iface %s inet6 static", iface), "\taddress "+address)
		if gateway != "" {
			block = append(block, "\tgateway "+gateway)
		}
	} else {
		block = append(block, fmt.Sprintf("iface %s inet6 auto", iface), "\taccept_ra 2")
	}

	lines := strings.Split(content, "\n")
	start := -1
	for index, raw := range lines {
		trimmed := strings.TrimSpace(raw)
		if match := ifaceStanzaRE.FindStringSubmatch(trimmed); match != nil &&
			match[1] == iface && match[2] == "inet6" {
			start = index
			break
		}
	}
	if start >= 0 {
		end := start + 1
		for end < len(lines) {
			trimmed := strings.TrimSpace(lines[end])
			if trimmed == "" {
				break
			}
			indented := lines[end] != strings.TrimLeft(lines[end], " \t")
			if strings.HasPrefix(trimmed, "#") {
				// Komentar yang ikut ter-indentasi masih bagian blok (mis. catatan
				// dns-nameservers); komentar di kolom 0 menandai blok berikutnya.
				if indented {
					end++
					continue
				}
				break
			}
			if indented {
				end++
				continue
			}
			break
		}
		out := append([]string{}, lines[:start]...)
		out = append(out, block...)
		out = append(out, lines[end:]...)
		return ensureIfupLine(strings.Join(out, "\n"), iface), nil
	}

	insertAt := len(lines)
	for index, raw := range lines {
		trimmed := strings.TrimSpace(raw)
		match := ifaceStanzaRE.FindStringSubmatch(trimmed)
		if match == nil || match[1] != iface {
			continue
		}
		end := index + 1
		for end < len(lines) {
			trimmed = strings.TrimSpace(lines[end])
			if trimmed == "" {
				break
			}
			indented := lines[end] != strings.TrimLeft(lines[end], " \t")
			if strings.HasPrefix(trimmed, "#") {
				if indented {
					end++
					continue
				}
				break
			}
			if indented {
				end++
				continue
			}
			break
		}
		insertAt = end
		break
	}
	out := append([]string{}, lines[:insertAt]...)
	out = append(out, block...)
	out = append(out, lines[insertAt:]...)
	return ensureIfupLine(strings.Join(out, "\n"), iface), nil
}

// ensureIfupLine memastikan ada baris `auto <iface>` atau `allow-hotplug <iface>`
// supaya stanza inet6 ikut diaktifkan saat boot.
func ensureIfupLine(content, iface string) string {
	for _, raw := range strings.Split(content, "\n") {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "auto "+iface || trimmed == "allow-hotplug "+iface || trimmed == "allow-auto "+iface {
			return content
		}
	}
	return "auto " + iface + "\n" + content
}

func safeBase(path string) string {
	if path == "" {
		return ""
	}
	parts := strings.Split(strings.TrimRight(path, "/"), "/")
	return parts[len(parts)-1]
}

func ipv6GlobalAddresses(iface string) []string {
	if !validIfaceName(iface) {
		return nil
	}
	out, err := exec.Command("ip", "-6", "-o", "addr", "show", "dev", iface, "scope", "global").Output()
	if err != nil {
		return nil
	}
	addresses := []string{}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		columns := strings.Fields(line)
		if len(columns) < 4 {
			continue
		}
		if columns[3] != "" {
			addresses = append(addresses, columns[3])
		}
	}
	return addresses
}

func ipv6DefaultRoute() string {
	out, err := exec.Command("ip", "-6", "route", "show", "default").Output()
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			return line
		}
	}
	return ""
}

func sysctlValue(key string) string {
	out, err := exec.Command("sysctl", "-n", key).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func ipv6AddressPresent(iface, address string) bool {
	want := address
	if ip, _, err := net.ParseCIDR(address); err == nil {
		want = ip.String()
	}
	for _, have := range ipv6GlobalAddresses(iface) {
		if ip, _, err := net.ParseCIDR(have); err == nil && ip.String() == want {
			return true
		}
		if have == want {
			return true
		}
	}
	return false
}
