package web

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"dnstrust-admin-lite/internal/unbound"
)

// handleHostIP menyiapkan migrasi IP publik server: menyimpan IP tujuan,
// membuat ulang sertifikat dashboard dengan SAN yang memuat IP itu, dan
// menambahkan subnet-nya ke Client access bila diminta. Perubahan IP di OS
// tetap harus dilakukan operator lalu server direstart.
func (s *Server) handleHostIP(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, s.hostIPView())
		return
	case http.MethodPost:
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var body struct {
		IP     string `json:"ip"`
		AddACL bool   `json:"add_acl"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "body JSON tidak valid")
		return
	}
	ip := strings.TrimSpace(body.IP)
	parsed := net.ParseIP(ip)
	if ip != "" && parsed == nil {
		writeError(w, http.StatusUnprocessableEntity, "IP host tidak valid")
		return
	}
	if parsed != nil && parsed.IsLoopback() {
		writeError(w, http.StatusUnprocessableEntity, "IP loopback tidak bisa dipakai sebagai IP host")
		return
	}

	previous := s.cfg.HostIP
	s.cfg.HostIP = ip
	if s.configPath != "" {
		if err := s.cfg.Save(s.configPath); err != nil {
			s.cfg.HostIP = previous
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}

	sans := certSANs(s.hostIPList(ip))
	if err := writeSelfSignedCert(s.cfg.TLSCertFile, s.cfg.TLSKeyFile, sans); err != nil {
		s.cfg.HostIP = previous
		if s.configPath != "" {
			_ = s.cfg.Save(s.configPath)
		}
		writeError(w, http.StatusInternalServerError, "gagal membuat sertifikat: "+err.Error())
		return
	}

	aclAdded := ""
	if body.AddACL && ip != "" {
		subnet := subnetOf(ip)
		settings, err := s.unbound.Settings()
		if err == nil && !aclCovers(settings.RecursiveClients, ip) {
			if _, err := s.unbound.ApplyPartial(func(st *unbound.Settings) {
				st.RecursiveClients = append(st.RecursiveClients, subnet)
			}); err != nil {
				// Sertifikat sudah jadi; laporkan ACL gagal tanpa membatalkan.
				writeError(w, http.StatusUnprocessableEntity, "sertifikat dibuat, tetapi ACL gagal disimpan: "+err.Error())
				return
			}
			aclAdded = subnet
		}
	}

	detail := fmt.Sprintf("SAN: %s", strings.Join(sans, ","))
	if aclAdded != "" {
		detail += fmt.Sprintf("; ACL ditambahkan: %s", aclAdded)
	}
	detail += "; perlu reboot untuk memakai IP baru"
	s.actions.Record("host_ip_change", "success", "IP host diatur ke "+displayIP(ip), detail)

	// Sertifikat baru dibaca saat service start; restart setelah respons terkirim.
	s.restartDashboardAsync()

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":              true,
		"host_ip":         ip,
		"cert_san":        sans,
		"acl_added":       aclAdded,
		"reboot_required": ip != "",
		"message":         hostIPMessage(ip, aclAdded),
	})
}

// hostIPView merangkum IP aktif, SAN sertifikat saat ini, dan apakah IP tujuan
// sudah aktif di host (kalau belum, berarti masih menunggu reboot).
func (s *Server) hostIPView() map[string]any {
	current := s.hostIPList("")
	registered := s.cfg.HostIP
	pending := registered != "" && !containsString(current, registered)
	return map[string]any{
		"host_ip":     registered,
		"current_ips": current,
		"cert_san":    readCertSAN(s.cfg.TLSCertFile),
		"pending_ip":  pending,
		"subnet":      subnetOf(registered),
	}
}

func displayIP(ip string) string {
	if ip == "" {
		return "otomatis"
	}
	return ip
}

func hostIPMessage(ip, aclAdded string) string {
	if ip == "" {
		return "IP host dikosongkan: sertifikat memakai semua IP aktif saat ini."
	}
	msg := fmt.Sprintf("Sertifikat dashboard sudah memuat %s. Ubah IP host di OS (netplan/nmcli/panel VPS) lalu reboot server; setelah reboot akses https://%s:9080.", ip, ip)
	if aclAdded != "" {
		msg += " Subnet " + aclAdded + " ditambahkan ke Client access."
	}
	return msg
}

// hostIPList mengembalikan alamat IP non-loopback yang aktif, ditambah IP
// tujuan (bila belum aktif) supaya sertifikat tetap benar setelah reboot.
// Interface loopback dilewati seluruhnya karena di sana dipasang alias IP
// resolver publik (8.8.8.8, 1.1.1.1, …) yang bukan milik host ini.
func (s *Server) hostIPList(extra string) []string {
	set := map[string]bool{}
	ifaces, err := net.Interfaces()
	if err == nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagUp == 0 {
				continue
			}
			addrs, err := iface.Addrs()
			if err != nil {
				continue
			}
			for _, addr := range addrs {
				ipnet, ok := addr.(*net.IPNet)
				if !ok || ipnet.IP.IsLoopback() || ipnet.IP.IsLinkLocalUnicast() {
					continue
				}
				set[ipnet.IP.String()] = true
			}
		}
	}
	if extra != "" {
		set[extra] = true
	}
	list := make([]string, 0, len(set))
	for ip := range set {
		list = append(list, ip)
	}
	sort.Strings(list)
	return list
}

// certSANs menyusun entri SAN: selalu localhost + loopback, lalu IP host.
func certSANs(ips []string) []string {
	sans := []string{"DNS:localhost", "IP:127.0.0.1", "IP:::1"}
	seen := map[string]bool{"127.0.0.1": true, "::1": true}
	for _, ip := range ips {
		if seen[ip] {
			continue
		}
		seen[ip] = true
		sans = append(sans, "IP:"+ip)
	}
	return sans
}

// subnetOf mengembalikan /24 untuk IPv4 dan /64 untuk IPv6.
func subnetOf(ip string) string {
	parsed := net.ParseIP(strings.TrimSpace(ip))
	if parsed == nil {
		return ""
	}
	if v4 := parsed.To4(); v4 != nil {
		return fmt.Sprintf("%d.%d.%d.0/24", v4[0], v4[1], v4[2])
	}
	return parsed.Mask(net.CIDRMask(64, 128)).String() + "/64"
}

// aclCovers melaporkan apakah salah satu CIDR di Client access memuat ip.
func aclCovers(cidrs []string, ip string) bool {
	parsed := net.ParseIP(strings.TrimSpace(ip))
	if parsed == nil {
		return false
	}
	for _, item := range cidrs {
		_, network, err := net.ParseCIDR(strings.TrimSpace(item))
		if err != nil {
			continue
		}
		if network.Contains(parsed) {
			return true
		}
	}
	return false
}

func containsString(list []string, value string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}

// writingSelfSignedCert membuat sertifikat self-signed baru secara atomik.
func writeSelfSignedCert(certPath, keyPath string, sans []string) error {
	if certPath == "" || keyPath == "" {
		return fmt.Errorf("path sertifikat/key kosong")
	}
	if _, err := exec.LookPath("openssl"); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(certPath), 0o750); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o750); err != nil {
		return err
	}
	tmpCert := certPath + ".new"
	tmpKey := keyPath + ".new"
	defer os.Remove(tmpCert)
	defer os.Remove(tmpKey)

	cmd := exec.Command("openssl", "req", "-x509", "-newkey", "rsa:2048", "-sha256", "-nodes",
		"-days", "825", "-keyout", tmpKey, "-out", tmpCert,
		"-subj", "/CN=dnstrust-admin",
		"-addext", "subjectAltName="+strings.Join(sans, ","))
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("openssl: %v: %s", err, strings.TrimSpace(string(out)))
	}
	if err := os.Chmod(tmpKey, 0o600); err != nil {
		return err
	}
	if err := os.Chmod(tmpCert, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmpKey, keyPath); err != nil {
		return err
	}
	return os.Rename(tmpCert, certPath)
}

// readCertSAN membaca SAN sertifikat aktif (untuk ditampilkan di dashboard).
// Output `openssl x509 -ext` berbeda antar versi: OpenSSL 3 mencetak
// "X509v3 Subject Alternative Name:" lalu daftar di baris berikutnya, sedangkan
// sebagian build mencetak "subjectAltName=IP:..." dalam satu baris.
func readCertSAN(path string) []string {
	if path == "" {
		return nil
	}
	out, err := exec.Command("openssl", "x509", "-in", path, "-noout", "-ext", "subjectAltName").CombinedOutput()
	if err != nil {
		return nil
	}
	text := string(out)
	if index := strings.Index(text, "subjectAltName="); index >= 0 {
		text = text[index+len("subjectAltName="):]
	} else if strings.Contains(text, "Subject Alternative Name") {
		if nl := strings.Index(text, "\n"); nl >= 0 {
			text = text[nl+1:]
		}
	}
	var sans []string
	for _, part := range strings.FieldsFunc(text, func(r rune) bool { return r == ',' || r == '\n' || r == '\r' }) {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		// Normalisasi bentuk OpenSSL ke bentuk ringkas yang dipakai UI.
		if strings.HasPrefix(part, "IP Address:") {
			part = "IP:" + strings.TrimPrefix(part, "IP Address:")
		}
		sans = append(sans, part)
	}
	return sans
}

// restartDashboardAsync memuat ulang sertifikat baru tanpa memutus respons HTTP
// yang sedang dikirim. Hanya berjalan di instalasi nyata (configPath terisi).
func (s *Server) restartDashboardAsync() {
	// Listen kosong = proses test; jangan sentuh service host.
	if s.configPath == "" || s.cfg.Listen == "" || runtime.GOOS != "linux" {
		return
	}
	go func() {
		time.Sleep(700 * time.Millisecond)
		_ = exec.Command("systemctl", "restart", "--no-block", "dnstrust-admin-lite.service").Run()
	}()
}
