package blacklist

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

type Source struct {
	Name string `json:"name"`
	// Kind membedakan sumber yang diunduh lewat HTTP dari sumber yang isinya
	// dipasok proses lain (mis. komdigi lewat AXFR oleh dnstrust-komdigi-sync).
	Kind       string `json:"kind"`
	URL        string `json:"url"`
	Format     string `json:"format"`
	Enabled    bool   `json:"enabled"`
	Count      int    `json:"count"`
	Status     string `json:"status"`
	FetchedAt  string `json:"fetched_at"`
	Error      string `json:"error"`
	MinDomains int    `json:"min_domains"`
	MinBytes   int    `json:"min_bytes"`
	// SHA256 = pin integritas opsional untuk isi unduhan (hex 64). Bila diisi,
	// updater menolak isi yang hash-nya berbeda dan memakai cache terakhir.
	SHA256 string `json:"sha256,omitempty"`
}

type SourceTest struct {
	DetectedFormat string   `json:"detected_format"`
	Domains        int      `json:"domains"`
	Samples        []string `json:"samples"`
	Bytes          int      `json:"bytes"`
}

var sourceNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
var sourceSHA256RE = regexp.MustCompile(`^[a-f0-9]{64}$`)

// blockedIP menolak alamat yang tidak boleh dihubungi fitur unduh sumber:
// loopback, jaringan privat, link-local (termasuk metadata cloud 169.254.169.254),
// multicast, dan unspecified. Ini mencegah SSRF lewat URL sumber.
func blockedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified()
}

// validateSourceURL memeriksa bentuk URL dan menolak host internal yang
// ditulis langsung (IP literal / localhost). Resolusi DNS diperiksa lagi saat
// koneksi dibuka lewat safeHTTPClient.
func validateSourceURL(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("URL sumber wajib http(s)://")
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "" {
		return fmt.Errorf("URL sumber tanpa host")
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") {
		return fmt.Errorf("host sumber tidak diizinkan: %s", host)
	}
	if ip := net.ParseIP(host); ip != nil && blockedIP(ip) {
		return fmt.Errorf("alamat sumber tidak diizinkan: %s", host)
	}
	return nil
}

func safeDialControl(network, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	if blockedIP(net.ParseIP(host)) {
		return fmt.Errorf("alamat tujuan %s tidak diizinkan (loopback/privat/link-local)", host)
	}
	return nil
}

// safeHTTPClient membuat client yang menolak koneksi ke IP internal setelah
// DNS dikembalikan, sehingga DNS rebinding tidak bisa melewati validasi.
func safeHTTPClient(timeout time.Duration) *http.Client {
	dialer := &net.Dialer{Timeout: 10 * time.Second, Control: safeDialControl}
	transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           dialer.DialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 20 * time.Second,
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("terlalu banyak redirect")
			}
			return validateSourceURL(req.URL.String())
		},
	}
}

func parseKeyValues(content string) map[string]string {
	out := map[string]string{}
	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if idx := strings.IndexByte(line, '='); idx > 0 {
			out[line[:idx]] = line[idx+1:]
		}
	}
	return out
}

func (m *Manager) Sources() ([]Source, error) {
	entries, err := os.ReadDir(m.Cfg.SourcesDir)
	if err != nil {
		if os.IsNotExist(err) {
			return []Source{}, nil
		}
		return nil, err
	}
	out := []Source{}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".conf") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(m.Cfg.SourcesDir, entry.Name()))
		if err != nil {
			continue
		}
		values := parseKeyValues(string(data))
		name := values["SOURCE_NAME"]
		if name == "" {
			name = strings.TrimSuffix(entry.Name(), ".conf")
		}
		src := Source{
			Name: name, URL: values["SOURCE_URL"], Format: values["SOURCE_FORMAT"],
			Kind:       values["SOURCE_KIND"],
			Enabled:    values["SOURCE_ENABLED"] != "0",
			MinDomains: atoi(values["SOURCE_MIN_DOMAINS"]), MinBytes: atoi(values["SOURCE_MIN_BYTES"]),
			SHA256: strings.TrimSpace(values["SOURCE_SHA256"]),
		}
		if src.Kind == "" {
			src.Kind = "http"
		}
		if src.Kind == "axfr" {
			// URL HTTP tidak dipakai sumber AXFR; jangan tampilkan seolah masih
			// diunduh, dan jangan sampai masuk ke form edit sebagai URL aktif.
			src.URL = ""
		}
		if src.Format == "" {
			src.Format = "auto"
		}
		statusData, _ := os.ReadFile(filepath.Join(filepath.Dir(m.Cfg.ManualFile), "sources", name+".status"))
		statusValues := parseKeyValues(string(statusData))
		src.Count = atoi(statusValues["count"])
		src.Status = statusValues["status"]
		src.FetchedAt = statusValues["fetched_at"]
		src.Error = statusValues["error"]
		if src.Status == "" || src.Status == "unknown" {
			metadata := m.Metadata()
			if metadata["source_name"] == name || metadata["source_url"] == src.URL {
				src.Status = "ok"
				src.Count = atoi(metadata["active_domains"])
				src.FetchedAt = metadata["updated_at"]
			} else {
				src.Status = "unknown"
			}
		}
		out = append(out, src)
	}
	return out, nil
}

func atoi(value string) int {
	var out int
	fmt.Sscanf(strings.TrimSpace(value), "%d", &out)
	return out
}

// NameTaken melaporkan file sumber lain yang sudah memakai SOURCE_NAME ini,
// supaya sumber yang sama tidak terdaftar dua kali (fetch dobel + status saling
// menimpa).
func (m *Manager) NameTaken(name, exceptFile string) (string, bool) {
	entries, err := os.ReadDir(m.Cfg.SourcesDir)
	if err != nil {
		return "", false
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".conf") {
			continue
		}
		if entry.Name() == exceptFile {
			continue
		}
		data, err := os.ReadFile(filepath.Join(m.Cfg.SourcesDir, entry.Name()))
		if err != nil {
			continue
		}
		values := parseKeyValues(string(data))
		declared := values["SOURCE_NAME"]
		if declared == "" {
			declared = strings.TrimSuffix(entry.Name(), ".conf")
		}
		if strings.EqualFold(declared, name) {
			return entry.Name(), true
		}
	}
	return "", false
}

// sourceFile mencari file .conf yang mendeklarasikan SOURCE_NAME sama dengan
// name. File sumber produksi memakai prefiks urutan (mis. 10-komdigi.conf),
// jadi menebak name+".conf" membuat edit/hapus sumber bawaan selalu gagal.
func (m *Manager) sourceFile(name string) (string, bool) {
	entries, err := os.ReadDir(m.Cfg.SourcesDir)
	if err != nil {
		return "", false
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".conf") {
			continue
		}
		data, err := os.ReadFile(pathJoin(m.Cfg.SourcesDir, entry.Name()))
		if err != nil {
			continue
		}
		declared := parseKeyValues(string(data))["SOURCE_NAME"]
		if declared == "" {
			declared = strings.TrimSuffix(entry.Name(), ".conf")
		}
		if strings.EqualFold(strings.TrimSpace(declared), name) {
			return entry.Name(), true
		}
	}
	return "", false
}

// WriteSource menyimpan definisi sumber. overwrite=true dipakai oleh alur Edit
// (boleh mengubah URL sumber yang sudah ada); false menolak menimpa diam-diam.
func (m *Manager) WriteSource(src Source, overwrite bool) error {
	name := strings.ToLower(strings.TrimSpace(src.Name))
	if !sourceNameRE.MatchString(name) {
		return fmt.Errorf("nama sumber harus ^[a-z0-9][a-z0-9_-]{0,31}$")
	}
	if u, err := url.Parse(src.URL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("URL sumber wajib http(s)://")
	}
	if err := validateSourceURL(src.URL); err != nil {
		return err
	}
	sha := strings.ToLower(strings.TrimSpace(src.SHA256))
	if sha != "" && !sourceSHA256RE.MatchString(sha) {
		return fmt.Errorf("sha256 sumber harus 64 karakter hex")
	}
	switch src.Format {
	case "", "domains", "hosts", "adblock", "rpz", "urls", "auto":
	default:
		return fmt.Errorf("format sumber tidak dikenal: %s", src.Format)
	}
	if src.Format == "" {
		src.Format = "auto"
	}
	target := name + ".conf"
	if found, ok := m.sourceFile(name); ok {
		target = found
	}
	// Sumber berjenis axfr dipasok dnstrust-komdigi-sync. Menimpanya lewat form
	// akan menghapus SOURCE_KIND=axfr sehingga pipeline HTTP kembali menarik
	// daftar lama — tolak di server, bukan hanya disembunyikan di UI.
	// Pin hash dipertahankan saat edit dari dashboard (form tidak mengirim
	// sha256) hanya bila URL-nya sama. Bila URL diganti, pin lama pasti tidak
	// cocok lagi sehingga harus dilepas agar sumber tidak selalu degraded.
	var existingValues map[string]string
	if existing, err := os.ReadFile(pathJoin(m.Cfg.SourcesDir, target)); err == nil {
		existingValues = parseKeyValues(string(existing))
		if existingValues["SOURCE_KIND"] == "axfr" {
			return fmt.Errorf("sumber %q dikelola dnstrust-komdigi-sync (AXFR) dan tidak bisa diubah dari daftar sumber", name)
		}
		if sha == "" && existingValues["SOURCE_URL"] == src.URL {
			sha = strings.ToLower(strings.TrimSpace(existingValues["SOURCE_SHA256"]))
		}
	}
	// Tolak nama duplikat milik sumber LAIN (file dengan SOURCE_NAME sama).
	if conflict, taken := m.NameTaken(name, target); taken {
		return fmt.Errorf("nama sumber %q sudah dipakai oleh %s", name, conflict)
	}
	if existing, err := os.ReadFile(pathJoin(m.Cfg.SourcesDir, target)); err == nil && !overwrite {
		if currentURL := parseKeyValues(string(existing))["SOURCE_URL"]; currentURL != "" && currentURL != src.URL {
			return fmt.Errorf("sumber %q sudah ada dengan URL berbeda (%s); gunakan tombol Edit", name, currentURL)
		}
	}
	enabled := "0"
	if src.Enabled {
		enabled = "1"
	}
	content := fmt.Sprintf(`SOURCE_NAME=%s
SOURCE_URL=%s
SOURCE_FORMAT=%s
SOURCE_ENABLED=%s
SOURCE_MIN_DOMAINS=%d
SOURCE_MIN_BYTES=%d
`, name, src.URL, src.Format, enabled, src.MinDomains, src.MinBytes)
	if sha != "" {
		content += fmt.Sprintf("SOURCE_SHA256=%s\n", sha)
	}
	return atomic(pathJoin(m.Cfg.SourcesDir, target), content)
}

func (m *Manager) DeleteSource(name string) error {
	name = strings.ToLower(strings.TrimSpace(name))
	if !sourceNameRE.MatchString(name) {
		return fmt.Errorf("nama sumber tidak valid")
	}
	found, ok := m.sourceFile(name)
	if !ok {
		return os.ErrNotExist
	}
	data, err := os.ReadFile(pathJoin(m.Cfg.SourcesDir, found))
	if err != nil {
		return err
	}
	if parseKeyValues(string(data))["SOURCE_KIND"] == "axfr" {
		return fmt.Errorf("sumber %q dikelola dnstrust-komdigi-sync (AXFR) dan tidak bisa dihapus dari daftar sumber", name)
	}
	return os.Remove(pathJoin(m.Cfg.SourcesDir, found))
}

func (m *Manager) TestSource(rawURL, format string) (SourceTest, error) {
	if err := validateSourceURL(rawURL); err != nil {
		return SourceTest{}, err
	}
	client := safeHTTPClient(30 * time.Second)
	response, err := client.Get(rawURL)
	if err != nil {
		return SourceTest{}, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return SourceTest{}, fmt.Errorf("HTTP %d", response.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, 64<<20))
	if err != nil {
		return SourceTest{}, err
	}
	detected := format
	if detected == "" || detected == "auto" {
		detected = detectFormat(string(data))
	}
	domains := parseDomains(string(data), detected)
	samples := domains
	if len(samples) > 5 {
		samples = samples[:5]
	}
	return SourceTest{DetectedFormat: detected, Domains: len(domains), Samples: samples, Bytes: len(data)}, nil
}

func detectFormat(content string) string {
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "||") {
			return "adblock"
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && (fields[0] == "0.0.0.0" || fields[0] == "127.0.0.1") {
			return "hosts"
		}
		break
	}
	return "domains"
}

func parseDomains(content, format string) []string {
	out := []string{}
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") || strings.HasPrefix(line, ";") {
			continue
		}
		switch format {
		case "hosts":
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				out = append(out, fields[1])
			}
		case "adblock":
			line = strings.TrimPrefix(line, "||")
			line = strings.SplitN(line, "^", 2)[0]
			out = append(out, line)
		case "rpz":
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				out = append(out, fields[0])
			}
		case "urls":
			if u, err := url.Parse(line); err == nil && u.Hostname() != "" {
				out = append(out, u.Hostname())
			}
		default:
			out = append(out, line)
		}
	}
	return out
}
