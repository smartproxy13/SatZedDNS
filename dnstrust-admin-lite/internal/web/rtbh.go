package web

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"dnstrust-admin-lite/internal/config"
)

// rtbhBridge meneruskan request dashboard ke API v1 RTBH (gunicorn di 127.0.0.1:5000).
//
// Dashboard sengaja TIDAK membuka koneksi PostgreSQL sendiri: semua baca dan tulis
// lewat API supaya logika (containment whitelist, relasi feed, sync_bird) hanya ada
// satu implementasi di Python. Token diambil dari EnvironmentFile systemd
// `/etc/default/rtbh-app` agar tidak ada salinan kedua rahasia di config.json.
type rtbhBridge struct {
	baseURL string
	token   string
	client  *http.Client

	// cache AS BIRD untuk teks halaman login (hindari panggilan API tiap render)
	mu      sync.Mutex
	asValue string
	asAt    time.Time
}

func newRTBHBridge(cfg *config.Config) *rtbhBridge {
	return &rtbhBridge{
		baseURL: strings.TrimRight(cfg.RTBHAPIURL, "/"),
		token:   readEnvValue(cfg.RTBHTokenFile, "RTBH_API_TOKEN"),
		client:  &http.Client{Timeout: 180 * time.Second},
	}
}

// readEnvValue membaca KEY=value sederhana dari berkas EnvironmentFile systemd.
func readEnvValue(path, key string) string {
	if path == "" {
		return ""
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, key+"=") {
			value := strings.TrimSpace(strings.TrimPrefix(line, key+"="))
			return strings.Trim(value, `"'`)
		}
	}
	return ""
}

func (b *rtbhBridge) ready() bool {
	return b != nil && b.token != "" && b.baseURL != ""
}

// localAS membaca settings.bgp_local_as lewat API v1 untuk ditampilkan di halaman
// login. Hasil di-cache 5 menit dan timeout-nya pendek supaya login tidak pernah
// menggantung kalau proses RTBH sedang mati; kegagalan = string kosong (template
// menampilkan teks tanpa nomor AS).
func (b *rtbhBridge) localAS() string {
	if !b.ready() {
		return ""
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.asAt.IsZero() && time.Since(b.asAt) < 5*time.Minute {
		return b.asValue
	}
	// baseURL tidak memuat /api/v1 (config: http://127.0.0.1:5000), sedangkan
	// proxy lain menambahkan prefix itu sendiri — di sini ditulis eksplisit.
	req, err := http.NewRequest(http.MethodGet, strings.TrimRight(b.baseURL, "/")+"/api/v1/settings", nil)
	if err != nil {
		return b.asValue
	}
	req.Header.Set("X-RTBH-Token", b.token)
	client := &http.Client{Timeout: 900 * time.Millisecond}
	resp, err := client.Do(req)
	if err != nil {
		return b.asValue
	}
	defer func() { _ = resp.Body.Close() }()
	var payload struct {
		LocalAS json.RawMessage `json:"bgp_local_as"`
	}
	// API v1 mengembalikan bgp_local_as sebagai string ("152841"), bukan angka:
	// decode via RawMessage lalu validasi numerik supaya tipe berubah pun tetap aman.
	if resp.StatusCode == http.StatusOK && json.NewDecoder(resp.Body).Decode(&payload) == nil {
		as := strings.TrimSpace(strings.Trim(string(payload.LocalAS), `"`))
		if _, err := strconv.Atoi(as); err == nil && as != "" {
			b.asValue = as
			b.asAt = time.Now()
		}
	}
	return b.asValue
}

// forward meneruskan method, query, dan body apa adanya ke API v1; hasilnya
// dikembalikan sebagai status + body mentah supaya JSON tetap utuh.
func (b *rtbhBridge) forward(r *http.Request, sub string) (int, []byte, error) {
	url := b.baseURL + "/api/v1/" + sub
	if r.URL.RawQuery != "" {
		url += "?" + r.URL.RawQuery
	}
	var body io.Reader
	if r.Method != http.MethodGet && r.Body != nil {
		body = r.Body
	}
	req, err := http.NewRequestWithContext(r.Context(), r.Method, url, body)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("X-RTBH-Token", b.token)
	if ct := r.Header.Get("Content-Type"); ct != "" {
		req.Header.Set("Content-Type", ct)
	} else {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := b.client.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("API RTBH tidak dapat dihubungi: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return 0, nil, err
	}
	return resp.StatusCode, raw, nil
}

// rtbhActionLabel memberi nama aksi yang enak dibaca untuk Activity log.
func rtbhActionLabel(sub string) string {
	switch sub {
	case "blacklist/add":
		return "RTBH: tambah blacklist"
	case "blacklist/delete":
		return "RTBH: hapus blacklist"
	case "blacklist/clear":
		return "RTBH: kosongkan blacklist"
	case "whitelist/add":
		return "RTBH: tambah whitelist"
	case "whitelist/delete":
		return "RTBH: hapus whitelist"
	case "whitelist/asn/add":
		return "RTBH: whitelist ASN"
	case "whitelist/asn/delete":
		return "RTBH: cabut whitelist ASN"
	case "feeds":
		return "RTBH: simpan feed"
	case "feeds/toggle":
		return "RTBH: toggle feed"
	case "feeds/delete":
		return "RTBH: hapus feed"
	case "feeds/sync":
		return "RTBH: sync feed"
	case "peers/add":
		return "RTBH: simpan peer"
	case "peers/policy":
		return "RTBH: ubah policy peer"
	case "peers/remote-as":
		return "RTBH: ubah remote AS"
	case "peers/local-as":
		return "RTBH: ubah local AS"
	case "peers/delete":
		return "RTBH: hapus peer"
	case "settings":
		return "RTBH: ubah settings"
	case "logs/clear":
		return "RTBH: bersihkan log"
	case "bird/sync":
		return "RTBH: sync BIRD"
	}
	return "RTBH: " + sub
}

// rtbhSummary merangkum body JSON jadi satu baris untuk Activity log.
func rtbhSummary(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil {
		return ""
	}
	parts := make([]string, 0, 4)
	for _, key := range []string{"inserted", "added", "deleted", "removed", "removed_blackholes",
		"prefixes", "entries", "synced", "elapsed", "local_as"} {
		if value, ok := payload[key]; ok {
			parts = append(parts, fmt.Sprintf("%s=%v", key, value))
		}
	}
	return strings.Join(parts, " ")
}

// handleRTBH meneruskan /api/rtbh/<path> ke API v1 dan mencatat aksi tulis.
func (s *Server) handleRTBH(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.RTBHEnabled {
		writeError(w, http.StatusServiceUnavailable, "integrasi RTBH belum aktif (rtbh_enabled=false)")
		return
	}
	if !s.rtbh.ready() {
		writeError(w, http.StatusServiceUnavailable, "token RTBH tidak terbaca dari "+s.cfg.RTBHTokenFile)
		return
	}
	sub := strings.TrimPrefix(r.URL.Path, "/api/rtbh/")
	sub = strings.Trim(sub, "/")
	if sub == "" {
		writeError(w, http.StatusNotFound, "endpoint RTBH tidak dikenal")
		return
	}

	status, raw, err := s.rtbh.forward(r, sub)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	if r.Method == http.MethodPost {
		label := rtbhActionLabel(sub)
		if status >= 200 && status < 300 {
			s.actions.Record(label, "success", "selesai", rtbhSummary(raw))
		} else {
			message := strings.TrimSpace(string(raw))
			if len(message) > 200 {
				message = message[:200]
			}
			s.actions.Record(label, "error", message, "")
		}
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(raw)
}
