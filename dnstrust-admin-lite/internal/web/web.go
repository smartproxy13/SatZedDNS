package web

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"dnstrust-admin-lite/internal/actions"
	"dnstrust-admin-lite/internal/auth"
	"dnstrust-admin-lite/internal/blacklist"
	"dnstrust-admin-lite/internal/config"
	"dnstrust-admin-lite/internal/metrics"
	"dnstrust-admin-lite/internal/unbound"
)

const sessionCookie = "dnstrust_session"

type Server struct {
	cfg        *config.Config
	configPath string
	unbound    *unbound.Manager
	blacklist  *blacklist.Manager
	metrics    *metrics.Store
	actions    *actions.Manager
	assets     fs.FS
	index      *template.Template
	login      *template.Template
	// serviceState bisa diganti pada test untuk membaca state unbound tanpa
	// memanggil systemctl sungguhan.
	serviceState func() (string, string)
	// loginFail menahan pencatatan login gagal berulang dari IP yang sama supaya
	// Activity log tidak bisa dibanjiri percobaan brute-force.
	loginMu     sync.Mutex
	loginFailAt map[string]time.Time
	// loginThrottle membatasi percobaan login per IP: setelah batas gagal
	// tercapai, IP dikunci sementara.
	loginThrottle map[string]*loginAttempt
	// banMu/knownBans: cache IP yang sudah dicatat di Activity log sebagai
	// korban rate limit nftables (lihat pollNftablesBans).
	banMu     sync.Mutex
	knownBans map[string]time.Time
	// nftablesMu menyerialisasi simpan/pulihkan/toggle nftables supaya dua
	// request bersamaan tidak saling menimpa berkas/settings/backup.
	nftablesMu sync.Mutex
	// Akumulator event rate limit (lihat watchRateLimit).
	rateMu            sync.Mutex
	ratePendingIP     float64
	ratePendingDomain float64
	rateFirstHit      time.Time
	rateLastLog       time.Time
	// rtbh meneruskan request dashboard ke API v1 RTBH (Python, 127.0.0.1:5000).
	rtbh *rtbhBridge
}

func New(cfg *config.Config, configPath string, assets fs.FS) (*Server, error) {
	index, err := template.ParseFS(assets, "index.html")
	if err != nil {
		return nil, fmt.Errorf("parse index: %w", err)
	}
	login, err := template.New("login").Parse(loginHTML)
	if err != nil {
		return nil, fmt.Errorf("parse login: %w", err)
	}
	bl := blacklist.New(cfg)
	server := &Server{
		cfg: cfg, configPath: configPath,
		unbound: unbound.New(cfg), blacklist: bl,
		metrics: metrics.NewStore(cfg, bl), actions: actions.New(cfg.ActionsFile),
		assets: assets, index: index, login: login,
		loginFailAt:   map[string]time.Time{},
		loginThrottle: map[string]*loginAttempt{},
		rtbh:          newRTBHBridge(cfg),
	}
	server.serviceState = server.unboundServiceState
	server.actions.SetExecutor(server.executeAction)
	// Selesaikan aksi restart yang terputus oleh restart service (Requires=).
	server.recoverRestartAction()
	// Ringkasan feed diambil ulang saat finish (count per sumber baru terisi
	// setelah updater selesai), jadi jangan ditangkap saat startup.
	server.actions.SetFeedSummary(func() string { return server.feedSummary() })
	return server, nil
}

func (s *Server) StartCollector() {
	// Setiap sampel metrik ikut memantau penolakan rate limit, supaya Activity
	// log mencatat saat ada IP/domain yang benar-benar kena batas.
	s.metrics.SetOnSample(s.watchRateLimit)
	s.metrics.Start(30 * time.Second)
	// Pantau set ban nftables dan catat IP yang baru diblokir ke Activity log.
	go s.watchNftablesBans()
}

// rateLimitLogCooldown = jarak minimum antar-event rate limit di Activity log.
// Tanpa ini, banjir pada satu domain akan menulis satu event tiap 30 detik.
const rateLimitLogCooldown = 5 * time.Minute

// watchRateLimit mencatat event Activity log ketika unbound menolak query
// karena rate limit. Sampel metrik berisi delta tiap +/-30 detik, jadi angka
// yang dicatat adalah jumlah query yang ditolak pada jendela tersebut.
func (s *Server) watchRateLimit(sample metrics.Sample) {
	hitsIP := sample.IPRateLimited
	hitsDomain := sample.DomainRateLimited
	if hitsIP <= 0 && hitsDomain <= 0 {
		return
	}
	s.rateMu.Lock()
	defer s.rateMu.Unlock()
	if s.rateFirstHit.IsZero() {
		s.rateFirstHit = time.Unix(sample.At, 0)
	}
	s.ratePendingIP += hitsIP
	s.ratePendingDomain += hitsDomain
	if !s.rateLastLog.IsZero() && time.Since(s.rateLastLog) < rateLimitLogCooldown {
		return
	}
	window := time.Since(s.rateFirstHit)
	if window < 30*time.Second {
		window = 30 * time.Second
	}
	total := s.ratePendingIP + s.ratePendingDomain
	detail := fmt.Sprintf("%s query ditolak dalam %s (per IP %s · per domain %s) — turunkan/sesuaikan batas kalau ini bukan serangan",
		rupiah(int(total)), window.Round(time.Second), rupiah(int(s.ratePendingIP)), rupiah(int(s.ratePendingDomain)))
	s.actions.Record("rate_limit_hit", "warning", "Rate limit menolak query", detail)
	s.ratePendingIP = 0
	s.ratePendingDomain = 0
	s.rateFirstHit = time.Time{}
	s.rateLastLog = time.Now()
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/login", s.handleLogin)
	mux.HandleFunc("/logout", s.handleLogout)
	mux.HandleFunc("/api/", s.handleAPI)
	mux.HandleFunc("/assets/", s.handleAssets)
	mux.HandleFunc("/", s.handleIndex)
	return securityHeaders(mux)
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(value)
}

func writeError(w http.ResponseWriter, code int, message string) {
	writeJSON(w, code, map[string]string{"error": message})
}

// EnsureUnboundIncludes memastikan unbound.conf meng-include berkas yang
// dikelola dashboard tapi belum tentu ada di instalasi lama (rate limit).
// Dipanggil sekali saat start; kegagalan tidak boleh menggagalkan dashboard.
func (s *Server) EnsureUnboundIncludes() {
	if err := s.unbound.EnsureIncludes(); err != nil {
		log.Printf("include unbound belum lengkap: %v", err)
	}
}

// writeMassRemoval membalas penolakan penghapusan massal dengan kode yang bisa
// dipakai UI untuk menawarkan konfirmasi (confirm_remove=true), bukan sekadar
// pesan error.
func writeMassRemoval(w http.ResponseWriter, err *unbound.MassRemovalError) bool {
	if err == nil {
		return false
	}
	sample := err.Removed
	if len(sample) > 10 {
		sample = sample[:10]
	}
	writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
		"error":   err.Error(),
		"code":    "mass_removal",
		"field":   err.Field,
		"removed": len(err.Removed),
		"sample":  sample,
	})
	return true
}

// asMassRemoval mengembalikan *MassRemovalError dari err bila ada.
func asMassRemoval(err error) *unbound.MassRemovalError {
	var mass *unbound.MassRemovalError
	if errors.As(err, &mass) {
		return mass
	}
	return nil
}

// listFieldItems mengambil nilai field berbentuk daftar dari Settings.
func listFieldItems(settings unbound.Settings, field string) ([]string, bool) {
	switch field {
	case "whitelist":
		return settings.Whitelist, true
	case "recursive_clients":
		return settings.RecursiveClients, true
	case "host_records":
		return settings.HostRecords, true
	case "block_ips":
		return settings.BlockIPs, true
	case "safesearch_engines":
		return settings.SafeSearchEngines, true
	}
	return nil, false
}

// listChangeDetail merangkum perubahan daftar untuk Activity log, mis.
// "710 → 682 entri · −28: applovin.com, appsflyer.com, …". Tanpa ini,
// kehilangan entri hanya terlihat sebagai "diperbarui".
func listChangeDetail(before, after []string) string {
	beforeSet := make(map[string]struct{}, len(before))
	for _, item := range before {
		beforeSet[item] = struct{}{}
	}
	afterSet := make(map[string]struct{}, len(after))
	for _, item := range after {
		afterSet[item] = struct{}{}
	}
	added := make([]string, 0)
	for item := range afterSet {
		if _, ok := beforeSet[item]; !ok {
			added = append(added, item)
		}
	}
	removed := make([]string, 0)
	for item := range beforeSet {
		if _, ok := afterSet[item]; !ok {
			removed = append(removed, item)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	parts := []string{fmt.Sprintf("%d → %d entri", len(beforeSet), len(afterSet))}
	if len(added) > 0 {
		parts = append(parts, "+"+sampleItems(added))
	}
	if len(removed) > 0 {
		parts = append(parts, "−"+sampleItems(removed))
	}
	return strings.Join(parts, " · ")
}

// sampleItems meringkas daftar panjang: "28: a, b, c, …".
func sampleItems(items []string) string {
	const limit = 8
	if len(items) <= limit {
		return fmt.Sprintf("%d: %s", len(items), strings.Join(items, ", "))
	}
	return fmt.Sprintf("%d: %s, …", len(items), strings.Join(items[:limit], ", "))
}

// cacheCounts = jumlah entri cache unbound saat ini (dari stats_noreset).
type cacheCounts struct {
	msg   int
	rrset int
}

// parseCacheCounts membaca msg.cache.count dan rrset.cache.count dari output
// `unbound-control stats_noreset`.
func parseCacheCounts(stats string) cacheCounts {
	var counts cacheCounts
	for _, line := range strings.Split(stats, "\n") {
		key, value, found := strings.Cut(strings.TrimSpace(line), "=")
		if !found {
			continue
		}
		parsed, err := strconv.Atoi(strings.TrimSpace(value))
		if err != nil {
			continue
		}
		switch key {
		case "msg.cache.count":
			counts.msg = parsed
		case "rrset.cache.count":
			counts.rrset = parsed
		}
	}
	return counts
}

// cacheCounters membaca statistik cache dari unbound; kegagalan dianggap 0
// (aksi tetap boleh jalan, hanya detail angkanya tidak lengkap).
func (s *Server) cacheCounters() cacheCounts {
	out, err := exec.Command(s.cfg.UnboundControl, "-c", s.cfg.UnboundConfig, "stats_noreset").Output()
	if err != nil {
		return cacheCounts{}
	}
	return parseCacheCounts(string(out))
}

// rateLimitDetail merangkum setelan rate limit untuk Activity log.
func rateLimitDetail(r unbound.RateLimit) string {
	nilai := fmt.Sprintf("ip %d/s (factor %d) · domain %d/s (factor %d)",
		r.IPRPS, r.IPFactor, r.DomainRPS, r.DomainFactor)
	if !r.Enabled {
		return "nonaktif — nilai tersimpan " + nilai
	}
	backoff := ""
	if r.IPBackoff {
		backoff = " · backoff aktif"
	}
	return "aktif · " + nilai + backoff
}

func (s *Server) session(r *http.Request) (string, error) {
	cookie, err := r.Cookie(sessionCookie)
	if err != nil {
		return "", auth.ErrInvalidSession
	}
	if err := auth.ValidateSession(cookie.Value, s.cfg.SessionKey); err != nil {
		return "", err
	}
	return cookie.Value, nil
}

func (s *Server) validCSRF(r *http.Request, token string) bool {
	provided := r.Header.Get("X-CSRF-Token")
	if provided == "" {
		return false
	}
	expected := auth.CSRFToken(token, s.cfg.SessionKey)
	return subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) == 1
}

// loginView adalah data template halaman login asli.
type loginView struct {
	Version string
	LocalAS string
	Error   bool
	Locked  bool
	Changed bool
}

const (
	// loginMaxFailures = jumlah kegagalan per IP dalam loginWindow sebelum IP
	// dikunci selama loginLockout. 10 percobaan memberi ruang bagi salah ketik
	// tetapi membuat brute-force online tidak praktis.
	loginMaxFailures = 10
	loginWindow      = 10 * time.Minute
	loginLockout     = 15 * time.Minute
)

type loginAttempt struct {
	count    int
	first    time.Time
	lockedAt time.Time
}

// loginBlocked melaporkan apakah IP sedang dikunci karena terlalu banyak
// percobaan login gagal.
func (s *Server) loginBlocked(ip string) bool {
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	if s.loginThrottle == nil {
		s.loginThrottle = map[string]*loginAttempt{}
	}
	attempt, ok := s.loginThrottle[ip]
	if !ok {
		return false
	}
	if !attempt.lockedAt.IsZero() {
		if time.Since(attempt.lockedAt) < loginLockout {
			return true
		}
		delete(s.loginThrottle, ip)
		return false
	}
	if time.Since(attempt.first) > loginWindow {
		delete(s.loginThrottle, ip)
	}
	return false
}

// recordLoginFailure menambah penghitung kegagalan dan mengunci IP saat batas
// tercapai. Entri kedaluwarsa dibersihkan supaya map tidak tumbuh tanpa batas.
func (s *Server) recordLoginFailure(ip string) {
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	if s.loginThrottle == nil {
		s.loginThrottle = map[string]*loginAttempt{}
	}
	now := time.Now()
	attempt, ok := s.loginThrottle[ip]
	if !ok || time.Since(attempt.first) > loginWindow {
		attempt = &loginAttempt{first: now}
		s.loginThrottle[ip] = attempt
	}
	attempt.count++
	if attempt.count >= loginMaxFailures && attempt.lockedAt.IsZero() {
		attempt.lockedAt = now
	}
	if len(s.loginThrottle) > 4096 {
		for key, item := range s.loginThrottle {
			if key == ip {
				continue
			}
			expired := (!item.lockedAt.IsZero() && now.Sub(item.lockedAt) > loginLockout) ||
				(item.lockedAt.IsZero() && now.Sub(item.first) > loginWindow)
			if expired {
				delete(s.loginThrottle, key)
			}
		}
	}
}

func (s *Server) clearLoginFailures(ip string) {
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	delete(s.loginThrottle, ip)
}

// renderLogin merender halaman login ke buffer dulu supaya error template
// tidak berubah menjadi halaman kosong dengan status 200.
func (s *Server) renderLogin(w http.ResponseWriter, status int, view loginView) {
	if view.Version == "" {
		view.Version = s.cfg.Version
	}
	if view.LocalAS == "" {
		// Dibaca dari settings RTBH (bgp_local_as), bukan angka hardcode.
		view.LocalAS = s.rtbh.localAS()
	}
	var body bytes.Buffer
	if err := s.login.Execute(&body, view); err != nil {
		log.Printf("render login: %v", err)
		http.Error(w, "gagal merender halaman login: "+err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(body.Bytes())
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		s.renderLogin(w, http.StatusOK, loginView{Changed: r.URL.Query().Get("changed") == "1"})
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	password := r.FormValue("password")
	ip, agent := s.loginContext(r)
	if s.loginBlocked(ip) {
		s.renderLogin(w, http.StatusTooManyRequests, loginView{Locked: true})
		return
	}
	if !auth.CheckPassword(s.cfg.PasswordHash, password) {
		s.recordLoginFailure(ip)
		// Login gagal dicatat untuk audit, tetapi dibatasi 1 entri per IP per 30
		// detik supaya percobaan brute-force tidak menghapus riwayat lain.
		if s.shouldRecordLoginFailure(ip) {
			s.actions.Record("login_failed", "error", "Login dashboard gagal (password salah)",
				fmt.Sprintf("ip=%s agent=%s", ip, agent))
		}
		s.renderLogin(w, http.StatusUnauthorized, loginView{Error: true})
		return
	}
	s.clearLoginFailures(ip)
	token, err := auth.NewSession(s.cfg.SessionKey, 12*time.Hour)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: token, Path: "/", HttpOnly: true,
		Secure:   r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https",
		SameSite: http.SameSiteLaxMode, MaxAge: int((12 * time.Hour).Seconds()),
	})
	s.actions.Record("login_success", "success", "Login dashboard berhasil",
		fmt.Sprintf("ip=%s agent=%s", ip, agent))
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// loginContext mengembalikan IP klien dan user-agent singkat untuk audit login.
// X-Forwarded-For hanya dipakai bila permintaan datang dari proxy lokal
// (loopback/private) — kalau tidak, header itu bisa dipalsukan klien langsung.
func (s *Server) loginContext(r *http.Request) (string, string) {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	remote := net.ParseIP(strings.TrimSpace(host))
	if remote != nil && (remote.IsLoopback() || remote.IsPrivate()) {
		for _, value := range []string{r.Header.Get("X-Real-IP"), r.Header.Get("X-Forwarded-For")} {
			candidate := strings.TrimSpace(strings.Split(value, ",")[0])
			if net.ParseIP(candidate) != nil {
				host = candidate
				break
			}
		}
	}
	agent := strings.TrimSpace(r.UserAgent())
	if len(agent) > 80 {
		agent = agent[:80] + "…"
	}
	if agent == "" {
		agent = "-"
	}
	return host, agent
}

// shouldRecordLoginFailure membatasi satu entri per IP per 30 detik.
func (s *Server) shouldRecordLoginFailure(ip string) bool {
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	if s.loginFailAt == nil {
		s.loginFailAt = map[string]time.Time{}
	}
	if last, ok := s.loginFailAt[ip]; ok && time.Since(last) < 30*time.Second {
		return false
	}
	s.loginFailAt[ip] = time.Now()
	return true
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true,
		Secure:   r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https",
		SameSite: http.SameSiteLaxMode,
	})
	// Tombol "Sign out" di topbar adalah form POST biasa, jadi browser
	// menavigasi ke /logout. Tanpa redirect, body JSON {"ok":true} tampil
	// sebagai halaman putih kosong. Klien fetch/JSON tetap dapat JSON.
	if strings.Contains(r.Header.Get("Accept"), "application/json") {
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
		return
	}
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	token, err := s.session(r)
	if err != nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	// Render ke buffer dulu: kalau template gagal (mis. HTML rusak), jangan kirim
	// body kosong dengan status 200 — halaman blank tanpa petunjuk apa pun.
	var body bytes.Buffer
	if err := s.index.Execute(&body, map[string]string{
		"CSRF":    auth.CSRFToken(token, s.cfg.SessionKey),
		"Version": s.cfg.Version,
	}); err != nil {
		log.Printf("render index: %v", err)
		http.Error(w, "gagal merender dashboard: "+err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(body.Bytes())
}

func (s *Server) handleAssets(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(path.Clean(r.URL.Path), "/assets/web/")
	if name == "" || strings.Contains(name, "..") {
		http.NotFound(w, r)
		return
	}
	switch {
	case strings.HasSuffix(name, ".js"):
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	case strings.HasSuffix(name, ".css"):
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
	case strings.HasSuffix(name, ".svg"):
		w.Header().Set("Content-Type", "image/svg+xml")
	}
	http.ServeFileFS(w, r, s.assets, name)
}

func (s *Server) handleAPI(w http.ResponseWriter, r *http.Request) {
	token, err := s.session(r)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "session berakhir, silakan login ulang")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead && !s.validCSRF(r, token) {
		writeError(w, http.StatusForbidden, "CSRF token tidak valid")
		return
	}
	// Integrasi RTBH: seluruh /api/rtbh/* diteruskan ke API v1 Python.
	if strings.HasPrefix(r.URL.Path, "/api/rtbh/") {
		s.handleRTBH(w, r)
		return
	}
	switch r.URL.Path {
	case "/api/status":
		status := s.metrics.Status()
		// Jadwal berikutnya diambil dari systemd (sumber kebenaran), bukan dihitung
		// dari lastcheck+interval seperti sebelumnya. 0 = timer tidak punya jadwal
		// saat ini (mis. service sedang berjalan) → UI memakai perkiraan.
		nextCheckAt := int64(0)
		if when, err := s.unbound.NextElapse(); err == nil {
			nextCheckAt = when.Unix()
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"version":         status.Version,
			"latest":          status.Latest,
			"next_check_at":   nextCheckAt,
			"host_ip":         s.cfg.HostIP,
			"host_ip_pending": s.cfg.HostIP != "" && !containsString(s.hostIPList(""), s.cfg.HostIP),
		})
	case "/api/metrics":
		rangeName := r.URL.Query().Get("range")
		if rangeName == "" {
			rangeName = "hour"
		}
		points, err := s.metrics.Points(rangeName)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"points": points})
	case "/api/metrics/reset":
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.metrics.Reset()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	case "/api/settings":
		s.handleSettings(w, r)
	case "/api/actions":
		s.handleActions(w, r)
	case "/api/change-password":
		s.handleChangePassword(w, r)
	case "/api/test-domain":
		s.handleTestDomain(w, r)
	case "/api/ecs":
		s.handleToggle(w, r, "ecs_toggle", "ECS", func(settings *unbound.Settings, enabled bool) { settings.EnableECS = enabled })
	case "/api/ipv6":
		s.handleToggle(w, r, "ipv6_toggle", "IPv6", func(settings *unbound.Settings, enabled bool) { settings.EnableIPv6 = enabled })
	case "/api/dnssec":
		s.handleToggle(w, r, "dnssec_toggle", "DNSSEC", func(settings *unbound.Settings, enabled bool) { settings.EnableDNSSEC = enabled })
	case "/api/forward-zones":
		s.handleForwardZones(w, r)
	case "/api/whitelist":
		s.handleListSetting(w, r, "whitelist_change", "Whitelist", func(settings *unbound.Settings) *[]string { return &settings.Whitelist })
	case "/api/acl":
		s.handleListSetting(w, r, "acl_change", "Client access", func(settings *unbound.Settings) *[]string { return &settings.RecursiveClients })
	case "/api/safesearch":
		s.handleListSetting(w, r, "safesearch_change", "SafeSearch", func(settings *unbound.Settings) *[]string { return &settings.SafeSearchEngines })
	case "/api/sources":
		s.handleSources(w, r)
	case "/api/komdigi":
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		writeJSON(w, http.StatusOK, s.unbound.KomdigiStatus())
	case "/api/komdigi/test":
		s.handleKomdigiTest(w, r)
	case "/api/komdigi/full-axfr":
		s.handleKomdigiFullAXFR(w, r)
	case "/api/komdigi/masters":
		s.handleListSetting(w, r, "komdigi_masters_change", "Master Komdigi", func(settings *unbound.Settings) *[]string { return &settings.KomdigiMasters })
	case "/api/sources/update":
		s.handleSourceUpdate(w, r)
	case "/api/sources/delete":
		s.handleSourceDelete(w, r)
	case "/api/sources/test":
		s.handleSourceTest(w, r)
	case "/api/manual-blacklist":
		s.handleManual(w, r)
	case "/api/manual-blacklist/delete":
		s.handleManualDelete(w, r)
	case "/api/manual-blacklist/check":
		var body struct {
			URLs string `json:"urls"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, "body JSON tidak valid")
			return
		}
		result, err := s.blacklist.CheckManualURLs(body.URLs)
		if err != nil {
			writeError(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, result)
	case "/api/manual-blacklist/dedupe":
		result, err := s.blacklist.DedupeManual()
		if err != nil {
			writeError(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, result)
	case "/api/manual-blacklist/apply":
		if err := s.blacklist.TriggerManualApply(); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"queued": true})
	case "/api/blacklist/update":
		item, err := s.actions.Submit("update_blacklist", json.RawMessage(`{"action":"update_blacklist"}`), "")
		if err != nil {
			if s.queueBusy(w, err) {
				return
			}
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"queued": true, "action_id": item.ID})
	case "/api/blacklist/progress":
		progress := s.blacklist.FeedProgress()
		progress["counts"] = s.blacklist.FeedCounts()
		if running, ok := s.actions.Running("update_blacklist"); ok {
			progress["action"] = running
		}
		writeJSON(w, http.StatusOK, progress)
	case "/api/host-ip":
		s.handleHostIP(w, r)
	case "/api/network":
		s.handleNetwork(w, r)
	case "/api/network/ipv6":
		s.handleNetworkIPv6(w, r)
	case "/api/network/ipv4":
		s.handleNetworkIPv4(w, r)
	case "/api/network/restore":
		s.handleNetworkRestore(w, r)
	case "/api/network/nftables":
		s.handleNftables(w, r)
	case "/api/network/nftables/restore":
		s.handleNftablesRestore(w, r)
	case "/api/network/nftables/service":
		s.handleNftablesService(w, r)
	case "/api/settings/field":
		s.handleField(w, r)
	default:
		writeError(w, http.StatusNotFound, "endpoint tidak ditemukan")
	}
}

// feedSummary menghasilkan ringkasan untuk Activity log, mis.
// "2 sumber · 10.613.723 domain (komdigi 10.384.754, hagezi 231.081)".
// atoiSafe mengubah nilai metadata menjadi int; nilai tidak valid jadi 0.
func atoiSafe(value string) int {
	parsed, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil {
		return 0
	}
	return parsed
}

func (s *Server) feedSummary() string {
	sources, err := s.blacklist.Sources()
	if err != nil {
		return ""
	}
	parts := make([]string, 0, len(sources))
	total := 0
	failed := 0
	for _, src := range sources {
		if !src.Enabled {
			continue
		}
		total += src.Count
		if src.Status != "ok" {
			failed++
		}
		parts = append(parts, fmt.Sprintf("%s %s", src.Name, rupiah(src.Count)))
	}
	detail := fmt.Sprintf("%d sumber · %s domain", len(parts), rupiah(total))
	if meta := s.blacklist.Metadata(); meta != nil {
		if duplicates := atoiSafe(meta["duplicate_domains"]); duplicates > 0 {
			detail += fmt.Sprintf(" · %s duplikat dibuang", rupiah(duplicates))
		}
	}
	if len(parts) > 0 {
		detail += " (" + strings.Join(parts, ", ") + ")"
	}
	if failed > 0 {
		detail += fmt.Sprintf(" · %d sumber degraded", failed)
	}
	return detail
}

func rupiah(value int) string {
	digits := fmt.Sprintf("%d", value)
	out := make([]byte, 0, len(digits)+len(digits)/3)
	for i, ch := range []byte(digits) {
		if i > 0 && (len(digits)-i)%3 == 0 {
			out = append(out, '.')
		}
		out = append(out, ch)
	}
	return string(out)
}

func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		settings, err := s.unbound.Settings()
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, settings)
		return
	}
	var settings unbound.Settings
	if err := json.NewDecoder(r.Body).Decode(&settings); err != nil {
		writeError(w, http.StatusBadRequest, "body JSON tidak valid")
		return
	}
	if err := s.unbound.Apply(settings); err != nil {
		if writeMassRemoval(w, asMassRemoval(err)) {
			return
		}
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	s.actions.Record("apply_settings", "success", "Seluruh pengaturan disimpan", "Sumber: dashboard")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// queueBusy mengubah ErrBusy menjadi response 409 + info progres.
func (s *Server) queueBusy(w http.ResponseWriter, err error) bool {
	var busy *actions.ErrBusy
	if !errors.As(err, &busy) {
		return false
	}
	elapsed := int64(0)
	if started, parseErr := time.Parse(time.RFC3339, busy.StartedAt); parseErr == nil {
		elapsed = int64(time.Since(started).Seconds())
	}
	writeJSON(w, http.StatusConflict, map[string]any{
		"error":     fmt.Sprintf("update %s masih berjalan (%ds), tunggu sampai selesai", busy.Action, elapsed),
		"busy":      true,
		"action_id": busy.ActionID,
		"elapsed_s": elapsed,
		"progress":  s.blacklist.FeedProgress(),
		"detail":    busy.Detail,
	})
	return true
}

func (s *Server) handleActions(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, s.actions.List())
		return
	}
	var body struct {
		Action   string          `json:"action"`
		Settings json.RawMessage `json:"settings"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Action == "" {
		writeError(w, http.StatusBadRequest, "action wajib diisi")
		return
	}
	raw, _ := json.Marshal(body)
	item, err := s.actions.Submit(body.Action, raw, "")
	if err != nil {
		if s.queueBusy(w, err) {
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, item)
}

func (s *Server) executeAction(actionID, action string, payload json.RawMessage) error {
	return s.execute(actionID, action, payload)
}

func (s *Server) execute(actionID, action string, payload json.RawMessage) error {
	switch action {
	case "apply_settings":
		var body struct {
			Settings json.RawMessage `json:"settings"`
		}
		if err := json.Unmarshal(payload, &body); err != nil {
			return err
		}
		current, err := s.unbound.Settings()
		if err != nil {
			return err
		}
		merged, err := unbound.MergeJSON(current, body.Settings)
		if err != nil {
			return err
		}
		return s.unbound.Apply(merged)
	case "flush_cache":
		// CATATAN: `unbound-control flush_zone <nama>` bekerja per domain, tetapi
		// `flush_zone .` TIDAK mengosongkan seluruh cache (diuji: msg.cache.count
		// tetap, TTL record tidak naik kembali). Yang mengosongkan total adalah
		// `reload` — ia memuat ulang config dan membuang seluruh cache, tanpa
		// menghentikan proses (dashboard tetap hidup karena Requires=unbound hanya
		// memengaruhi stop/restart proses).
		// Config divalidasi dulu supaya reload tidak pernah menolak berkas rusak.
		s.actions.SetProgress(actionID, "validasi konfigurasi & membersihkan cache…")
		if out, err := exec.Command(s.cfg.UnboundCheckconf, s.cfg.UnboundConfig).CombinedOutput(); err != nil {
			return fmt.Errorf("unbound-checkconf gagal: %s", strings.TrimSpace(string(out)))
		}
		before := s.cacheCounters()
		started := time.Now()
		out, err := exec.Command(s.cfg.UnboundControl, "-c", s.cfg.UnboundConfig, "reload").CombinedOutput()
		if err != nil {
			return fmt.Errorf("reload unbound: %s", strings.TrimSpace(string(out)))
		}
		took := time.Since(started)
		after := s.cacheCounters()
		s.actions.SetDetail(actionID, fmt.Sprintf("cache pesan %s → %s · rrset %s → %s · %d ms · unbound tetap jalan",
			rupiah(before.msg), rupiah(after.msg), rupiah(before.rrset), rupiah(after.rrset), took.Milliseconds()))
		return nil
	case "update_blacklist":
		out, err := exec.Command("systemctl", "start", "unbound-blacklist-update.service").CombinedOutput()
		if err != nil {
			// Output systemctl ("Job ... failed") tidak menjelaskan sebabnya.
			// Tambahkan baris journal terakhir supaya penyebab langsung terlihat
			// di Activity log (mis. "Permission denied", "start operation timed out").
			reason := strings.TrimSpace(string(out))
			if line := lastJournalLine("unbound-blacklist-update.service"); line != "" {
				reason += " · " + line
			}
			return fmt.Errorf("refresh blacklist: %s", reason)
		}
		go s.trackFeedProgress(actionID)
		return nil
	case "restart_unbound":
		// Dashboard punya Requires=dnstrust-unbound, jadi restart unbound ikut
		// menghentikan proses ini. Tulis marker dulu supaya status akhir aksi
		// bisa dipastikan setelah dashboard hidup lagi (lihat recoverRestartAction),
		// bukan berakhir sebagai "terputus/error" padahal resolver sehat.
		s.actions.SetProgress(actionID, "merestart unbound…")
		started := time.Now()
		marker := s.restartMarkerFile()
		if data, err := json.Marshal(restartMarker{ActionID: actionID, At: started.UTC().Format(time.RFC3339)}); err == nil {
			_ = os.MkdirAll(filepath.Dir(marker), 0o750)
			_ = os.WriteFile(marker, data, 0o640)
		}
		time.Sleep(500 * time.Millisecond)
		restartErr := s.blacklist.RestartUnbound()
		// Exit code systemctl TIDAK bisa dipercaya di sini: unit dashboard
		// `Requires=dnstrust-unbound`, jadi job sering dilaporkan "canceled"
		// (output kosong) padahal restart berhasil. Status ditentukan dari
		// state unbound yang sebenarnya; marker baru dihapus setelah terverifikasi
		// supaya recoverRestartAction bisa menyelesaikannya bila proses mati.
		active, state, pid := s.waitUnboundActive(45 * time.Second)
		if !active {
			_ = os.Remove(marker)
			detail := fmt.Sprintf("State: %s — cek: journalctl -u %s", state, s.cfg.UnboundService)
			if restartErr != nil {
				detail += " · systemctl: " + restartErr.Error()
			}
			s.actions.SetDetail(actionID, detail)
			return fmt.Errorf("unbound tidak aktif setelah restart (state: %s) — cek: journalctl -u %s", state, s.cfg.UnboundService)
		}
		_ = os.Remove(marker)
		detail := fmt.Sprintf("State: %s · PID %s · terverifikasi %.1f detik setelah restart", state, pid, time.Since(started).Seconds())
		if restartErr != nil {
			detail += " · systemctl melaporkan: " + restartErr.Error()
		}
		s.actions.SetDetail(actionID, detail)
		return nil
	default:
		return fmt.Errorf("action tidak dikenal: %s", action)
	}
}

// restartMarker mencatat aksi restart yang belum terverifikasi. File ini
// bertahan melewati restart service (yang memang ikut terjadi saat unbound
// direstart) sehingga status akhirnya bisa ditentukan saat dashboard hidup lagi.
type restartMarker struct {
	ActionID string `json:"action_id"`
	At       string `json:"at"`
}

func (s *Server) restartMarkerFile() string {
	return filepath.Join(filepath.Dir(s.cfg.ActionsFile), ".restart-pending.json")
}

// unboundServiceState mengembalikan ActiveState dan ExecMainPID unbound.
func (s *Server) unboundServiceState() (string, string) {
	out, err := exec.Command("systemctl", "show", "-p", "ActiveState", "-p", "ExecMainPID", s.cfg.UnboundService).Output()
	if err != nil {
		return "unknown", ""
	}
	fields := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if key, value, ok := strings.Cut(line, "="); ok {
			fields[key] = value
		}
	}
	state := fields["ActiveState"]
	if state == "" {
		state = "unknown"
	}
	return state, fields["ExecMainPID"]
}

// currentServiceState memakai pembaca state yang bisa diganti pada test.
func (s *Server) currentServiceState() (string, string) {
	if s.serviceState != nil {
		return s.serviceState()
	}
	return s.unboundServiceState()
}

func (s *Server) waitUnboundActive(timeout time.Duration) (bool, string, string) {
	deadline := time.Now().Add(timeout)
	state, pid := s.currentServiceState()
	for {
		state, pid = s.currentServiceState()
		if state == "active" {
			return true, state, pid
		}
		if time.Now().After(deadline) {
			return false, state, pid
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// recoverRestartAction menyelesaikan aksi restart_unbound yang terputus karena
// dashboard ikut berhenti saat unbound direstart. Statusnya diverifikasi dari
// state unbound yang sebenarnya, bukan ditebak sebagai error.
func (s *Server) recoverRestartAction() {
	if s.cfg.ActionsFile == "" {
		return
	}
	marker := s.restartMarkerFile()
	data, err := os.ReadFile(marker)
	if err != nil {
		return
	}
	_ = os.Remove(marker)
	var pending restartMarker
	if err := json.Unmarshal(data, &pending); err != nil || pending.ActionID == "" {
		return
	}
	if _, ok := s.actions.Get(pending.ActionID); !ok {
		return
	}
	state, pid := s.currentServiceState()
	if state == "active" {
		detail := fmt.Sprintf("State: active · PID %s · terverifikasi setelah dashboard kembali (aksi dimulai %s)", pid, pending.At)
		// load() sudah menandai aksi "running" sebagai error "terputus" saat
		// dashboard start, jadi hasil verifikasi ini harus bisa menimpanya.
		s.actions.Reconcile(pending.ActionID, "Unbound aktif (running)", detail)
		log.Printf("aksi restart_unbound %s diverifikasi sukses: state=%s pid=%s", pending.ActionID, state, pid)
		return
	}
	detail := fmt.Sprintf("systemctl is-active %s = %s — cek: journalctl -u %s", s.cfg.UnboundService, state, s.cfg.UnboundService)
	s.actions.ReconcileError(pending.ActionID, fmt.Sprintf("unbound tidak aktif setelah restart (state: %s)", state), detail)
	log.Printf("aksi restart_unbound %s gagal diverifikasi: state=%s", pending.ActionID, state)
}

// handleField menyimpan SATU field settings secara atomik terhadap nilai disk
// saat itu (bukan snapshot penuh), sehingga dua halaman yang disimpan berdekatan
// tidak saling menimpa.
func (s *Server) handleField(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var body struct {
		Field         string          `json:"field"`
		Value         json.RawMessage `json:"value"`
		ConfirmRemove bool            `json:"confirm_remove"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Field == "" {
		writeError(w, http.StatusBadRequest, "field wajib diisi")
		return
	}
	allowed := map[string]bool{
		"update_interval_minutes": true, "whitelist": true, "recursive_clients": true,
		"safesearch_engines": true, "block_ips": true, "host_records": true,
		"ecs_enabled": true, "ipv6_enabled": true, "forward_zones": true,
		"dnssec_enabled": true, "alias_resolver_ips": true, "komdigi_masters": true,
		"rate_limit": true,
	}
	if !allowed[body.Field] {
		writeError(w, http.StatusBadRequest, "field tidak dikenal: "+body.Field)
		return
	}
	update := fmt.Sprintf(`{"%s":%s}`, body.Field, string(body.Value))
	// Kesalahan merge (mis. tipe nilai salah) HARUS menggagalkan request:
	// sebelumnya error diabaikan sehingga API membalas 200 padahal nilai tidak
	// pernah tersimpan.
	var mergeErr error
	before, _ := s.unbound.Settings()
	settings, err := s.unbound.ApplyPartial(func(current *unbound.Settings) {
		merged, err := unbound.MergeJSON(*current, []byte(update))
		if err != nil {
			mergeErr = err
			return
		}
		merged.ConfirmRemove = body.ConfirmRemove
		*current = merged
	})
	if mergeErr != nil {
		writeError(w, http.StatusBadRequest, mergeErr.Error())
		return
	}
	if err != nil {
		if writeMassRemoval(w, asMassRemoval(err)) {
			return
		}
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	payload := map[string]any{
		"update_interval_minutes": settings.UpdateIntervalMinutes,
		"whitelist":               settings.Whitelist,
		"recursive_clients":       settings.RecursiveClients,
		"safesearch_engines":      settings.SafeSearchEngines,
		"block_ips":               settings.BlockIPs,
		"host_records":            settings.HostRecords,
		"ecs_enabled":             settings.EnableECS,
		"ipv6_enabled":            settings.EnableIPv6,
		"forward_zones":           settings.ForwardZones,
		"dnssec_enabled":          settings.EnableDNSSEC,
		"alias_resolver_ips":      settings.AliasResolverIPs,
		"komdigi_masters":         settings.KomdigiMasters,
		"rate_limit":              settings.RateLimit,
	}
	if body.Field == "ipv6_enabled" {
		// `unbound-control reload` tidak membuka/menutup soket listener; do-ip6
		// hanya dibaca saat proses start. Tanpa restart, listener IPv6 tidak
		// pernah muncul sehingga fitur tampak "tidak terdeteksi".
		if _, err := s.actions.Submit("restart_unbound", json.RawMessage(`{"action":"restart_unbound"}`),
			"listener IPv6 berubah — unbound direstart agar listener do-ip6 diterapkan"); err == nil {
			payload["restart_queued"] = true
		}
	}
	if body.Field == "alias_resolver_ips" {
		// interface-automatic hanya membaca daftar interface saat unbound start,
		// sama seperti IPv6. Alias loopback sudah disesuaikan helper di Apply();
		// restart agar unbound membuka listener untuk IP yang baru ditambah/di-exclude.
		if _, err := s.actions.Submit("restart_unbound", json.RawMessage(`{"action":"restart_unbound"}`),
			"daftar IP alias resolver berubah — unbound direstart agar listener diperbarui"); err == nil {
			payload["restart_queued"] = true
		}
	}
	label := fieldLabels[body.Field]
	if label == "" {
		label = body.Field
	}
	detail := ""
	if body.Field == "rate_limit" {
		detail = "Rate limit " + rateLimitDetail(settings.RateLimit)
	}
	// Field berbentuk daftar dicatat sebagai diff (jumlah + contoh entri yang
	// hilang), bukan dump JSON — supaya kehilangan entri langsung terbaca di
	// Activity log.
	if detail == "" {
		if beforeItems, ok := listFieldItems(before, body.Field); ok {
			if afterItems, ok := listFieldItems(settings, body.Field); ok {
				detail = body.Field + " " + listChangeDetail(beforeItems, afterItems)
			}
		}
	}
	if detail == "" {
		detail = strings.TrimSpace(string(body.Value))
		if len(detail) > 160 {
			detail = detail[:160] + "…"
		}
		detail = "nilai: " + detail
	}
	s.actions.Record(body.Field+"_change", "success", label+" diperbarui", detail)
	if body.Field == "alias_resolver_ips" {
		reloaded, syncErr := s.syncNftablesAfterAliasChange()
		if syncErr != nil {
			s.actions.Record("nftables_change", "error",
				"Sinkronisasi nftables setelah ubah alias resolver gagal", syncErr.Error())
			payload["nftables_sync_error"] = syncErr.Error()
		} else {
			payload["nftables_synced"] = true
			payload["nftables_reloaded"] = reloaded
		}
	}
	writeJSON(w, http.StatusOK, payload)
}

// lastJournalLine mengambil baris journal terakhir sebuah unit sebagai konteks
// tambahan saat systemctl gagal (systemd hanya melaporkan "Job failed").
func lastJournalLine(unit string) string {
	out, err := exec.Command("journalctl", "-u", unit, "-n", "12", "--no-pager", "-o", "cat").Output()
	if err != nil {
		return ""
	}
	noise := func(line string) bool {
		for _, prefix := range []string{"Starting ", "Finished ", "Deactivated ", "Consumed ", "Stopping "} {
			if strings.HasPrefix(line, prefix) || strings.Contains(line, " "+prefix) {
				return true
			}
		}
		return strings.HasPrefix(line, "See \"")
	}
	// Baris "Failed with result ..." hanya menyebut kegagalan, bukan sebabnya.
	// Sebab teknis (Permission denied, Failed at step, timeout) diprioritaskan.
	specific := func(line string) bool {
		for _, key := range []string{"Permission denied", "Failed at step", "timed out", "No such file",
			"address already in use", "Cannot", "cannot"} {
			if strings.Contains(line, key) {
				return true
			}
		}
		return false
	}
	generic := func(line string) bool {
		for _, key := range []string{"status=", "Main process exited", "Failed with result"} {
			if strings.Contains(line, key) {
				return true
			}
		}
		return false
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	fallback := ""
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if line == "" || noise(line) {
			continue
		}
		if len(line) > 200 {
			line = line[:200]
		}
		// Baris paling akhir biasanya "Failed to start ..." yang tidak menjelaskan
		// apa pun; utamakan baris yang memuat sebab teknis.
		if specific(line) {
			return line
		}
		if generic(line) && fallback == "" {
			fallback = line
		}
	}
	return fallback
}

// trackFeedProgress menulis progres update feed ke action log sampai unit selesai.
func (s *Server) trackFeedProgress(actionID string) {
	if actionID == "" {
		return
	}
	for i := 0; i < 3600; i++ {
		progress := s.blacklist.FeedProgress()
		state := fmt.Sprint(progress["state"])
		// "activating" terjadi selama Type=oneshot berjalan; baru berhenti kalau
		// unit benar-benar tidak aktif lagi setelah minimal satu tick.
		if (state == "idle" || state == "deactivating") && i > 0 {
			return
		}
		lastLine, _ := progress["last_line"].(string)
		if lastLine != "" {
			s.actions.SetProgress(actionID, fmt.Sprintf("fetch %d/%d sumber · %s", progress["done"], progress["total"], lastLine))
		}
		time.Sleep(2 * time.Second)
	}
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var body struct {
		Current string `json:"current_password"`
		New     string `json:"new_password"`
		Confirm string `json:"confirm_password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "body JSON tidak valid")
		return
	}
	if !auth.CheckPassword(s.cfg.PasswordHash, body.Current) {
		writeError(w, http.StatusUnauthorized, "Password saat ini salah")
		return
	}
	if len(body.New) < 12 {
		writeError(w, http.StatusBadRequest, "Password baru minimal 12 karakter")
		return
	}
	if body.New != body.Confirm {
		writeError(w, http.StatusBadRequest, "Konfirmasi password tidak cocok")
		return
	}
	hash, err := auth.HashPassword(body.New)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.cfg.PasswordHash = hash
	s.cfg.SessionKey = fmt.Sprintf("%d-%d", time.Now().UnixNano(), os.Getpid())
	if err := s.cfg.Save(s.configPath); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleTestDomain(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Domain string `json:"domain"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "body JSON tidak valid")
		return
	}
	domain, err := unbound.NormalizeDomain(body.Domain)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	out, _ := exec.Command("dig", "+short", "+time=3", "+tries=1", "@127.0.0.1", domain, "A").Output()
	answers := []string{}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			answers = append(answers, line)
		}
	}
	classification := "normal"
	for _, answer := range answers {
		if answer == "127.0.0.1" || answer == "0.0.0.0" {
			classification = "blocked"
		}
	}
	if s.isWhitelisted(domain) {
		classification = "whitelist"
	}
	writeJSON(w, http.StatusOK, map[string]any{"domain": domain, "answers": answers, "classification": classification})
}

func (s *Server) isWhitelisted(domain string) bool {
	data, err := os.ReadFile(s.cfg.WhitelistConfig)
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "local-zone:") || !strings.Contains(line, " whitelist") {
			continue
		}
		start := strings.IndexByte(line, '"')
		end := strings.LastIndexByte(line, '"')
		if start >= 0 && end > start {
			candidate := strings.TrimSuffix(strings.ToLower(line[start+1:end]), ".")
			if domain == candidate || strings.HasSuffix(domain, "."+candidate) {
				return true
			}
		}
	}
	return false
}

func (s *Server) handleToggle(w http.ResponseWriter, r *http.Request, actionName, label string, set func(*unbound.Settings, bool)) {
	if r.Method == http.MethodGet {
		settings, err := s.unbound.Settings()
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{
			"ecs_enabled":    settings.EnableECS,
			"ipv6_enabled":   settings.EnableIPv6,
			"dnssec_enabled": settings.EnableDNSSEC,
		})
		return
	}
	var body struct {
		Enabled bool `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "body JSON tidak valid")
		return
	}
	settings, err := s.unbound.ApplyPartial(func(settings *unbound.Settings) { set(settings, body.Enabled) })
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	state := "dimatikan"
	if body.Enabled {
		state = "diaktifkan"
	}
	s.actions.Record(actionName, "success", label+" "+state, "Sumber: dashboard")
	writeJSON(w, http.StatusOK, settings)
}

func (s *Server) handleForwardZones(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		settings, err := s.unbound.Settings()
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"forward_zones": settings.ForwardZones})
		return
	}
	var body struct {
		ForwardZones []unbound.ForwardZone `json:"forward_zones"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "body JSON tidak valid")
		return
	}
	settings, err := s.unbound.ApplyPartial(func(settings *unbound.Settings) { settings.ForwardZones = body.ForwardZones })
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	s.actions.Record("forward_zones_change", "success", fmt.Sprintf("Forward zones diperbarui (%d zona)", len(body.ForwardZones)), "Sumber: dashboard")
	writeJSON(w, http.StatusOK, map[string]any{"forward_zones": settings.ForwardZones})
}

func (s *Server) handleListSetting(w http.ResponseWriter, r *http.Request, actionName, label string, field func(*unbound.Settings) *[]string) {
	if r.Method == http.MethodGet {
		settings, err := s.unbound.Settings()
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"items": *field(&settings)})
		return
	}
	var body struct {
		Items         []string `json:"items"`
		ConfirmRemove bool     `json:"confirm_remove"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "body JSON tidak valid")
		return
	}
	settings, err := s.unbound.ApplyPartial(func(settings *unbound.Settings) {
		*field(settings) = body.Items
		settings.ConfirmRemove = body.ConfirmRemove
	})
	if err != nil {
		if writeMassRemoval(w, asMassRemoval(err)) {
			return
		}
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	s.actions.Record(actionName, "success", fmt.Sprintf("%s diperbarui (%d entri)", label, len(body.Items)), "Sumber: dashboard")
	writeJSON(w, http.StatusOK, map[string]any{"items": *field(&settings)})
}

// fieldLabels memberi nama manusia untuk tiap field settings yang bisa diubah
// dari dashboard, supaya Activity log terbaca tanpa perlu tahu nama JSON.
var fieldLabels = map[string]string{
	"update_interval_minutes": "Interval sinkronisasi feed",
	"whitelist":               "Whitelist",
	"recursive_clients":       "Client access",
	"safesearch_engines":      "SafeSearch",
	"block_ips":               "IP block page",
	"host_records":            "Local DNS records",
	"ecs_enabled":             "ECS",
	"ipv6_enabled":            "IPv6",
	"forward_zones":           "Forward zones",
	"dnssec_enabled":          "DNSSEC",
	"alias_resolver_ips":      "Alias resolver",
	"komdigi_masters":         "Master Komdigi",
	"rate_limit":              "Rate limit",
}

func (s *Server) handleSources(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		sources, err := s.blacklist.Sources()
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, sources)
	case http.MethodPost:
		var source blacklist.Source
		if err := json.NewDecoder(r.Body).Decode(&source); err != nil {
			writeError(w, http.StatusBadRequest, "body JSON tidak valid")
			return
		}
		if err := s.blacklist.WriteSource(source, false); err != nil {
			writeError(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
		item, err := s.actions.Submit("update_blacklist", json.RawMessage(`{"action":"update_blacklist"}`),
			fmt.Sprintf("sumber baru %s ditambahkan otomatis · %s", source.Name, source.URL))
		if err != nil {
			if s.queueBusy(w, err) {
				return
			}
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "auto_update": true, "action_id": item.ID})
	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleSourceUpdate(w http.ResponseWriter, r *http.Request) {
	var body struct {
		OriginalName string `json:"original_name"`
		blacklist.Source
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "body JSON tidak valid")
		return
	}
	if body.OriginalName != "" && body.OriginalName != body.Name {
		_ = s.blacklist.DeleteSource(body.OriginalName)
	}
	before, _ := s.blacklist.Sources()
	var previous *blacklist.Source
	for i := range before {
		if before[i].Name == body.Name {
			previous = &before[i]
			break
		}
	}
	if err := s.blacklist.WriteSource(body.Source, true); err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	// Update hanya dipicu otomatis bila URL/enabled berubah (bukan sekadar guard).
	changed := previous == nil || previous.URL != body.URL || previous.Enabled != body.Enabled
	if changed && body.Enabled {
		item, err := s.actions.Submit("update_blacklist", json.RawMessage(`{"action":"update_blacklist"}`),
			fmt.Sprintf("URL sumber %s berubah → update dijalankan otomatis · %s", body.Name, body.URL))
		if err != nil {
			if s.queueBusy(w, err) {
				return
			}
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "auto_update": true, "action_id": item.ID})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "auto_update": false})
}

func (s *Server) handleSourceDelete(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "body JSON tidak valid")
		return
	}
	if err := s.blacklist.DeleteSource(body.Name); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeError(w, http.StatusNotFound, "sumber tidak ditemukan")
			return
		}
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleSourceTest(w http.ResponseWriter, r *http.Request) {
	var body struct {
		URL    string `json:"url"`
		Format string `json:"format"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "body JSON tidak valid")
		return
	}
	result, err := s.blacklist.TestSource(body.URL, body.Format)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) handleManual(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		state, err := s.blacklist.ManualState()
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, state)
	case http.MethodPost:
		var body struct {
			URLs string `json:"urls"`
			Note string `json:"note"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, "body JSON tidak valid")
			return
		}
		result, err := s.blacklist.AddManualURLs(body.URLs, body.Note)
		if err != nil {
			var conflict *blacklist.ConflictError
			if errors.As(err, &conflict) {
				writeJSON(w, http.StatusConflict, map[string]any{"error": conflict.Error(), "conflicts": conflict.Conflicts})
				return
			}
			writeError(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, result)
	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleManualDelete(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Domain string `json:"domain"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "body JSON tidak valid")
		return
	}
	if err := s.blacklist.DeleteManual(body.Domain); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeError(w, http.StatusNotFound, "entri tidak ditemukan")
			return
		}
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"removed": true})
}

// loginHTML disalin byte-exact dari dashboard asli (dnstrust-admin),
// termasuk placeholder, kelas, dan blok {{if .Error}}/{{if .Changed}}.
const loginHTML = `<!doctype html>
<html lang="id">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
      <title>Sign in · SatZedDNS + RTBH</title>
  <link rel="stylesheet" href="/assets/web/style.css?v={{.Version}}">
</head>
<body class="auth-body" data-theme="light">
  <main class="auth-shell">
    <section class="auth-context">
      <div class="auth-brand"><img class="auth-logo" src="/assets/web/zetdns-logo-adaptive.svg" alt="SatZedDNS + RTBH — TRUST+ &amp; RTBH Nusantara"></div>
      <div class="auth-copy"><span class="overline">Private control plane</span><h1>Operate DNS and RTBH policy with confidence.</h1><p>Monitor resolver health, enforce filtering policy, run BGP blackhole mitigation, and audit every operational change from one secure workspace.</p></div>
      <div class="auth-signals"><div><i></i><span><strong>Recursive DNS</strong><small>Validated resolution</small></span></div><div><i></i><span><strong>Policy database</strong><small>Atomic synchronization</small></span></div><div><i></i><span><strong>RTBH mitigation</strong><small>{{if .LocalAS}}BGP blackhole · AS {{.LocalAS}}{{else}}BGP blackhole mitigation{{end}}</small></span></div><div><i></i><span><strong>Operator audit</strong><small>Tracked actions</small></span></div></div>
    </section>
    <section class="auth-panel">
      <div class="auth-form-wrap">
        <span class="overline">Administrator access</span>
        <h2>Welcome back</h2>
        <p>Enter the dashboard password to continue.</p>
        {{if .Locked}}<div class="form-alert"><strong>Too many attempts</strong><span>Sign in is temporarily locked for this address. Try again later.</span></div>{{end}}
        {{if .Error}}<div class="form-alert"><strong>Sign in failed</strong><span>The password you entered is not valid.</span></div>{{end}}
        {{if .Changed}}<div class="form-alert success"><strong>Password changed</strong><span>Sign in again with your new password.</span></div>{{end}}
        <form method="post" action="/login" class="auth-form">
          <!-- Dashboard ini hanya memakai password. Browser password manager butuh
               field ber-autocomplete="username" untuk menyimpan kredensial; tanpa
               ini Chrome/Safari menampilkan "simpan password" lalu meminta username
               setiap kali login. Nilainya tetap (admin) dan diabaikan server. -->
          <input class="auth-username" id="username" name="username" type="text" value="admin" autocomplete="username" tabindex="-1" aria-hidden="true">
          <label for="password">Password</label>
          <input id="password" name="password" type="password" minlength="12" autocomplete="current-password" required autofocus placeholder="Enter your password">
          <button type="submit" class="button primary">Sign in to dashboard</button>
        </form>
      </div>
    </section>
  </main>
</body>
</html>`
