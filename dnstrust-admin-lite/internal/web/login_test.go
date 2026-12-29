package web

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"dnstrust-admin-lite/internal/auth"
	"dnstrust-admin-lite/internal/config"
)

func newLoginServer(t *testing.T) *Server {
	t.Helper()
	hash, err := auth.HashPassword("rahasia-sekali-12")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cfg := &config.Config{
		SessionKey:   "0123456789abcdef0123456789abcdef",
		PasswordHash: hash,
		Version:      "0.12.0-lite",
		ActionsFile:  filepath.Join(dir, "actions.json"),
	}
	server, err := New(cfg, filepath.Join(dir, "config.json"), os.DirFS("../../web/static"))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return server
}

func TestLoginPageMatchesOriginal(t *testing.T) {
	server := newLoginServer(t)
	rec := httptest.NewRecorder()
	server.handleLogin(rec, httptest.NewRequest(http.MethodGet, "/login", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{
		"<title>Sign in · SatZedDNS + RTBH</title>",
		`class="auth-body"`,
		`class="auth-shell"`,
		`class="auth-context"`,
		`class="auth-panel"`,
		`src="/assets/web/zetdns-logo-adaptive.svg"`,
		`href="/assets/web/style.css?v=0.12.0-lite"`,
		`<form method="post" action="/login" class="auth-form">`,
		`placeholder="Enter your password"`,
		`minlength="12"`,
		"Sign in to dashboard",
		// Password manager Chrome/Safari butuh field username; tanpa ini browser
		// menanyakan username setiap kali "save password".
		`name="username" type="text" value="admin" autocomplete="username"`,
		`autocomplete="current-password"`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("halaman login tidak memuat %q", want)
		}
	}
	// Blok kondisional tidak boleh muncul saat tidak ada error/perubahan.
	for _, unwanted := range []string{"Sign in failed", "Password changed", "{{"} {
		if strings.Contains(body, unwanted) {
			t.Fatalf("halaman login memuat %q padahal seharusnya tidak", unwanted)
		}
	}
}

func TestLoginPageShowsChangedNotice(t *testing.T) {
	server := newLoginServer(t)
	rec := httptest.NewRecorder()
	server.handleLogin(rec, httptest.NewRequest(http.MethodGet, "/login?changed=1", nil))
	if !strings.Contains(rec.Body.String(), "Password changed") {
		t.Fatal("notice 'Password changed' tidak tampil untuk ?changed=1")
	}
}

func TestLoginWrongPasswordShowsError(t *testing.T) {
	server := newLoginServer(t)
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("password=salah"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	server.handleLogin(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, mau 401", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "Sign in failed") {
		t.Fatal("blok error asli tidak tampil")
	}
}

func TestLoginCorrectPasswordSetsCookie(t *testing.T) {
	server := newLoginServer(t)
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("password=rahasia-sekali-12"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	server.handleLogin(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, mau 303", rec.Code)
	}
	if rec.Header().Get("Location") != "/" {
		t.Fatalf("Location = %q", rec.Header().Get("Location"))
	}
	cookies := rec.Result().Cookies()
	if len(cookies) == 0 || cookies[0].Name != sessionCookie || cookies[0].Value == "" {
		t.Fatalf("cookie sesi tidak diset: %#v", cookies)
	}
	if !cookies[0].HttpOnly {
		t.Fatal("cookie sesi harus HttpOnly")
	}
}

func TestLoginAssetsServed(t *testing.T) {
	server := newLoginServer(t)
	for _, path := range []string{"/assets/web/style.css", "/assets/web/zetdns-logo-adaptive.svg"} {
		rec := httptest.NewRecorder()
		server.handleAssets(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s = %d", path, rec.Code)
		}
		if rec.Body.Len() == 0 {
			t.Fatalf("%s kosong", path)
		}
	}
	rec := httptest.NewRecorder()
	server.handleAssets(rec, httptest.NewRequest(http.MethodGet, "/assets/web/zetdns-logo-adaptive.svg", nil))
	if rec.Header().Get("Content-Type") != "image/svg+xml" {
		t.Fatalf("content-type svg = %q", rec.Header().Get("Content-Type"))
	}
}

func TestLogoutRedirectsBrowserToLogin(t *testing.T) {
	server := newLoginServer(t)
	req := httptest.NewRequest(http.MethodPost, "/logout", nil)
	req.Header.Set("Accept", "text/html,application/xhtml+xml")
	rec := httptest.NewRecorder()
	server.handleLogout(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, mau 303 (bukan body JSON di halaman putih)", rec.Code)
	}
	if rec.Header().Get("Location") != "/login" {
		t.Fatalf("Location = %q, mau /login", rec.Header().Get("Location"))
	}
	cookies := rec.Result().Cookies()
	if len(cookies) == 0 || cookies[0].Name != sessionCookie || cookies[0].MaxAge >= 0 {
		t.Fatalf("cookie sesi tidak dihapus: %#v", cookies)
	}
	if rec.Body.Len() != 0 {
		t.Fatalf("body harus kosong pada redirect, dapat %q", rec.Body.String())
	}
}

func TestLogoutJSONForFetch(t *testing.T) {
	server := newLoginServer(t)
	req := httptest.NewRequest(http.MethodPost, "/logout", nil)
	req.Header.Set("Accept", "application/json")
	rec := httptest.NewRecorder()
	server.handleLogout(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, mau 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Fatalf("body = %q", rec.Body.String())
	}
}

// Login sukses dan gagal wajib muncul di Activity log beserta IP klien.
func TestLoginRecordedInActivityLog(t *testing.T) {
	server := newLoginServer(t)

	ok := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("password=rahasia-sekali-12"))
	ok.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	ok.Header.Set("User-Agent", "Mozilla/5.0 (TestAgent)")
	ok.RemoteAddr = "203.0.113.9:5555"
	server.handleLogin(httptest.NewRecorder(), ok)

	items := server.actions.List()
	if len(items) == 0 || items[0].Action != "login_success" {
		t.Fatalf("login sukses tidak tercatat: %#v", items)
	}
	if !strings.Contains(items[0].Detail, "ip=203.0.113.9") {
		t.Fatalf("detail login tidak memuat IP klien: %q", items[0].Detail)
	}

	salah := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("password=salah"))
	salah.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	salah.RemoteAddr = "198.51.100.7:4444"
	server.handleLogin(httptest.NewRecorder(), salah)
	// Percobaan kedua dari IP sama dalam <30 detik tidak dicatat lagi.
	server.handleLogin(httptest.NewRecorder(), salah)

	items = server.actions.List()
	fails := 0
	for _, item := range items {
		if item.Action == "login_failed" {
			fails++
			if !strings.Contains(item.Detail, "ip=198.51.100.7") {
				t.Fatalf("detail login gagal tidak memuat IP: %q", item.Detail)
			}
		}
	}
	if fails != 1 {
		t.Fatalf("login gagal tercatat %d kali, mau 1 (dibatasi 30 detik per IP)", fails)
	}
}

// Password salah berulang dari IP yang sama harus mengunci login sementara,
// termasuk menolak password benar selama masa kunci.
func TestLoginLockoutAfterRepeatedFailures(t *testing.T) {
	server := newLoginServer(t)
	for i := 0; i < loginMaxFailures; i++ {
		req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("password=salah"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.RemoteAddr = "198.51.100.99:1234"
		rec := httptest.NewRecorder()
		server.handleLogin(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("percobaan %d status = %d, mau 401", i+1, rec.Code)
		}
	}
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("password=rahasia-sekali-12"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = "198.51.100.99:1234"
	rec := httptest.NewRecorder()
	server.handleLogin(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("status setelah terkunci = %d, mau 429", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "Too many attempts") {
		t.Fatal("halaman terkunci tidak menampilkan pesan Too many attempts")
	}
	if len(rec.Result().Cookies()) != 0 {
		t.Fatal("login terkunci tidak boleh memberi cookie sesi")
	}
	// IP lain tetap bisa login.
	other := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("password=rahasia-sekali-12"))
	other.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	other.RemoteAddr = "203.0.113.201:1234"
	otherRec := httptest.NewRecorder()
	server.handleLogin(otherRec, other)
	if otherRec.Code != http.StatusSeeOther {
		t.Fatalf("IP lain status = %d, mau 303", otherRec.Code)
	}
}

// X-Forwarded-For hanya dipercaya bila datang dari proxy lokal; klien langsung
// tidak boleh bisa memalsukan IP-nya di Activity log.
func TestLoginIgnoresForwardedForFromPublicClient(t *testing.T) {
	server := newLoginServer(t)
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("password=salah"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Forwarded-For", "1.2.3.4")
	req.RemoteAddr = "203.0.113.50:1234"
	server.handleLogin(httptest.NewRecorder(), req)

	items := server.actions.List()
	if len(items) == 0 {
		t.Fatal("login gagal tidak tercatat")
	}
	if !strings.Contains(items[0].Detail, "ip=203.0.113.50") {
		t.Fatalf("IP harus dari RemoteAddr, dapat %q", items[0].Detail)
	}
}
