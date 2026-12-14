package auth

import (
	"testing"
	"time"
)

func TestPasswordAndSession(t *testing.T) {
	hash, err := HashPassword("rahasia-sekali-123")
	if err != nil {
		t.Fatal(err)
	}
	if !CheckPassword(hash, "rahasia-sekali-123") {
		t.Fatal("password valid ditolak")
	}
	if CheckPassword(hash, "salah") {
		t.Fatal("password salah diterima")
	}
	secret := "session-secret"
	token, err := NewSession(secret, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateSession(token, secret); err != nil {
		t.Fatalf("session valid ditolak: %v", err)
	}
	if err := ValidateSession(token+"x", secret); err == nil {
		t.Fatal("session yang dimodifikasi diterima")
	}
	if err := ValidateSession(token, "secret-lain"); err == nil {
		t.Fatal("secret salah diterima")
	}
}

func TestPBKDF2LegacyHash(t *testing.T) {
	hash := "pbkdf2-sha256$310000$T5+X0ffcWjptmkscej4vEA==$f347lbQj8z1b+Bf9YOMfzc3NWHPDopdrhcTpXj+cxCs="
	if !CheckPassword(hash, "passwordku12345") {
		t.Fatal("hash PBKDF2 valid ditolak")
	}
	if CheckPassword(hash, "salah") {
		t.Fatal("password salah diterima")
	}
	if CheckPassword("pbkdf2-sha256$rusak", "x") {
		t.Fatal("hash rusak diterima")
	}
}

func TestExpiredSession(t *testing.T) {
	token, err := NewSession("secret", -time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateSession(token, "secret"); err == nil {
		t.Fatal("session kedaluwarsa diterima")
	}
}

func TestCSRFTokenStable(t *testing.T) {
	a := CSRFToken("token", "secret")
	b := CSRFToken("token", "secret")
	if a != b || a == "" {
		t.Fatal("CSRF tidak stabil")
	}
	if a == CSRFToken("token", "lain") {
		t.Fatal("CSRF tidak bergantung secret")
	}
}
