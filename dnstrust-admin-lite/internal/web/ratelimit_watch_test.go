package web

import (
	"strings"
	"testing"
	"time"

	"dnstrust-admin-lite/internal/actions"
	"dnstrust-admin-lite/internal/metrics"
)

func rateLimitEvents(server *Server) []actions.Action {
	out := make([]actions.Action, 0)
	for _, item := range server.actions.List() {
		if item.Action == "rate_limit_hit" {
			out = append(out, item)
		}
	}
	return out
}

// Event rate limit harus tercatat di Activity log saat ada query ditolak,
// dengan angka per IP dan per domain.
func TestWatchRateLimitRecordsEvent(t *testing.T) {
	server := newLoginServer(t)
	server.watchRateLimit(metrics.Sample{At: time.Now().Unix(), IPRateLimited: 1200, DomainRateLimited: 300})

	events := rateLimitEvents(server)
	if len(events) != 1 {
		t.Fatalf("event rate_limit_hit = %d, mau 1", len(events))
	}
	item := events[0]
	if item.Status != "warning" {
		t.Fatalf("status = %q, mau warning", item.Status)
	}
	for _, want := range []string{"per IP 1.200", "per domain 300", "1.500 query ditolak"} {
		if !strings.Contains(item.Detail, want) {
			t.Fatalf("detail %q tidak memuat %q", item.Detail, want)
		}
	}
}

// Sampel tanpa penolakan tidak menghasilkan event.
func TestWatchRateLimitIgnoresZero(t *testing.T) {
	server := newLoginServer(t)
	server.watchRateLimit(metrics.Sample{At: time.Now().Unix()})
	if events := rateLimitEvents(server); len(events) != 0 {
		t.Fatalf("event tak diharapkan: %d", len(events))
	}
}

// Serangan panjang tidak boleh menulis satu event per sampel (cooldown 5 menit).
func TestWatchRateLimitRespectsCooldown(t *testing.T) {
	server := newLoginServer(t)
	now := time.Now().Unix()
	for i := 0; i < 5; i++ {
		server.watchRateLimit(metrics.Sample{At: now + int64(i*30), IPRateLimited: 100})
	}
	if events := rateLimitEvents(server); len(events) != 1 {
		t.Fatalf("event dalam masa cooldown = %d, mau 1", len(events))
	}
}
