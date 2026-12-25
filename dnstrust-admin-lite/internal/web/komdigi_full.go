package web

import (
	"fmt"
	"net/http"
	"os/exec"
	"strings"
)

// komdigiSystemctl menjalankan systemctl; variabel supaya test bisa men-stub
// tanpa menyentuh systemd sungguhan.
var komdigiSystemctl = func(args ...string) ([]byte, error) {
	return exec.Command("systemctl", args...).CombinedOutput()
}

// handleKomdigiFullAXFR memicu rekonsiliasi penuh Komdigi (AXFR paksa) lewat
// unit dnstrust-komdigi-full.service — unit yang sama dipakai timer harian.
// Daftar dibandingkan ulang dengan zona master; CDB hanya di-rebuild bila isi
// berbeda, jadi aman dipanggil kapan saja (mis. setelah kasus drift).
func (s *Server) handleKomdigiFullAXFR(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	unit := s.cfg.KomdigiFullService
	if unit == "" {
		unit = "dnstrust-komdigi-full.service"
	}
	// Unit sedang berjalan (dipicu timer harian / klik sebelumnya): jangan
	// antrekan run kedua, cukup laporkan supaya UI tetap menunggu selesai.
	if out, err := komdigiSystemctl("is-active", "--quiet", unit); err == nil {
		writeJSON(w, http.StatusOK, map[string]any{"queued": false, "running": true})
		return
	} else if strings.TrimSpace(string(out)) == "failed" {
		// Unit gagal dari run sebelumnya: reset supaya start berikutnya bersih.
		_, _ = komdigiSystemctl("reset-failed", unit)
	}
	if out, err := komdigiSystemctl("start", "--no-block", unit); err != nil {
		writeError(w, http.StatusInternalServerError,
			fmt.Sprintf("gagal memicu %s: %v %s", unit, err, strings.TrimSpace(string(out))))
		return
	}
	s.actions.Record("komdigi_full_sync", "success", "Sinkron penuh Komdigi dipicu dari dashboard", "unit="+unit)
	writeJSON(w, http.StatusOK, map[string]any{"queued": true, "running": true})
}
