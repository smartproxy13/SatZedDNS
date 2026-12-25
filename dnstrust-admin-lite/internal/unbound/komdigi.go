package unbound

import (
	"fmt"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// reHostname membatasi nama master pada bentuk RFC1123 sederhana (huruf, angka,
// tanda hubung, dipisah titik). Alamat IP divalidasi terpisah lewat net.ParseIP.
var reHostname = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)

// normalizeKomdigiMaster memvalidasi satu entri master: alamat IP atau hostname.
// Dipakai bersama oleh Validate (form dashboard) dan writeKomdigiMasters supaya
// tidak pernah ada entri yang lolos validasi tetapi ditulis berbeda.
func normalizeKomdigiMaster(value string) (string, error) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return "", fmt.Errorf("master Komdigi kosong")
	}
	if net.ParseIP(strings.Trim(trimmed, "[]")) != nil {
		return strings.Trim(trimmed, "[]"), nil
	}
	host := strings.ToLower(strings.TrimSuffix(trimmed, "."))
	if len(host) > 253 || !reHostname.MatchString(host) || !strings.Contains(host, ".") {
		return "", fmt.Errorf("master Komdigi tidak valid: %s", value)
	}
	return host, nil
}

// komdigiMastersFromFile membaca daftar master dari berkas yang juga dipakai
// dnstrust-komdigi-sync. Berkas ini adalah satu-satunya sumber kebenaran, jadi
// dashboard dan script tidak bisa berbeda pendapat.
func (m *Manager) komdigiMastersFromFile() []string {
	masters := []string{}
	for _, line := range strings.Split(readOrEmpty(m.Cfg.KomdigiMastersFile), "\n") {
		line = strings.TrimSpace(strings.SplitN(line, "#", 2)[0])
		if line == "" {
			continue
		}
		normalized, err := normalizeKomdigiMaster(line)
		if err != nil {
			continue
		}
		masters = append(masters, normalized)
	}
	return masters
}

func (m *Manager) writeKomdigiMasters(masters []string) error {
	clean := make([]string, 0, len(masters))
	seen := map[string]bool{}
	for _, master := range masters {
		normalized, err := normalizeKomdigiMaster(master)
		if err != nil {
			return err
		}
		if seen[normalized] {
			continue
		}
		seen[normalized] = true
		clean = append(clean, normalized)
	}
	if len(clean) == 0 {
		// Tidak ada master yang dikirim: biarkan berkas seperti apa adanya supaya
		// penyimpanan settings lain tidak menghapus konfigurasi yang sudah ada.
		return nil
	}
	var b strings.Builder
	b.WriteString("# Master BIND9 zona RPZ Komdigi (dikelola dashboard).\n")
	b.WriteString("# Satu alamat per baris; dibaca dnstrust-komdigi-sync.\n")
	for _, master := range clean {
		b.WriteString(master + "\n")
	}
	return atomicWrite(m.Cfg.KomdigiMastersFile, b.String(), 0o644)
}

// KomdigiMasterStatus adalah status satu master seperti yang terlihat di
// dashboard: hasil SOA, izin AXFR, dan hasil transfer penuh terakhir.
type KomdigiMasterStatus struct {
	Master        string `json:"master"`
	SOAOK         bool   `json:"soa_ok"`
	Serial        string `json:"serial"`
	RTTms         int    `json:"rtt_ms"`
	AXFRPermit    bool   `json:"axfr_permit"`
	AXFROK        bool   `json:"axfr_ok"`
	AXFRSeconds   int    `json:"axfr_seconds"`
	LastCheckedAt string `json:"last_checked_at"`
	Error         string `json:"error"`
}

// KomdigiStatus merangkum hasil sinkronisasi AXFR terakhir.
type KomdigiStatus struct {
	Serial        string `json:"serial"`
	AppliedSerial string `json:"applied_serial"`
	Master        string `json:"master"`
	Mode          string `json:"mode"`
	// Transfer menunjukkan metode pengambilan data terakhir: ixfr (delta) atau axfr.
	Transfer       string                `json:"transfer"`
	Result         string                `json:"result"`
	// Trigger: tick (sync 15 menit) atau full (rekonsiliasi harian / tombol dashboard).
	Trigger        string                `json:"trigger"`
	Status         string                `json:"status"`
	Failures       int                   `json:"failures"`
	Domains        int                   `json:"domains"`
	Records        int                   `json:"records"`
	Message        string                `json:"message"`
	FinishedAt     string                `json:"finished_at"`
	AppliedAt      string                `json:"applied_at"`
	DataAgeSeconds int64                 `json:"data_age_seconds"`
	Masters        []KomdigiMasterStatus `json:"masters"`
}

func parseKeyValues(path string) map[string]string {
	values := map[string]string{}
	for _, line := range strings.Split(readOrEmpty(path), "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		values[strings.TrimSpace(key)] = value
	}
	return values
}

func atoiOrZero(value string) int {
	number, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil {
		return 0
	}
	return number
}

// KomdigiStatus membaca berkas status yang ditulis dnstrust-komdigi-sync.
// Berkas tidak ada (belum pernah sync) bukan error: dashboard menampilkan
// status kosong dengan masters dari daftar konfigurasi.
func (m *Manager) KomdigiStatus() KomdigiStatus {
	status := KomdigiStatus{
		Mode:    "axfr",
		Status:  "unknown",
		Masters: []KomdigiMasterStatus{},
	}
	meta := parseKeyValues(m.Cfg.KomdigiMetaFile)
	status.Serial = meta["serial"]
	status.AppliedSerial = meta["applied_serial"]
	status.Master = meta["master"]
	if mode := meta["mode"]; mode != "" {
		status.Mode = mode
	}
	status.Transfer = meta["transfer"]
	status.Result = meta["result"]
	status.Trigger = meta["trigger"]
	if value := meta["status"]; value != "" {
		status.Status = value
	}
	status.Failures = atoiOrZero(meta["failures"])
	status.Domains = atoiOrZero(meta["domains"])
	status.Records = atoiOrZero(meta["records"])
	status.Message = meta["message"]
	status.FinishedAt = meta["finished_at"]

	// Umur data dihitung dari waktu aktivasi terakhir, bukan dari probe terakhir:
	// probe yang berhasil tanpa perubahan tidak membuat data menjadi baru.
	if info, err := os.Stat(m.Cfg.KomdigiAppliedAtFile); err == nil {
		status.AppliedAt = info.ModTime().UTC().Format(time.RFC3339)
		status.DataAgeSeconds = int64(time.Since(info.ModTime()).Seconds())
	} else if status.FinishedAt != "" {
		status.AppliedAt = status.FinishedAt
	}

	seen := map[string]bool{}
	for _, line := range strings.Split(readOrEmpty(m.Cfg.KomdigiMastersStatus), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Split(line, "|")
		for len(fields) < 9 {
			fields = append(fields, "")
		}
		master := KomdigiMasterStatus{
			Master:        fields[0],
			SOAOK:         fields[1] == "1",
			Serial:        fields[2],
			RTTms:         atoiOrZero(fields[3]),
			AXFRPermit:    fields[4] == "1",
			AXFROK:        fields[5] == "1",
			AXFRSeconds:   atoiOrZero(fields[6]),
			LastCheckedAt: fields[7],
			Error:         fields[8],
		}
		if master.Master == "" {
			continue
		}
		seen[master.Master] = true
		status.Masters = append(status.Masters, master)
	}
	// Master yang belum punya status tetap ditampilkan supaya perubahan daftar
	// langsung terlihat walau sync belum jalan.
	for _, master := range m.komdigiMastersFromFile() {
		if seen[master] {
			continue
		}
		status.Masters = append(status.Masters, KomdigiMasterStatus{Master: master})
	}
	return status
}
