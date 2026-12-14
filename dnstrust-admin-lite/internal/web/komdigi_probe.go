package web

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// komdigiZone adalah nama zona policy Komdigi di master BIND9.
const komdigiZone = "trustpositifkominfo"

// Batas waktu tiap tahap uji. AXFR penuh butuh ±80 detik untuk ±20 juta record,
// jadi uji izin hanya membaca record pertama lalu menghentikan dig.
const (
	soaProbeTimeout  = 6 * time.Second
	axfrProbeTimeout = 12 * time.Second
	ixfrProbeTimeout = 20 * time.Second
	ixfrMaxLines     = 500
)

type komdigiProbeResult struct {
	Master        string `json:"master"`
	SOAOK         bool   `json:"soa_ok"`
	Serial        string `json:"serial"`
	SOARTTms      int    `json:"soa_rtt_ms"`
	AXFRPermit    bool   `json:"axfr_permit"`
	AXFRFirstMs   int    `json:"axfr_first_ms"`
	IXFRMode      string `json:"ixfr_mode"` // delta | delta-nochange | full | refused | error | skipped
	IXFRRecords   int    `json:"ixfr_records"`
	IXFRTruncated bool   `json:"ixfr_truncated"`
	IXFRMs        int    `json:"ixfr_ms"`
	Error         string `json:"error,omitempty"`
}

// handleKomdigiTest menjalankan uji transfer nyata ke setiap master: SOA, izin
// AXFR (berhenti setelah record pertama), dan IXFR dari serial yang terpasang.
// Hasilnya juga dicatat di Activity log supaya bukti uji bisa diaudit.
func (s *Server) handleKomdigiTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	settings, err := s.unbound.Settings()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	masters := settings.KomdigiMasters
	if len(masters) == 0 {
		writeError(w, http.StatusUnprocessableEntity, "daftar master Komdigi kosong")
		return
	}
	status := s.unbound.KomdigiStatus()
	appliedSerial := status.AppliedSerial

	results := make([]komdigiProbeResult, len(masters))
	var wg sync.WaitGroup
	for index, master := range masters {
		if !isProbeMaster(master) {
			results[index] = komdigiProbeResult{Master: master, Error: "alamat master tidak valid"}
			continue
		}
		wg.Add(1)
		go func(index int, master string) {
			defer wg.Done()
			results[index] = probeKomdigiMaster(master, appliedSerial)
		}(index, master)
	}
	wg.Wait()

	axfrOK, ixfrOK, deltaOK := false, false, false
	var bestSerial string
	for _, result := range results {
		if result.AXFRPermit {
			axfrOK = true
		}
		switch result.IXFRMode {
		case "delta":
			ixfrOK, deltaOK = true, true
		case "delta-nochange", "full":
			ixfrOK = true
		}
		if bestSerial == "" || serialGreater(result.Serial, bestSerial) {
			bestSerial = result.Serial
		}
	}
	summary := map[string]any{
		"axfr_ok":          axfrOK,
		"ixfr_ok":          ixfrOK,
		"ixfr_delta":       deltaOK,
		"applied_serial":   appliedSerial,
		"upstream_serial":  bestSerial,
		"update_available": bestSerial != "" && appliedSerial != "" && serialGreater(bestSerial, appliedSerial),
		"checked_at":       time.Now().UTC().Format(time.RFC3339),
	}

	detail := fmt.Sprintf("axfr=%t ixfr=%t delta=%t upstream=%s applied=%s",
		axfrOK, ixfrOK, deltaOK, bestSerial, appliedSerial)
	s.actions.Record("komdigi_probe", "success", "Uji transfer Komdigi selesai", detail)

	writeJSON(w, http.StatusOK, map[string]any{
		"zone":    komdigiZone,
		"summary": summary,
		"masters": results,
		"applied": appliedSerial,
	})
}

// probeKomdigiMaster menjalankan tiga uji berurutan untuk satu master.
func probeKomdigiMaster(master, appliedSerial string) komdigiProbeResult {
	result := komdigiProbeResult{Master: master, IXFRMode: "skipped"}

	soa, err := digOutput(master, soaProbeTimeout, "SOA")
	if err != nil {
		result.Error = err.Error()
		return result
	}
	result.Serial, result.SOARTTms = parseSOA(soa)
	result.SOAOK = result.Serial != ""

	// Izin AXFR: cukup record pertama. Transfer penuh tidak dijalankan agar uji
	// cepat dan tidak membebani master dengan 20 juta record.
	if _, elapsedMs, err := digFirstRecord(master, axfrProbeTimeout, soaRecordRE, "AXFR"); err == nil {
		result.AXFRPermit = true
		result.AXFRFirstMs = elapsedMs
	}

	if appliedSerial == "" {
		result.IXFRMode = "skipped"
		return result
	}
	started := time.Now()
	output, truncated, err := digLines(master, ixfrProbeTimeout, ixfrMaxLines, "IXFR="+appliedSerial)
	result.IXFRMs = int(time.Since(started).Milliseconds())
	if err != nil {
		result.IXFRMode = "error"
		if result.Error == "" {
			result.Error = err.Error()
		}
		return result
	}
	result.IXFRMode, result.IXFRRecords = classifyIXFR(output)
	result.IXFRTruncated = truncated
	return result
}

var probeMasterRE = regexp.MustCompile(`^[A-Za-z0-9._:-]+$`)

// isProbeMaster menolak nilai yang bisa menyusup ke argumen shell dig.
func isProbeMaster(master string) bool {
	if master == "" || len(master) > 253 || !probeMasterRE.MatchString(master) {
		return false
	}
	return net.ParseIP(master) != nil || strings.Contains(master, ".")
}

// digOutput menjalankan query dig sederhana dan mengembalikan stdout.
func digOutput(master string, timeout time.Duration, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmdArgs := append([]string{"+time=3", "+tries=1", "@" + master, komdigiZone}, args...)
	cmd := exec.CommandContext(ctx, "dig", cmdArgs...)
	out, err := cmd.Output()
	if ctx.Err() == context.DeadlineExceeded {
		return "", fmt.Errorf("timeout %s saat dig %s", timeout, strings.Join(args, " "))
	}
	if err != nil {
		return "", fmt.Errorf("dig %s: %v", strings.Join(args, " "), err)
	}
	return string(out), nil
}

var soaRecordRE = regexp.MustCompile(`IN\s+SOA\b`)

// digFirstRecord membaca keluaran dig baris per baris dan langsung menghentikan
// proses saat menemukan record yang dicari. Dipakai untuk menguji izin AXFR:
// transfer penuh (±20 juta record) tidak pernah diunduh, dan pipa `head`/`grep`
// di shell tidak dipakai karena dig sering mengabaikan SIGPIPE sehingga proses
// tetap menunggu sampai timeout.
func digFirstRecord(master string, timeout time.Duration, needle *regexp.Regexp, args ...string) (string, int, error) {
	cmdArgs := append([]string{"+noidnout", "+time=4", "+tries=1", "@" + master, komdigiZone}, args...)
	cmd := exec.Command("dig", cmdArgs...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return "", 0, err
	}
	if err := cmd.Start(); err != nil {
		return "", 0, err
	}
	started := time.Now()
	killed := time.AfterFunc(timeout, func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
	})
	defer killed.Stop()

	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 64*1024), 1<<20)
	for scanner.Scan() {
		line := scanner.Text()
		if needle.MatchString(line) {
			elapsed := int(time.Since(started).Milliseconds())
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			return line, elapsed, nil
		}
	}
	_ = cmd.Wait()
	return "", 0, fmt.Errorf("tidak ada record yang cocok dalam %s", timeout)
}

// digLines membaca maksimal `limit` baris hasil transfer (IXFR) dan melaporkan
// apakah output terpotong karena batas itu.
func digLines(master string, timeout time.Duration, limit int, args ...string) (string, bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	script := fmt.Sprintf("dig +noidnout +tcp +time=5 +tries=1 @%s %s %s 2>/dev/null | head -n %d",
		master, komdigiZone, strings.Join(args, " "), limit)
	cmd := exec.CommandContext(ctx, "sh", "-c", script)
	out, err := cmd.Output()
	text := string(out)
	truncated := len(strings.Split(strings.TrimRight(text, "\n"), "\n")) >= limit
	if truncated {
		// Sudah cukup sampel; dig boleh dimatikan timeout tanpa dianggap gagal.
		return text, true, nil
	}
	if ctx.Err() == context.DeadlineExceeded {
		return text, truncated, fmt.Errorf("timeout %s", timeout)
	}
	if err != nil {
		return text, truncated, fmt.Errorf("dig %s: %v", strings.Join(args, " "), err)
	}
	return text, truncated, nil
}

// parseSOA mengambil serial dan query time dari keluaran dig SOA.
func parseSOA(output string) (string, int) {
	serial := ""
	rtt := 0
	for _, line := range strings.Split(output, "\n") {
		if strings.Contains(line, "Query time:") {
			fields := strings.Fields(line)
			for index, field := range fields {
				if field == "time:" && index+1 < len(fields) {
					rtt, _ = strconv.Atoi(fields[index+1])
				}
			}
			continue
		}
		if strings.HasPrefix(strings.TrimSpace(line), ";") || !strings.Contains(line, "IN\tSOA") {
			continue
		}
		fields := strings.Fields(line)
		for index, field := range fields {
			if field == "SOA" && index+3 < len(fields) {
				serial = fields[index+3]
				break
			}
		}
	}
	return serial, rtt
}

// classifyIXFR menentukan jenis jawaban IXFR dari keluaran dig.
func classifyIXFR(output string) (string, int) {
	records := 0
	delta := false
	fullRecords := 0
	refused := false
	for _, line := range strings.Split(output, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, ";") {
			if strings.Contains(trimmed, "Transfer failed") || strings.Contains(trimmed, "REFUSED") ||
				strings.Contains(trimmed, "NOTIMP") {
				refused = true
			}
			continue
		}
		if !strings.Contains(line, "\tIN\t") {
			continue
		}
		records++
		if strings.Contains(line, "\tIN\tIXFR\t") {
			delta = true
			continue
		}
		if !strings.Contains(line, "\tIN\tSOA\t") {
			fullRecords++
		}
	}
	switch {
	case refused:
		return "refused", records
	case delta:
		return "delta", records
	case records <= 1:
		return "delta-nochange", records
	case fullRecords > 0:
		return "full", records
	default:
		return "delta-nochange", records
	}
}

// serialGreater membandingkan serial SOA sebagai angka; serial bukan angka
// dianggap lebih kecil.
func serialGreater(left, right string) bool {
	a, errA := strconv.ParseUint(strings.TrimSpace(left), 10, 64)
	b, errB := strconv.ParseUint(strings.TrimSpace(right), 10, 64)
	if errA != nil {
		return false
	}
	if errB != nil {
		return true
	}
	return a > b
}
