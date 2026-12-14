package blacklist

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"dnstrust-admin-lite/internal/config"
)

func pathJoin(dir, name string) string { return filepath.Join(dir, name) }

func atomic(path, content string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

type Manager struct {
	Cfg *config.Config
}

func New(cfg *config.Config) *Manager { return &Manager{Cfg: cfg} }

func (m *Manager) Metadata() map[string]string {
	out := map[string]string{}
	file, err := os.Open(m.Cfg.TrustMetadataFile)
	if err != nil {
		return out
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := scanner.Text()
		if idx := strings.IndexByte(line, '='); idx > 0 {
			out[line[:idx]] = line[idx+1:]
		}
	}
	return out
}

func (m *Manager) Count() int {
	data, err := os.ReadFile(m.Cfg.TrustCountFile)
	if err != nil {
		return 0
	}
	count, _ := strconv.Atoi(strings.TrimSpace(string(data)))
	return count
}

func (m *Manager) LastCheck() (time.Time, bool) {
	info, err := os.Stat(m.Cfg.TrustLastcheckFile)
	if err != nil {
		return time.Time{}, false
	}
	return info.ModTime().UTC(), true
}

func (m *Manager) UpdateAgeSeconds() int64 {
	last, ok := m.LastCheck()
	if !ok {
		return -1
	}
	return int64(time.Since(last).Seconds())
}

func (m *Manager) TriggerUnit(unit string) error {
	out, err := exec.Command("systemctl", "start", "--no-block", unit).CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl start %s: %s", unit, strings.TrimSpace(string(out)))
	}
	return nil
}

func (m *Manager) ServiceActive(unit string) bool {
	return exec.Command("systemctl", "is-active", "--quiet", unit).Run() == nil
}

func (m *Manager) TriggerUpdate() error {
	return m.TriggerUnit(m.Cfg.UpdaterService)
}

// FeedProgress merangkum progres update dari state updater:
// status unit, sumber yang sudah di-fetch, dan ringkasan log terakhir.
func (m *Manager) FeedProgress() map[string]any {
	state := "idle"
	if m.ServiceActive(m.Cfg.UpdaterService) {
		state = "running"
	}
	jobStart := time.Time{}
	if out, err := exec.Command("systemctl", "show", "-p", "ActiveEnterTimestamp", "--value", m.Cfg.UpdaterService).Output(); err == nil {
		if parsed, parseErr := time.Parse("Mon 2006-01-02 15:04:05 MST", strings.TrimSpace(string(out))); parseErr == nil {
			jobStart = parsed
		}
	}
	sources, _ := m.Sources()
	done := 0
	total := 0
	names := make([]string, 0, len(sources))
	for _, src := range sources {
		if !src.Enabled {
			continue
		}
		total++
		// Sumber dianggap sudah diproses bila status diperbarui SETELAH run ini
		// dimulai, supaya angka progress tidak menyesatkan.
		if src.FetchedAt != "" && (src.Status == "ok" || src.Status == "degraded") {
			if fetched, parseErr := time.Parse(time.RFC3339, src.FetchedAt); parseErr != nil || jobStart.IsZero() || !fetched.Before(jobStart.Add(-2*time.Second)) {
				done++
			}
		}
		names = append(names, src.Name+"="+src.Status)
	}
	lastLine := ""
	if out, err := exec.Command("journalctl", "-u", m.Cfg.UpdaterService, "-n", "1", "--no-pager", "-o", "cat").Output(); err == nil {
		lines := strings.Split(strings.TrimSpace(string(out)), "\n")
		if len(lines) > 0 {
			lastLine = lines[len(lines)-1]
			// Buang prefix syslog: "Dec 09 08:47:56 debian update-dnstrust-blacklist[123]: ".
			if idx := strings.Index(lastLine, "]:"); idx > 0 {
				lastLine = strings.TrimSpace(lastLine[idx+2:])
			}
		}
	}
	return map[string]any{
		"state":     state,
		"done":      done,
		"total":     total,
		"sources":   strings.Join(names, " "),
		"last_line": lastLine,
		"unit":      m.Cfg.UpdaterService,
	}
}

// FeedCounts membaca jumlah domain terakhir (feed + manual) untuk UI.
func (m *Manager) FeedCounts() map[string]int {
	meta := m.Metadata()
	return map[string]int{
		"active":     atoi(meta["active_domains"]),
		"feed":       atoi(meta["feed_domains"]),
		"manual":     atoi(meta["manual_domains"]),
		"raw":        atoi(meta["raw_domains"]),
		"duplicates": atoi(meta["duplicate_domains"]),
	}
}

func (m *Manager) RestartUnbound() error {
	out, err := exec.Command("systemctl", "restart", m.Cfg.UnboundService).CombinedOutput()
	if err != nil {
		return fmt.Errorf("restart unbound: %s", strings.TrimSpace(string(out)))
	}
	return nil
}
