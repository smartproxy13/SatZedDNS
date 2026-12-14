package blacklist

import (
	"bufio"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
	"unicode"

	"dnstrust-admin-lite/internal/unbound"
)

type ManualEntry struct {
	Domain  string `json:"domain"`
	AddedAt string `json:"added_at"`
	Note    string `json:"note"`
}

type AddResult struct {
	Added      int      `json:"added"`
	Duplicates int      `json:"duplicates"`
	Rejected   []Reject `json:"rejected"`
}

type Reject struct {
	Input  string `json:"input"`
	Reason string `json:"reason"`
}

type ConflictError struct {
	Conflicts []string
}

func (e *ConflictError) Error() string {
	return "domain ada di whitelist: " + strings.Join(e.Conflicts, ", ")
}

// CheckResult adalah hasil pemeriksaan duplikat tanpa menulis file.
type CheckResult struct {
	Accepted           []string `json:"accepted"`
	DuplicatesInInput  []string `json:"duplicates_in_input"`
	DuplicatesExisting []string `json:"duplicates_existing"`
	Conflicts          []string `json:"conflicts"`
	Rejected           []Reject `json:"rejected"`
}

// DedupeResult merangkum pembersihan duplikat pada file manual.
type DedupeResult struct {
	Before         int      `json:"before"`
	After          int      `json:"after"`
	Removed        int      `json:"removed"`
	Changed        bool     `json:"changed"`
	RemovedDomains []string `json:"removed_domains"`
}

type ManualState struct {
	Entries    []ManualEntry `json:"entries"`
	Total      int           `json:"total"`
	Duplicates int           `json:"duplicates"`
	Applied    int           `json:"applied"`
	Pending    bool          `json:"pending"`
	JobActive  bool          `json:"job_active"`
	LastError  string        `json:"last_error"`
	LastResult string        `json:"last_result"`
}

var manualLock struct {
	path string
	file *os.File
}

func (m *Manager) lockManual() (func(), error) {
	path := filepath.Join(filepath.Dir(m.Cfg.ManualFile), "manual-blacklist.lock")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o640)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX); err != nil {
		file.Close()
		return nil, err
	}
	return func() {
		_ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
		_ = file.Close()
	}, nil
}

func (m *Manager) ReadManual() ([]ManualEntry, error) {
	file, err := os.Open(m.Cfg.ManualFile)
	if err != nil {
		if os.IsNotExist(err) {
			return []ManualEntry{}, nil
		}
		return nil, err
	}
	defer file.Close()
	entries := []ManualEntry{}
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimRight(scanner.Text(), "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		parts := strings.SplitN(line, "\t", 3)
		domain := strings.TrimSpace(parts[0])
		if domain == "" {
			continue
		}
		entry := ManualEntry{Domain: domain}
		if len(parts) > 1 {
			entry.AddedAt = strings.TrimSpace(parts[1])
		}
		if len(parts) > 2 {
			entry.Note = parts[2]
		}
		entries = append(entries, entry)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return entries, nil
}

func (m *Manager) writeManual(entries []ManualEntry) error {
	sort.Slice(entries, func(i, j int) bool { return entries[i].Domain < entries[j].Domain })
	var b strings.Builder
	for _, entry := range entries {
		fmt.Fprintf(&b, "%s\t%s\t%s\n", entry.Domain, entry.AddedAt, entry.Note)
	}
	return atomic(m.Cfg.ManualFile, b.String())
}

func (m *Manager) whitelistSet() map[string]bool {
	out := map[string]bool{}
	data, _ := os.ReadFile(m.Cfg.WhitelistConfig)
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "local-zone:") || !strings.Contains(line, " whitelist") {
			continue
		}
		start := strings.IndexByte(line, '"')
		end := strings.LastIndexByte(line, '"')
		if start >= 0 && end > start {
			out[strings.TrimSuffix(strings.ToLower(line[start+1:end]), ".")] = true
		}
	}
	return out
}

func whitelistParent(domain string, whitelist map[string]bool) (string, bool) {
	// Whitelist bersifat exact match: hanya domain persis yang lolos,
	// subdomain TIDAK otomatis ikut (konsisten dengan perilaku fork unbound
	// local-zone "x" whitelist yang terbukti NXDOMAIN untuk subdomain).
	if whitelist[domain] {
		return domain, true
	}
	return "", false
}

func NormalizeURLToDomain(raw string) (string, error) {
	s := strings.TrimSpace(strings.ToLower(raw))
	if s == "" {
		return "", fmt.Errorf("kosong")
	}
	if strings.HasPrefix(s, "*.") {
		s = s[2:]
	}
	if !strings.Contains(s, "://") {
		s = "http://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return "", fmt.Errorf("URL tidak valid")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("hanya http/https atau domain polos")
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "" {
		return "", fmt.Errorf("tidak ada host")
	}
	if net.ParseIP(host) != nil {
		return "", fmt.Errorf("IP tidak didukung (hanya domain)")
	}
	if !strings.Contains(host, ".") {
		return "", fmt.Errorf("domain single-label tidak didukung")
	}
	return unbound.NormalizeDomain(host)
}

func normalizeNote(note string) (string, error) {
	note = strings.TrimSpace(note)
	if len([]rune(note)) > 200 {
		return "", fmt.Errorf("catatan maksimal 200 karakter")
	}
	for _, r := range note {
		if r == '\t' || r == '\n' || r == '\r' || unicode.IsControl(r) {
			return "", fmt.Errorf("catatan tidak boleh berisi karakter kontrol")
		}
	}
	return note, nil
}

// normalizeStoredDomain menyamakan bentuk entri lama (huruf besar, trailing dot)
// supaya perbandingan duplikat tidak meleset.
func normalizeStoredDomain(value string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(value)), ".")
}

// parseManualInput memisahkan input menjadi kandidat unik, duplikat di dalam
// input, dan baris yang ditolak.
func parseManualInput(text string) (candidates []string, duplicates []string, rejected []Reject) {
	rejected = []Reject{}
	seen := map[string]bool{}
	for _, line := range strings.Split(text, "\n") {
		raw := strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if raw == "" {
			continue
		}
		domain, err := NormalizeURLToDomain(raw)
		if err != nil {
			rejected = append(rejected, Reject{Input: raw, Reason: err.Error()})
			continue
		}
		if seen[domain] {
			duplicates = append(duplicates, domain)
			continue
		}
		seen[domain] = true
		candidates = append(candidates, domain)
	}
	return candidates, duplicates, rejected
}

func (m *Manager) AddManualURLs(text, note string) (AddResult, error) {
	note, err := normalizeNote(note)
	if err != nil {
		return AddResult{}, err
	}
	candidates, inputDuplicates, rejected := parseManualInput(text)
	result := AddResult{Rejected: rejected, Duplicates: len(inputDuplicates)}
	if len(candidates) == 0 {
		return result, nil
	}

	whitelist := m.whitelistSet()
	conflicts := []string{}
	for _, domain := range candidates {
		if parent, ok := whitelistParent(domain, whitelist); ok {
			conflicts = append(conflicts, domain+" ("+parent+")")
		}
	}
	if len(conflicts) > 0 {
		return result, &ConflictError{Conflicts: conflicts}
	}

	unlock, err := m.lockManual()
	if err != nil {
		return result, err
	}
	defer unlock()

	entries, err := m.ReadManual()
	if err != nil {
		return result, err
	}
	existing := map[string]bool{}
	for _, entry := range entries {
		existing[normalizeStoredDomain(entry.Domain)] = true
	}
	now := time.Now().UTC().Format(time.RFC3339)
	for _, domain := range candidates {
		if existing[domain] {
			result.Duplicates++
			continue
		}
		entries = append(entries, ManualEntry{Domain: domain, AddedAt: now, Note: note})
		existing[domain] = true
		result.Added++
	}
	if len(entries) > 5000 {
		return result, fmt.Errorf("maksimum 5000 entri manual")
	}
	if result.Added > 0 {
		if err := m.writeManual(entries); err != nil {
			return result, err
		}
		if err := m.TriggerManualApply(); err != nil {
			return result, err
		}
	}
	return result, nil
}

// CheckManualURLs memeriksa duplikat/konflik TANPA menulis apa pun.
func (m *Manager) CheckManualURLs(text string) (CheckResult, error) {
	candidates, inputDuplicates, rejected := parseManualInput(text)
	result := CheckResult{
		Accepted:           []string{},
		DuplicatesInInput:  inputDuplicates,
		DuplicatesExisting: []string{},
		Conflicts:          []string{},
		Rejected:           rejected,
	}
	if len(candidates) == 0 {
		return result, nil
	}
	whitelist := m.whitelistSet()
	entries, err := m.ReadManual()
	if err != nil {
		return result, err
	}
	existing := map[string]bool{}
	for _, entry := range entries {
		existing[normalizeStoredDomain(entry.Domain)] = true
	}
	for _, domain := range candidates {
		if parent, ok := whitelistParent(domain, whitelist); ok {
			result.Conflicts = append(result.Conflicts, domain+" ("+parent+")")
			continue
		}
		if existing[domain] {
			result.DuplicatesExisting = append(result.DuplicatesExisting, domain)
			continue
		}
		result.Accepted = append(result.Accepted, domain)
	}
	return result, nil
}

// DedupeManual membersihkan file manual dari domain kembar dan menormalkan
// bentuk penulisan (huruf kecil, tanpa trailing dot).
func (m *Manager) DedupeManual() (DedupeResult, error) {
	unlock, err := m.lockManual()
	if err != nil {
		return DedupeResult{}, err
	}
	defer unlock()
	entries, err := m.ReadManual()
	if err != nil {
		return DedupeResult{}, err
	}
	result := DedupeResult{Before: len(entries), RemovedDomains: []string{}}
	seen := map[string]bool{}
	kept := make([]ManualEntry, 0, len(entries))
	normalized := false
	for _, entry := range entries {
		domain := normalizeStoredDomain(entry.Domain)
		if domain == "" || seen[domain] {
			result.Removed++
			result.RemovedDomains = append(result.RemovedDomains, entry.Domain)
			continue
		}
		if domain != entry.Domain {
			normalized = true
		}
		entry.Domain = domain
		seen[domain] = true
		kept = append(kept, entry)
	}
	result.After = len(kept)
	result.Changed = result.Removed > 0 || normalized
	if !result.Changed {
		return result, nil
	}
	if err := m.writeManual(kept); err != nil {
		return result, err
	}
	if err := m.TriggerManualApply(); err != nil {
		return result, err
	}
	return result, nil
}

func (m *Manager) DeleteManual(domain string) error {
	normalized, err := NormalizeURLToDomain(domain)
	if err != nil {
		return err
	}
	unlock, err := m.lockManual()
	if err != nil {
		return err
	}
	defer unlock()
	entries, err := m.ReadManual()
	if err != nil {
		return err
	}
	kept := entries[:0]
	found := false
	for _, entry := range entries {
		if entry.Domain == normalized {
			found = true
			continue
		}
		kept = append(kept, entry)
	}
	if !found {
		return os.ErrNotExist
	}
	if err := m.writeManual(kept); err != nil {
		return err
	}
	return m.TriggerManualApply()
}

func (m *Manager) TriggerManualApply() error {
	if err := os.WriteFile(m.Cfg.ManualPending, []byte(time.Now().UTC().Format(time.RFC3339)+"\n"), 0o640); err != nil {
		return err
	}
	return m.TriggerUnit(m.Cfg.ManualUnit)
}

// CountManualDuplicates menghitung entri yang domainnya kembar setelah
// dinormalisasi (mis. "A.example" dan "a.example.").
func CountManualDuplicates(entries []ManualEntry) int {
	seen := map[string]bool{}
	duplicates := 0
	for _, entry := range entries {
		domain := normalizeStoredDomain(entry.Domain)
		if seen[domain] {
			duplicates++
			continue
		}
		seen[domain] = true
	}
	return duplicates
}

func (m *Manager) ManualState() (ManualState, error) {
	entries, err := m.ReadManual()
	if err != nil {
		return ManualState{}, err
	}
	state := ManualState{Entries: entries, Total: len(entries), Duplicates: CountManualDuplicates(entries)}
	state.Applied = atoi(m.Metadata()["manual_domains"])
	state.JobActive = m.ServiceActive(m.Cfg.ManualUnit)
	state.Pending = state.Total != state.Applied
	if data, err := os.ReadFile(m.Cfg.ManualStatus); err == nil {
		values := parseKeyValues(string(data))
		state.LastResult = values["result"]
		if values["result"] == "error" {
			state.LastError = values["message"]
		}
	}
	return state, nil
}
