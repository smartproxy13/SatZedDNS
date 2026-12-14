package actions

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

type Action struct {
	ID       string `json:"id"`
	Action   string `json:"action"`
	Status   string `json:"status"`
	Message  string `json:"message"`
	Detail   string `json:"detail,omitempty"`
	Started  string `json:"started"`
	Finished string `json:"finished"`
	// Origin membedakan aksi dari dashboard ("dashboard") dan event yang ditulis
	// script systemd ("system", mis. update feed terjadwal / sync Komdigi).
	Origin string `json:"origin,omitempty"`
}

type Executor func(actionID, action string, payload json.RawMessage) error

// ErrBusy dikembalikan bila aksi sejenis masih berjalan.
type ErrBusy struct {
	Action    string
	ActionID  string
	StartedAt string
	Detail    string
}

func (e *ErrBusy) Error() string {
	return fmt.Sprintf("%s masih berjalan sejak %s", e.Action, e.StartedAt)
}

type Manager struct {
	mu          sync.Mutex
	items       []Action
	payloads    map[string]json.RawMessage
	path        string
	eventPath   string
	executor    Executor
	feedSummary func() string
}

// Retention adalah umur maksimum entri Activity log. Aksi yang masih berjalan
// tidak pernah dibuang; sisanya dipangkas saat load, saat aksi baru dibuat, dan
// saat daftar dibaca (supaya log lama tidak muncul lagi walau tidak ada aksi baru).
var Retention = 24 * time.Hour

// maxItems adalah batas keras jumlah entri yang disimpan.
const maxItems = 200

func New(path string) *Manager {
	m := &Manager{
		path:      path,
		eventPath: filepath.Join(filepath.Dir(path), "activity-events.jsonl"),
		items:     []Action{},
		payloads:  map[string]json.RawMessage{},
	}
	m.load()
	return m
}

func (m *Manager) SetExecutor(executor Executor) { m.executor = executor }

func (m *Manager) load() {
	data, err := os.ReadFile(m.path)
	if err != nil {
		return
	}
	_ = json.Unmarshal(data, &m.items)
	// Proses yang terputus (service restart) tidak boleh selamanya "running".
	changed := false
	for i := range m.items {
		if m.items[i].Status == "running" || m.items[i].Status == "queued" {
			m.items[i].Status = "error"
			m.items[i].Message = "terputus: service dashboard direstart saat aksi berjalan"
			m.items[i].Finished = time.Now().UTC().Format(time.RFC3339)
			changed = true
		}
	}
	if m.pruneLocked(time.Now()) {
		changed = true
	}
	if changed {
		m.persist()
	}
}

// pruneLocked memangkas entri yang lebih tua dari Retention dan membatasi jumlah
// entri ke maxItems. Aksi yang masih berjalan/queued selalu dipertahankan.
// Pemanggil wajib memegang m.mu.
func (m *Manager) pruneLocked(now time.Time) bool {
	cutoff := now.Add(-Retention)
	kept := m.items[:0]
	removed := make(map[string]bool)
	for _, item := range m.items {
		stamp := item.Started
		if stamp == "" {
			stamp = item.Finished
		}
		started, err := time.Parse(time.RFC3339, stamp)
		expired := err == nil && started.Before(cutoff)
		if expired && item.Status != "running" && item.Status != "queued" {
			removed[item.ID] = true
			continue
		}
		kept = append(kept, item)
	}
	if len(kept) > maxItems {
		for _, item := range kept[maxItems:] {
			removed[item.ID] = true
		}
		kept = kept[:maxItems]
	}
	changed := len(kept) != len(m.items)
	m.items = kept
	for id := range removed {
		delete(m.payloads, id)
	}
	return changed
}

// Running mengembalikan aksi dengan tipe tertentu yang masih berjalan.
func (m *Manager) Running(action string) (Action, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, item := range m.items {
		if item.Action == action && (item.Status == "running" || item.Status == "queued") {
			return item, true
		}
	}
	return Action{}, false
}

func (m *Manager) persist() {
	data, err := json.Marshal(m.items)
	if err != nil {
		return
	}
	_ = os.MkdirAll(filepath.Dir(m.path), 0o750)
	tmp := m.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o640); err == nil {
		_ = os.Rename(tmp, m.path)
	}
}

func (m *Manager) Create(action string, payload json.RawMessage) Action {
	return m.CreateWithDetail(action, payload, "")
}

// CreateWithDetail seperti Create tetapi menyimpan konteks aksi (mis. nama
// sumber blacklist yang baru ditambahkan) untuk ditampilkan di Activity log.
func (m *Manager) CreateWithDetail(action string, payload json.RawMessage, detail string) Action {
	item, _ := m.Submit(action, payload, detail)
	return item
}

// Submit menjalankan aksi baru. Jika aksi sejenis masih berjalan, submit ditolak
// dengan ErrBusy berisi info progres supaya caller bisa menampilkannya.
func (m *Manager) Submit(action string, payload json.RawMessage, detail string) (Action, error) {
	m.mu.Lock()
	for _, running := range m.items {
		if running.Action == action && (running.Status == "running" || running.Status == "queued") {
			m.mu.Unlock()
			return Action{}, &ErrBusy{Action: action, ActionID: running.ID, StartedAt: running.Started, Detail: running.Detail}
		}
	}
	item := Action{
		ID:      fmt.Sprintf("%d", time.Now().UnixNano()),
		Action:  action,
		Status:  "running",
		Message: "berjalan",
		Detail:  detail,
		Started: time.Now().UTC().Format(time.RFC3339),
		Origin:  "dashboard",
	}
	m.items = append([]Action{item}, m.items...)
	if m.payloads == nil {
		m.payloads = map[string]json.RawMessage{}
	}
	m.payloads[item.ID] = payload
	m.pruneLocked(time.Now())
	m.mu.Unlock()
	m.persist()

	go func(id string) {
		if m.executor == nil {
			m.finish(id, fmt.Errorf("executor belum dikonfigurasi"))
			return
		}
		if err := m.executor(id, action, payload); err != nil {
			m.finish(id, err)
			return
		}
		m.finish(id, nil)
	}(item.ID)
	return item, nil
}

func (m *Manager) finish(id string, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.items {
		if m.items[i].ID != id {
			continue
		}
		m.items[i].Finished = time.Now().UTC().Format(time.RFC3339)
		if err != nil {
			m.items[i].Status = "error"
			m.items[i].Message = err.Error()
		} else {
			m.items[i].Status = "success"
			m.items[i].Message = "selesai"
			switch m.items[i].Action {
			case "update_blacklist":
				if m.feedSummary != nil {
					m.items[i].Detail = m.feedSummary()
				}
			case "restart_unbound":
				// Pesan "selesai" terlalu kabur untuk aksi resolver: user perlu
				// tahu unbound benar-benar aktif, bukan hanya "tidak error".
				m.items[i].Message = "Unbound aktif (running)"
			case "flush_cache":
				m.items[i].Message = "Cache DNS dibersihkan"
			}
		}
		break
	}
	m.persist()
}

// SetDetail menyimpan konteks tambahan (mis. PID dan waktu verifikasi) pada
// sebuah aksi, baik yang masih berjalan maupun yang sudah selesai.
func (m *Manager) SetDetail(id, detail string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.items {
		if m.items[i].ID == id {
			m.items[i].Detail = detail
			break
		}
	}
	m.persist()
}

// MarkSuccess menutup aksi sebagai sukses dengan pesan/detail tertentu.
// Dipakai saat hasil aksi baru bisa dipastikan setelah proses lain (mis. service
// dashboard ikut restart) selesai.
func (m *Manager) MarkSuccess(id, message, detail string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.items {
		if m.items[i].ID != id {
			continue
		}
		m.items[i].Status = "success"
		m.items[i].Message = message
		m.items[i].Detail = detail
		if m.items[i].Finished == "" {
			m.items[i].Finished = time.Now().UTC().Format(time.RFC3339)
		}
		m.persist()
		return true
	}
	return false
}

// MarkError menutup aksi sebagai gagal dengan pesan tertentu.
func (m *Manager) MarkError(id, message, detail string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.items {
		if m.items[i].ID != id {
			continue
		}
		m.items[i].Status = "error"
		m.items[i].Message = message
		m.items[i].Detail = detail
		if m.items[i].Finished == "" {
			m.items[i].Finished = time.Now().UTC().Format(time.RFC3339)
		}
		m.persist()
		return true
	}
	return false
}

// interruptedMarker adalah awalan pesan yang dipasang load() saat proses
// dashboard mati di tengah aksi. Hasil verifikasi setelah service hidup lagi
// boleh menimpa status ini, karena statusnya belum final.
const interruptedMarker = "terputus:"

// Reconcile menetapkan hasil akhir sebuah aksi yang sebelumnya terputus
// (ditandai load() sebagai error "terputus: ..."). Tanpa ini, aksi
// restart_unbound selalu tampil gagal meski unbound sudah aktif kembali.
func (m *Manager) Reconcile(id, message, detail string) bool {
	return m.reconcile(id, "success", message, detail)
}

// ReconcileError seperti Reconcile tetapi menutup aksi sebagai gagal.
func (m *Manager) ReconcileError(id, message, detail string) bool {
	return m.reconcile(id, "error", message, detail)
}

func (m *Manager) reconcile(id, status, message, detail string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.items {
		if m.items[i].ID != id {
			continue
		}
		if m.items[i].Status != "running" && !strings.HasPrefix(m.items[i].Message, interruptedMarker) {
			return false
		}
		m.items[i].Status = status
		m.items[i].Message = message
		m.items[i].Detail = detail
		if m.items[i].Finished == "" {
			m.items[i].Finished = time.Now().UTC().Format(time.RFC3339)
		}
		m.persist()
		return true
	}
	return false
}

// SetProgress memperbarui pesan progress sebuah aksi yang masih berjalan.
func (m *Manager) SetProgress(id, message string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.items {
		if m.items[i].ID == id && m.items[i].Status == "running" {
			m.items[i].Message = message
			break
		}
	}
	m.persist()
}

// SetFeedSummary menyediakan ringkasan feed (jumlah domain per sumber) yang
// disisipkan ke action update_blacklist setelah selesai.
func (m *Manager) SetFeedSummary(summary func() string) { m.feedSummary = summary }

// Record menambahkan entri yang sudah final tanpa menjalankan executor. Dipakai
// untuk mencatat perubahan konfigurasi yang dikerjakan langsung oleh handler HTTP
// (settings, toggle, daftar whitelist/ACL, master Komdigi).
func (m *Manager) Record(actionName, status, message, detail string) Action {
	stamp := time.Now().UTC().Format(time.RFC3339)
	item := Action{
		ID:       fmt.Sprintf("%d", time.Now().UnixNano()),
		Action:   actionName,
		Status:   status,
		Message:  message,
		Detail:   detail,
		Started:  stamp,
		Finished: stamp,
		Origin:   "dashboard",
	}
	m.mu.Lock()
	m.items = append([]Action{item}, m.items...)
	m.pruneLocked(time.Now())
	m.mu.Unlock()
	m.persist()
	return item
}

// readEventsLocked membaca activity-events.jsonl yang ditulis script systemd
// (update feed terjadwal, sync Komdigi). Entri kedaluwarsa dibuang sekalian dari
// berkas supaya file tidak tumbuh tanpa batas. Pemanggil memegang m.mu.
func (m *Manager) readEventsLocked(now time.Time) []Action {
	data, err := os.ReadFile(m.eventPath)
	if err != nil || len(data) == 0 {
		return nil
	}
	cutoff := now.Add(-Retention)
	out := make([]Action, 0, 64)
	expired := false
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var item Action
		if err := json.Unmarshal([]byte(line), &item); err != nil {
			expired = true
			continue
		}
		if item.Origin == "" {
			item.Origin = "system"
		}
		if started, parseErr := time.Parse(time.RFC3339, item.Started); parseErr == nil && started.Before(cutoff) {
			expired = true
			continue
		}
		out = append(out, item)
	}
	if expired {
		m.rewriteEvents(out)
	}
	return out
}

// rewriteEvents menulis ulang berkas event tanpa entri kedaluwarsa. Lock dipakai
// bersama dengan script (flock pada <file>.lock) supaya baris yang ditulis saat
// penggantian file tidak hilang.
func (m *Manager) rewriteEvents(keep []Action) {
	lock, err := os.OpenFile(m.eventPath+".lock", os.O_CREATE|os.O_RDWR, 0o640)
	if err != nil {
		return
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return
	}
	defer func() { _ = syscall.Flock(int(lock.Fd()), syscall.LOCK_UN) }()
	var b strings.Builder
	for _, item := range keep {
		line, err := json.Marshal(item)
		if err != nil {
			continue
		}
		b.Write(line)
		b.WriteByte('\n')
	}
	tmp := m.eventPath + ".tmp"
	if err := os.WriteFile(tmp, []byte(b.String()), 0o640); err != nil {
		return
	}
	_ = os.Rename(tmp, m.eventPath)
}

func (m *Manager) List() []Action {
	m.mu.Lock()
	defer m.mu.Unlock()
	// Pangkas di jalur baca: entri yang melewati 24 jam tidak perlu menunggu
	// aksi baru untuk hilang dari Activity log.
	if m.pruneLocked(time.Now()) {
		m.persist()
	}
	now := time.Now()
	events := m.readEventsLocked(now)
	merged := make([]Action, 0, len(events)+len(m.items))
	merged = append(merged, events...)
	merged = append(merged, m.items...)
	sort.SliceStable(merged, func(i, j int) bool { return merged[i].Started > merged[j].Started })
	if len(merged) > maxItems {
		merged = merged[:maxItems]
	}
	out := make([]Action, len(merged))
	copy(out, merged)
	return out
}

// Payload mengembalikan payload asli sebuah action (untuk retry idempotent).
func (m *Manager) Payload(id string) (json.RawMessage, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	payload, ok := m.payloads[id]
	return payload, ok
}

func (m *Manager) Get(id string) (Action, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, item := range m.items {
		if item.ID == id {
			return item, true
		}
	}
	return Action{}, false
}
