package unbound

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// managedBackupKeep = jumlah salinan *.bak-* yang disimpan per berkas managed.
const managedBackupKeep = 10

// massRemovalLimits = jumlah maksimum entri yang boleh hilang dalam satu
// penulisan tanpa confirm_remove=true.
//
// Ambang ACL sengaja ketat (1): daftar ACL normal hanya berisi beberapa
// network, dan kehilangan 2+ entri sekaligus tidak pernah jadi penyuntingan
// wajar — itu gejala payload salah bentuk atau snapshot basi. Whitelist
// memakai ambang lebih longgar supaya penyuntingan biasa tidak perlu konfirmasi.
var massRemovalLimits = map[string]int{
	"whitelist":         20,
	"recursive_clients": 1,
}

// MassRemovalError menolak penulisan daftar yang akan menghapus banyak entri
// sekaligus. Penyebab yang pernah terjadi: snapshot browser basi pada
// apply_settings dan payload API yang salah bentuk (daftar kosong).
type MassRemovalError struct {
	Field   string
	Removed []string
}

func (e *MassRemovalError) Error() string {
	limit := 5
	if len(e.Removed) < limit {
		limit = len(e.Removed)
	}
	sample := strings.Join(e.Removed[:limit], ", ")
	if len(e.Removed) > limit {
		sample += ", …"
	}
	return fmt.Sprintf("%s: %d entri akan dihapus sekaligus (%s) — kirim confirm_remove=true kalau memang disengaja",
		e.Field, len(e.Removed), sample)
}

// guardMassRemoval membandingkan isi berkas saat ini dengan daftar yang akan
// ditulis. confirm=true melewati guard (dipakai UI setelah dialog konfirmasi).
func guardMassRemoval(field string, current, next []string, confirm bool) error {
	limit, guarded := massRemovalLimits[field]
	if !guarded || confirm {
		return nil
	}
	wanted := make(map[string]struct{}, len(next))
	for _, item := range next {
		wanted[item] = struct{}{}
	}
	removed := make([]string, 0)
	seen := make(map[string]struct{}, len(current))
	for _, item := range current {
		if _, dup := seen[item]; dup {
			continue
		}
		seen[item] = struct{}{}
		if _, keep := wanted[item]; !keep {
			removed = append(removed, item)
		}
	}
	if len(removed) <= limit {
		return nil
	}
	sort.Strings(removed)
	return &MassRemovalError{Field: field, Removed: removed}
}

// backupManagedFile menyimpan salinan bertimestamp SEBELUM berkas ditulis ulang.
// m.backup() hanya menyimpan snapshot di memori untuk rollback satu kali Apply,
// jadi tidak menolong kalau kesalahan baru ketahuan besok.
func backupManagedFile(path string) {
	data, err := os.ReadFile(path)
	if err != nil || len(data) == 0 {
		return
	}
	stamp := time.Now().Format("20060102-150405")
	dest := path + ".bak-" + stamp
	for i := 1; ; i++ {
		if _, statErr := os.Stat(dest); os.IsNotExist(statErr) {
			break
		}
		// Dua penulisan dalam detik yang sama tidak boleh saling menimpa.
		dest = fmt.Sprintf("%s.bak-%s-%d", path, stamp, i)
	}
	if err := os.WriteFile(dest, data, 0o640); err != nil {
		return
	}
	pruneManagedBackups(path)
}

// pruneManagedBackups menyisakan managedBackupKeep salinan terbaru.
func pruneManagedBackups(path string) {
	matches, err := filepath.Glob(path + ".bak-*")
	if err != nil || len(matches) <= managedBackupKeep {
		return
	}
	sort.Sort(sort.Reverse(sort.StringSlice(matches)))
	for _, old := range matches[managedBackupKeep:] {
		_ = os.Remove(old)
	}
}

// currentWhitelistDomains membaca isi berkas whitelist saat ini.
func (m *Manager) currentWhitelistDomains() []string {
	out := make([]string, 0)
	for _, match := range reWhitelist.FindAllStringSubmatch(readOrEmpty(m.Cfg.WhitelistConfig), -1) {
		out = append(out, strings.TrimSuffix(strings.ToLower(match[1]), "."))
	}
	return out
}

// currentACLNetworks membaca ACL allow dari acl.conf dan sisa entri inline di
// unbound.conf (halaman Client access membaca gabungan keduanya).
func (m *Manager) currentACLNetworks() []string {
	out := make([]string, 0)
	content := readOrEmpty(m.Cfg.ACLConfig) + "\n" + readOrEmpty(m.Cfg.UnboundConfig)
	for _, match := range reACL.FindAllStringSubmatch(content, -1) {
		out = append(out, match[1])
	}
	return out
}
