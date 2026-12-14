package unbound

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func domainList(n int, prefix string) []string {
	out := make([]string, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, fmt.Sprintf("%s%d.example", prefix, i))
	}
	return out
}

// Snapshot basi / payload kosong tidak boleh menghapus banyak entri tanpa
// confirm_remove: itu persis yang menghapus 28 domain APK pada 2026-12.
func TestGuardMassRemovalRejectsBulkRemoval(t *testing.T) {
	current := domainList(30, "domain")
	next := current[:5]

	err := guardMassRemoval("whitelist", current, next, false)
	if err == nil {
		t.Fatal("penghapusan 25 entri harus ditolak")
	}
	var mass *MassRemovalError
	if !errors.As(err, &mass) {
		t.Fatalf("error bukan MassRemovalError: %T", err)
	}
	if mass.Field != "whitelist" || len(mass.Removed) != 25 {
		t.Fatalf("field=%q removed=%d, mau whitelist/25", mass.Field, len(mass.Removed))
	}
	if !strings.Contains(mass.Error(), "confirm_remove=true") {
		t.Fatalf("pesan tidak memberi jalan keluar: %s", mass.Error())
	}

	if err := guardMassRemoval("whitelist", current, next, true); err != nil {
		t.Fatalf("confirm=true harus melewati guard: %v", err)
	}
}

// Penghapusan kecil (di bawah ambang) tetap boleh tanpa konfirmasi.
func TestGuardMassRemovalAllowsSmallRemoval(t *testing.T) {
	current := domainList(30, "domain")
	next := append([]string{}, current[:29]...)
	if err := guardMassRemoval("whitelist", current, next, false); err != nil {
		t.Fatalf("hapus 1 entri tidak boleh ditolak: %v", err)
	}
}

// ACL memakai ambang lebih ketat karena daftarnya pendek.
func TestGuardMassRemovalACLThreshold(t *testing.T) {
	current := []string{"127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}
	next := []string{"127.0.0.0/8", "::1/128", "192.168.0.0/16"}
	err := guardMassRemoval("recursive_clients", current, next, false)
	if err == nil {
		t.Fatal("menghapus 2 network ACL harus ditolak (ambang 1)")
	}
}

// writeWhitelist: tidak menulis ulang berkas yang isinya sama (tanpa backup
// baru), dan menyimpan salinan sebelum perubahan nyata.
func TestWriteWhitelistBackupAndSkipUnchanged(t *testing.T) {
	m, dir := fixture(t)
	path := filepath.Join(dir, "whitelist.conf")

	first := domainList(25, "situs")
	if err := m.writeWhitelist(first, false); err != nil {
		t.Fatalf("tulis awal: %v", err)
	}
	backups := func() []string {
		matches, _ := filepath.Glob(path + ".bak-*")
		return matches
	}
	// Berkas seed masih berisi 2 entri; penulisan pertama menghapus 2 entri
	// (di bawah ambang) dan membuat satu backup.
	if len(backups()) != 1 {
		t.Fatalf("backup setelah tulis pertama = %d, mau 1", len(backups()))
	}
	before := backups()[0]

	// Isi sama -> tidak ada penulisan, tidak ada backup baru.
	if err := m.writeWhitelist(first, false); err != nil {
		t.Fatalf("tulis ulang: %v", err)
	}
	if len(backups()) != 1 {
		t.Fatalf("tulis tanpa perubahan membuat backup baru: %d", len(backups()))
	}

	// Perubahan nyata -> backup baru berisi isi SEBELUM perubahan.
	second := append([]string{}, first...)
	second = append(second, "tambahan.example")
	if err := m.writeWhitelist(second, false); err != nil {
		t.Fatalf("tulis perubahan: %v", err)
	}
	all := backups()
	if len(all) != 2 {
		t.Fatalf("backup setelah perubahan = %d, mau 2", len(all))
	}
	newest := all[0]
	if len(all) > 1 && all[1] > newest {
		newest = all[1]
	}
	if newest == before {
		t.Fatal("backup baru tidak terbuat")
	}
	data, err := os.ReadFile(newest)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "tambahan.example") {
		t.Fatal("backup harus berisi isi sebelum perubahan")
	}
}

// Backup dibatasi managedBackupKeep salinan terbaru.
func TestPruneManagedBackups(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "whitelist.conf")
	writeFile(t, path, "local-zone: \"a.example\" whitelist\n")
	for i := 0; i < managedBackupKeep+4; i++ {
		writeFile(t, path+".bak-2026010"+string(rune('0'+i/10))+string(rune('0'+i%10))+"-000000", "lama\n")
	}
	pruneManagedBackups(path)
	matches, _ := filepath.Glob(path + ".bak-*")
	if len(matches) != managedBackupKeep {
		t.Fatalf("sisa backup = %d, mau %d", len(matches), managedBackupKeep)
	}
}
