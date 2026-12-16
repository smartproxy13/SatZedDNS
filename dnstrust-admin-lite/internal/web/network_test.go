package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const sampleInterfaces = `# Debian interfaces
source /etc/network/interfaces.d/*

auto lo
iface lo inet loopback

allow-hotplug ens192
iface ens192 inet static
	address 192.0.2.10/24
	gateway 192.0.2.1
	dns-nameservers 1.1.1.1 9.9.9.9
`

func TestValidateInterfacesAcceptsValid(t *testing.T) {
	cfg, err := validateInterfaces(sampleInterfaces)
	if err != nil {
		t.Fatalf("konfigurasi valid ditolak: %v", err)
	}
	if cfg.address["ens192"] != "192.0.2.10/24" {
		t.Fatalf("alamat tidak terdeteksi: %#v", cfg.address)
	}
	if len(cfg.order) != 2 {
		t.Fatalf("jumlah iface = %d, mau 2", len(cfg.order))
	}
}

func TestValidateInterfacesRejects(t *testing.T) {
	cases := map[string]string{
		"keyword asing":        "auto lo\niface lo inet loopback\nnonsense line\n",
		"opsi di luar stanza":  "address 192.0.2.1/24\n",
		"iface tanpa metode":   "iface ens192 inet\n",
		"address bukan CIDR":   "iface ens192 inet static\n\taddress 192.0.2.10\n",
		"static tanpa address": "iface ens192 inet static\n\tgateway 192.0.2.1\n",
		"gateway salah":        "iface ens192 inet static\n\taddress 192.0.2.10/24\n\tgateway bukan-ip\n",
		"dns salah":            "iface ens192 inet static\n\taddress 192.0.2.10/24\n\tdns-nameservers 1.1.1.1 nope\n",
		"tanpa iface":          "# hanya komentar\n",
		"duplikat":             "iface ens192 inet static\n\taddress 192.0.2.10/24\niface ens192 inet static\n\taddress 192.0.2.11/24\n",
		"inet6 di blok inet":   "iface ens192 inet static\n\taddress 2001:db8::1/64\n",
		"inet6 static kosong":  "iface ens192 inet6 static\n\tgateway fe80::1\n",
	}
	for name, content := range cases {
		if _, err := validateInterfaces(content); err == nil {
			t.Errorf("%s: seharusnya ditolak", name)
		}
	}
}

func newNetworkServer(t *testing.T) *Server {
	t.Helper()
	server := newLoginServer(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "interfaces")
	if err := os.WriteFile(path, []byte(sampleInterfaces), 0o644); err != nil {
		t.Fatal(err)
	}
	server.cfg.InterfacesFile = path
	server.cfg.TLSCertFile = filepath.Join(dir, "server.crt")
	server.cfg.TLSKeyFile = filepath.Join(dir, "server.key")
	return server
}

func TestNetworkSaveCreatesBackup(t *testing.T) {
	server := newNetworkServer(t)
	updated := strings.Replace(sampleInterfaces, "dns-nameservers 1.1.1.1 9.9.9.9",
		"dns-nameservers 1.1.1.1", 1)

	body, _ := json.Marshal(map[string]any{"content": updated})
	rec := httptest.NewRecorder()
	server.handleNetwork(rec, httptest.NewRequest(http.MethodPost, "/api/network", strings.NewReader(string(body))))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	onDisk, err := os.ReadFile(server.cfg.InterfacesFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(onDisk) != updated {
		t.Fatal("isi berkas tidak sesuai")
	}
	backups, _ := filepath.Glob(server.cfg.InterfacesFile + ".bak.*")
	if len(backups) != 1 {
		t.Fatalf("backup = %d, mau 1", len(backups))
	}
	info, err := os.Stat(server.cfg.InterfacesFile)
	if err != nil || info.Mode().Perm() != 0o644 {
		t.Fatalf("mode berkas harus 0644: %v %v", err, info)
	}
}

func TestNetworkSaveRejectsInvalidWithoutTouchingFile(t *testing.T) {
	server := newNetworkServer(t)
	body, _ := json.Marshal(map[string]any{"content": "iface ens192 inet static\n\taddress bukan-cidr\n"})
	rec := httptest.NewRecorder()
	server.handleNetwork(rec, httptest.NewRequest(http.MethodPost, "/api/network", strings.NewReader(string(body))))
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status %d, mau 422", rec.Code)
	}
	onDisk, _ := os.ReadFile(server.cfg.InterfacesFile)
	if string(onDisk) != sampleInterfaces {
		t.Fatal("berkas berubah padahal isi ditolak")
	}
}

func TestNetworkUnchangedIsNoop(t *testing.T) {
	server := newNetworkServer(t)
	body, _ := json.Marshal(map[string]any{"content": sampleInterfaces})
	rec := httptest.NewRecorder()
	server.handleNetwork(rec, httptest.NewRequest(http.MethodPost, "/api/network", strings.NewReader(string(body))))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "\"unchanged\":true") {
		t.Fatalf("respons: %d %s", rec.Code, rec.Body.String())
	}
	backups, _ := filepath.Glob(server.cfg.InterfacesFile + ".bak.*")
	if len(backups) != 0 {
		t.Fatalf("tidak boleh membuat backup saat isi sama: %v", backups)
	}
}

func TestNetworkRestore(t *testing.T) {
	server := newNetworkServer(t)
	// Simpan perubahan supaya ada backup berisi konfigurasi awal.
	body, _ := json.Marshal(map[string]any{"content": strings.Replace(sampleInterfaces, "1.1.1.1 9.9.9.9", "1.1.1.1", 1)})
	rec := httptest.NewRecorder()
	server.handleNetwork(rec, httptest.NewRequest(http.MethodPost, "/api/network", strings.NewReader(string(body))))
	if rec.Code != http.StatusOK {
		t.Fatalf("simpan gagal: %s", rec.Body.String())
	}
	backups, _ := filepath.Glob(server.cfg.InterfacesFile + ".bak.*")
	if len(backups) != 1 {
		t.Fatalf("backup tidak dibuat: %v", backups)
	}

	restoreBody, _ := json.Marshal(map[string]any{"name": filepath.Base(backups[0])})
	restoreRec := httptest.NewRecorder()
	server.handleNetworkRestore(restoreRec, httptest.NewRequest(http.MethodPost, "/api/network/restore", strings.NewReader(string(restoreBody))))
	if restoreRec.Code != http.StatusOK {
		t.Fatalf("restore gagal: %d %s", restoreRec.Code, restoreRec.Body.String())
	}
	onDisk, _ := os.ReadFile(server.cfg.InterfacesFile)
	if string(onDisk) != sampleInterfaces {
		t.Fatal("isi berkas tidak kembali ke versi backup")
	}
}

func TestNetworkRestoreRejectsTraversal(t *testing.T) {
	server := newNetworkServer(t)
	body, _ := json.Marshal(map[string]any{"name": "../../etc/passwd"})
	rec := httptest.NewRecorder()
	server.handleNetworkRestore(rec, httptest.NewRequest(http.MethodPost, "/api/network/restore", strings.NewReader(string(body))))
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("path traversal tidak ditolak: %d", rec.Code)
	}
}

// Restore yang dijalankan pada detik yang sama dengan backup sumbernya tidak
// boleh menimpa backup itu (nama harus unik).
func TestNetworkBackupNamesUnique(t *testing.T) {
	server := newNetworkServer(t)
	first, err := server.writeInterfaces(strings.Replace(sampleInterfaces, "1.1.1.1 9.9.9.9", "1.1.1.1", 1))
	if err != nil {
		t.Fatal(err)
	}
	second, err := server.writeInterfaces(sampleInterfaces)
	if err != nil {
		t.Fatal(err)
	}
	if first == second {
		t.Fatalf("nama backup bertabrakan: %s", first)
	}
	// Backup pertama harus tetap berisi konfigurasi awal (tidak tertimpa).
	data, err := os.ReadFile(first)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != sampleInterfaces {
		t.Fatal("isi backup pertama berubah setelah penyimpanan kedua")
	}
}

func TestPrimaryHostIPUsesGatewayInterface(t *testing.T) {
	cfg, err := validateInterfaces(sampleInterfaces)
	if err != nil {
		t.Fatal(err)
	}
	if got := primaryHostIP(cfg); got != "192.0.2.10" {
		t.Fatalf("primaryHostIP = %q, mau 192.0.2.10", got)
	}
}

// Simpan interface + sync_host harus sekaligus mengisi IP host dan membuat
// sertifikat yang memuat alamat baru.
func TestNetworkSaveSyncHost(t *testing.T) {
	server := newNetworkServer(t)
	updated := strings.Replace(sampleInterfaces, "address 192.0.2.10/24", "address 192.0.2.44/24", 1)
	body, _ := json.Marshal(map[string]any{"content": updated, "sync_host": true})
	rec := httptest.NewRecorder()
	server.handleNetwork(rec, httptest.NewRequest(http.MethodPost, "/api/network", strings.NewReader(string(body))))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	var response map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response["host_ip"] != "192.0.2.44" {
		t.Fatalf("host_ip = %v", response["host_ip"])
	}
	if server.cfg.HostIP != "192.0.2.44" {
		t.Fatalf("config host_ip = %q", server.cfg.HostIP)
	}
	sans := readCertSAN(server.cfg.TLSCertFile)
	if !strings.Contains(strings.Join(sans, ","), "192.0.2.44") {
		t.Fatalf("SAN tidak memuat IP baru: %v", sans)
	}
}

// Whitelist tidak boleh berubah karena sinkronisasi IP host.
func TestSyncHostDoesNotTouchWhitelist(t *testing.T) {
	server := newNetworkServer(t)
	dir := t.TempDir()
	whitelist := filepath.Join(dir, "whitelist.conf")
	content := "# Managed\nlocal-zone: \"bank.example\" whitelist\n"
	if err := os.WriteFile(whitelist, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	server.cfg.WhitelistConfig = whitelist
	if _, _, err := server.syncHostCertificate("192.0.2.77"); err != nil {
		t.Fatalf("syncHostCertificate: %v", err)
	}
	after, err := os.ReadFile(whitelist)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != content {
		t.Fatalf("whitelist berubah: %q", after)
	}
}
