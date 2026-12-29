package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// Nama interface dengan karakter shell atau path harus ditolak: nilainya
// masuk ke /etc/network/interfaces dan argumen perintah `ip`.
func TestSetIPv4StanzaRejectsUnsafeIface(t *testing.T) {
	for _, iface := range []string{"eth0;id", "eth0|sh", "$(reboot)", "../etc", "eth 0", "nama-interface-panjang-sekali"} {
		if _, err := setIPv4Stanza("", iface, "dhcp", "", "", ""); err == nil {
			t.Fatalf("iface %q seharusnya ditolak", iface)
		}
	}
	if _, err := setIPv4Stanza("", "eth0.100", "dhcp", "", "", ""); err != nil {
		t.Fatalf("iface normal ditolak: %v", err)
	}
}

func TestSetIPv4StanzaReplacesBlock(t *testing.T) {
	src := "allow-hotplug ens192\niface ens192 inet static\n\taddress 192.0.2.10/24\n\tgateway 192.0.2.1\n" +
		"\t# komentar lama\n\tdns-nameservers 1.1.1.1\n"
	got, err := setIPv4Stanza(src, "ens192", "static", "198.51.100.10/24", "198.51.100.1", "1.0.0.1 9.9.9.9")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(got, "iface ens192 inet ") != 1 {
		t.Fatalf("blok IPv4 terduplikasi:\n%s", got)
	}
	if !strings.Contains(got, "address 198.51.100.10/24") ||
		!strings.Contains(got, "gateway 198.51.100.1") ||
		!strings.Contains(got, "dns-nameservers 1.0.0.1 9.9.9.9") {
		t.Fatalf("isi baru tidak tertulis:\n%s", got)
	}
	if strings.Contains(got, "192.0.2.10/24") {
		t.Fatalf("alamat lama masih ada:\n%s", got)
	}
	if _, err := validateInterfaces(got); err != nil {
		t.Fatalf("hasil tidak valid: %v\n%s", err, got)
	}
}

func TestSetIPv4StanzaDHCP(t *testing.T) {
	got, err := setIPv4Stanza("iface ens192 inet static\n\taddress 192.0.2.10/24\n", "ens192", "dhcp", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "iface ens192 inet dhcp") || strings.Contains(got, "address ") {
		t.Fatalf("stanza dhcp salah:\n%s", got)
	}
	if _, err := validateInterfaces(got); err != nil {
		t.Fatalf("hasil tidak valid: %v", err)
	}
}

func TestSetIPv4StanzaValidation(t *testing.T) {
	cases := []struct{ name, iface, mode, addr, gw, dns string }{
		{"iface kosong", "", "static", "192.0.2.10/24", "", ""},
		{"mode asing", "ens192", "auto", "", "", ""},
		{"addr IPv6", "ens192", "static", "2001:db8::1/64", "", ""},
		{"addr tanpa prefix", "ens192", "static", "192.0.2.10", "", ""},
		{"gateway IPv6", "ens192", "static", "192.0.2.10/24", "fe80::1", ""},
		{"dns salah", "ens192", "static", "192.0.2.10/24", "", "bukan-ip"},
	}
	for _, tc := range cases {
		if _, err := setIPv4Stanza("iface ens192 inet static\n\taddress 192.0.2.10/24\n", tc.iface, tc.mode, tc.addr, tc.gw, tc.dns); err == nil {
			t.Errorf("%s: seharusnya ditolak", tc.name)
		}
	}
}

func TestNetworkIPv4SaveWritesStanza(t *testing.T) {
	server := newNetworkServer(t)
	body, _ := json.Marshal(map[string]any{
		"iface": "ens192", "mode": "static", "address": "192.0.2.99/24",
		"gateway": "192.0.2.1", "dns": "1.1.1.1",
	})
	rec := httptest.NewRecorder()
	server.handleNetworkIPv4(rec, httptest.NewRequest(http.MethodPost, "/api/network/ipv4", strings.NewReader(string(body))))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	onDisk, err := os.ReadFile(server.cfg.InterfacesFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(onDisk), "address 192.0.2.99/24") {
		t.Fatalf("alamat baru tidak tertulis:\n%s", onDisk)
	}
	if !strings.Contains(string(onDisk), "iface lo inet loopback") {
		t.Fatalf("blok lain hilang:\n%s", onDisk)
	}
}
