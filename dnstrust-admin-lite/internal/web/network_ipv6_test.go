package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestValidateInterfacesAcceptsInetAndInet6(t *testing.T) {
	cfg, err := validateInterfaces("iface ens192 inet static\n\taddress 192.0.2.10/24\n\tgateway 192.0.2.1\n" +
		"iface ens192 inet6 static\n\taddress 2001:db8::1/64\n\tgateway fe80::1\n")
	if err != nil {
		t.Fatalf("inet + inet6 seharusnya valid: %v", err)
	}
	if cfg.address["ens192"] != "192.0.2.10/24" {
		t.Fatalf("alamat IPv4 salah: %#v", cfg.address)
	}
	stanza, ok := cfg.ipv6["ens192"]
	if !ok || stanza.method != "static" || stanza.address != "2001:db8::1/64" || stanza.gateway != "fe80::1" {
		t.Fatalf("stanza IPv6 tidak terbaca: %#v", stanza)
	}
	if len(cfg.order) != 1 {
		t.Fatalf("order = %v, mau satu nama", cfg.order)
	}
}

func TestSetIPv6StanzaAppendsAfterInetBlock(t *testing.T) {
	src := "auto lo\niface lo inet loopback\n\nallow-hotplug ens192\niface ens192 inet static\n\taddress 192.0.2.10/24\n"
	got, err := setIPv6Stanza(src, "ens192", "static", "2001:db8::10/64", "fe80::1")
	if err != nil {
		t.Fatal(err)
	}
	want := "iface ens192 inet6 static\n\taddress 2001:db8::10/64\n\tgateway fe80::1"
	if !strings.Contains(got, want) {
		t.Fatalf("stanza tidak tersisip:\n%s", got)
	}
	if strings.Count(got, "iface ens192 inet ") != 1 {
		t.Fatalf("blok IPv4 berubah/terduplikasi:\n%s", got)
	}
	if _, err := validateInterfaces(got); err != nil {
		t.Fatalf("hasil tidak valid: %v\n%s", err, got)
	}
}

func TestSetIPv6StanzaAfterIndentedComment(t *testing.T) {
	src := "allow-hotplug ens192\niface ens192 inet static\n\taddress 192.0.2.10/24\n\tgateway 192.0.2.1\n" +
		"\t# dns-* options are implemented by the resolvconf package, if installed\n\tdns-nameservers 1.1.1.1\n"
	got, err := setIPv6Stanza(src, "ens192", "auto", "", "")
	if err != nil {
		t.Fatal(err)
	}
	dns := strings.Index(got, "dns-nameservers 1.1.1.1")
	stanza := strings.Index(got, "iface ens192 inet6 auto")
	if dns == -1 || stanza == -1 {
		t.Fatalf("isi hilang:\n%s", got)
	}
	if stanza < dns {
		t.Fatalf("stanza inet6 harus setelah dns-nameservers:\n%s", got)
	}
	// dns-nameservers tetap milik blok IPv4: tidak boleh berada setelah stanza inet6.
	if strings.Index(got[stanza:], "dns-nameservers") != -1 {
		t.Fatalf("dns-nameservers ikut pindah ke blok inet6:\n%s", got)
	}
}

func TestSetIPv6StanzaReplacesExisting(t *testing.T) {
	src := "iface ens192 inet static\n\taddress 192.0.2.10/24\niface ens192 inet6 static\n\taddress 2001:db8::1/64\n"
	got, err := setIPv6Stanza(src, "ens192", "auto", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(got, "iface ens192 inet6 static") {
		t.Fatalf("stanza lama tidak diganti:\n%s", got)
	}
	if !strings.Contains(got, "iface ens192 inet6 auto") || !strings.Contains(got, "accept_ra 2") {
		t.Fatalf("stanza auto tidak tertulis:\n%s", got)
	}
	if !strings.HasPrefix(got, "auto ens192\n") {
		t.Fatalf("baris auto tidak ditambahkan:\n%s", got)
	}
}

func TestSetIPv6StanzaValidation(t *testing.T) {
	cases := []struct{ name, iface, mode, addr, gw string }{
		{"iface kosong", "", "auto", "", ""},
		{"mode asing", "ens192", "dhcp", "", ""},
		{"addr IPv4", "ens192", "static", "192.0.2.10/24", ""},
		{"addr tanpa prefix", "ens192", "static", "2001:db8::10", ""},
		{"gateway IPv4", "ens192", "static", "2001:db8::10/64", "192.0.2.1"},
	}
	for _, tc := range cases {
		if _, err := setIPv6Stanza("iface ens192 inet static\n\taddress 192.0.2.10/24\n", tc.iface, tc.mode, tc.addr, tc.gw); err == nil {
			t.Errorf("%s: seharusnya ditolak", tc.name)
		}
	}
}

func TestNetworkIPv6SaveWritesStanza(t *testing.T) {
	server := newNetworkServer(t)
	body, _ := json.Marshal(map[string]any{
		"iface": "ens192", "mode": "static", "address": "2001:db8::20/64", "gateway": "fe80::1",
	})
	rec := httptest.NewRecorder()
	server.handleNetworkIPv6(rec, httptest.NewRequest(http.MethodPost, "/api/network/ipv6", strings.NewReader(string(body))))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	onDisk, err := os.ReadFile(server.cfg.InterfacesFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(onDisk), "iface ens192 inet6 static") ||
		!strings.Contains(string(onDisk), "address 2001:db8::20/64") {
		t.Fatalf("stanza tidak tertulis:\n%s", onDisk)
	}
	if _, err := validateInterfaces(string(onDisk)); err != nil {
		t.Fatalf("berkas tersimpan tidak valid: %v", err)
	}
}
