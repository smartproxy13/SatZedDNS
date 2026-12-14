package web

import "testing"

const soaFixture = `; <<>> DiG 9.18 <<>> +time=3 +tries=1 @139.255.196.202 trustpositifkominfo SOA
;; global options: +cmd
;; Got answer:
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 23261
;; flags: qr aa; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 0

;; QUESTION SECTION:
;trustpositifkominfo.		IN	SOA

;; ANSWER SECTION:
trustpositifkominfo.	3600	IN	SOA	ns1.kominfo.go.id. hostmaster.kominfo.go.id. 26121104 3600 600 604800 300

;; Query time: 12 msec
;; SERVER: 139.255.196.202#53(139.255.196.202) (UDP)
`

func TestParseSOA(t *testing.T) {
	serial, rtt := parseSOA(soaFixture)
	if serial != "26121104" {
		t.Fatalf("serial = %q", serial)
	}
	if rtt != 12 {
		t.Fatalf("rtt = %d", rtt)
	}
}

func TestParseSOAEmpty(t *testing.T) {
	serial, rtt := parseSOA(";; connection timed out; no servers could be reached\n")
	if serial != "" || rtt != 0 {
		t.Fatalf("harus kosong, dapat %q/%d", serial, rtt)
	}
}

func TestClassifyIXFR(t *testing.T) {
	cases := map[string]struct {
		output string
		mode   string
	}{
		"delta": {
			output: `trustpositifkominfo.	3600	IN	SOA	ns1. host. 26121104 3600 600 604800 300
trustpositifkominfo.	3600	IN	IXFR	26121103
bad.example.	300	IN	IXFR	300
bad.example.	300	IN	A	1.2.3.4
`,
			mode: "delta",
		},
		"fallback axfr": {
			output: `trustpositifkominfo.	3600	IN	SOA	ns1. host. 26121104 3600 600 604800 300
trustpositifkominfo.	3600	IN	NS	ns1.kominfo.go.id.
bad.example.	300	IN	A	1.2.3.4
`,
			mode: "full",
		},
		"tanpa perubahan": {
			output: `trustpositifkominfo.	3600	IN	SOA	ns1. host. 26121104 3600 600 604800 300
`,
			mode: "delta-nochange",
		},
		"ditolak": {
			output: ";; Transfer failed.\n",
			mode:   "refused",
		},
	}
	for name, item := range cases {
		mode, _ := classifyIXFR(item.output)
		if mode != item.mode {
			t.Errorf("%s: mode %q, mau %q", name, mode, item.mode)
		}
	}
}

func TestClassifyIXFRCountsRecords(t *testing.T) {
	output := `trustpositifkominfo.	3600	IN	SOA	ns1. host. 26121104 3600 600 604800 300
trustpositifkominfo.	3600	IN	IXFR	26121103
bad.example.	300	IN	IXFR	300
bad.example.	300	IN	A	1.2.3.4
other.example.	300	IN	A	5.6.7.8
`
	_, records := classifyIXFR(output)
	if records != 5 {
		t.Fatalf("records = %d, mau 5", records)
	}
}

func TestSerialGreater(t *testing.T) {
	if !serialGreater("26121104", "26121103") {
		t.Fatal("serial lebih baru tidak terdeteksi")
	}
	if serialGreater("26121103", "26121104") {
		t.Fatal("serial lebih lama dianggap lebih baru")
	}
	if serialGreater("", "26121104") {
		t.Fatal("serial kosong tidak boleh dianggap lebih besar")
	}
	if !serialGreater("26121104", "bukan-angka") {
		t.Fatal("pembanding angka vs bukan-angka salah")
	}
}

func TestIsProbeMaster(t *testing.T) {
	for _, valid := range []string{"139.255.196.202", "bdns.example.go.id"} {
		if !isProbeMaster(valid) {
			t.Errorf("%q seharusnya valid", valid)
		}
	}
	for _, invalid := range []string{"", "1.2.3.4;reboot", "$(id)", "a b"} {
		if isProbeMaster(invalid) {
			t.Errorf("%q seharusnya ditolak", invalid)
		}
	}
}
