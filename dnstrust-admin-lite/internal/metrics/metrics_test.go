package metrics

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"dnstrust-admin-lite/internal/config"
)

func TestParseStats(t *testing.T) {
	stats := parseStats("total.num.queries=100\ntotal.num.cachehits=40\ntotal.num.cachemiss=60\n")
	if stats["total.num.queries"] != 100 || stats["total.num.cachehits"] != 40 {
		t.Fatalf("stats = %#v", stats)
	}
}

// Satu counter tidak boleh di-delta dua kali dalam satu sampel: delta() memajukan
// s.prev, jadi pemanggilan kedua selalu 0. Bug ini membuat grafik
// "Recursive replies" datar di 0 padahal unbound terus menaikkan
// total.num.recursivereplies.
func TestCollectCountsRecursiveRepliesOnce(t *testing.T) {
	dir := t.TempDir()
	statsFile := filepath.Join(dir, "stats.txt")
	script := filepath.Join(dir, "unbound-control")
	if err := os.WriteFile(script, []byte("#!/bin/sh\ncat \"$ZZ_STATS_FILE\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ZZ_STATS_FILE", statsFile)
	writeStats := func(replies int) {
		data := fmt.Sprintf(`total.num.queries=1000
total.num.recursivereplies=%d
total.num.cachehits=500
total.tcpusage=7
total.query.queue_time_us.max=2500
time.up=66981
total.requestlist.current.replies=52
total.num.queries_cookie_valid=9
total.num.queries_cookie_client=4
num.answer.rcode.NOERROR=%d
num.answer.rcode.NXDOMAIN=%d
num.answer.rcode.SERVFAIL=%d
num.answer.rcode.REFUSED=%d
num.answer.secure=%d
num.answer.bogus=%d
num.query.tcp=%d
num.query.type.A=%d
num.query.type.AAAA=%d
num.query.type.HTTPS=%d
`, replies, replies*2, replies/2, replies/10, replies/20, replies, replies/25,
			replies/5, replies, replies/2, replies/4)
		if err := os.WriteFile(statsFile, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	store := &Store{
		cfg:  &config.Config{UnboundControl: script, MetricsFile: filepath.Join(dir, "metrics.json")},
		prev: map[string]float64{},
	}
	writeStats(100)
	if _, err := store.Collect(); err != nil {
		t.Fatal(err)
	}
	writeStats(175)
	sample, err := store.Collect()
	if err != nil {
		t.Fatal(err)
	}
	if sample.RecursiveReplies != 75 {
		t.Fatalf("recursive_replies = %v, mau 75 (delta antar sampel)", sample.RecursiveReplies)
	}
	if sample.RequestReplies != 75 {
		t.Fatalf("request_replies = %v, mau 75", sample.RequestReplies)
	}
	// Gauge/kunci yang diperbaiki: unbound memakai total.tcpusage (bukan
	// total.tcp.usage) dan waktu tunggu socket dalam mikrodetik.
	if sample.TCPUsage != 7 {
		t.Fatalf("tcp_usage = %v, mau 7 (total.tcpusage)", sample.TCPUsage)
	}
	if sample.QueueTimeMaxMS != 2.5 {
		t.Fatalf("queue_time_max_ms = %v, mau 2.5 (2500 us)", sample.QueueTimeMaxMS)
	}
	if sample.UptimeSeconds != 66981 {
		t.Fatalf("uptime_seconds = %v, mau 66981", sample.UptimeSeconds)
	}
	if sample.RequestRepliesNow != 52 {
		t.Fatalf("request_current_replies = %v, mau 52", sample.RequestRepliesNow)
	}
	if sample.CookieValid != 0 || sample.CookieClient != 0 {
		t.Fatalf("counter cookie harus delta (sampel pertama 0), dapat valid=%v client=%v", sample.CookieValid, sample.CookieClient)
	}
	// Extended statistics: counter rcode/qtype/DNSSEC/TCP juga delta antar sampel.
	if sample.RCNoError != 150 {
		t.Fatalf("rcode_noerror = %v, mau 150", sample.RCNoError)
	}
	if sample.RCNXDomain != 37 {
		t.Fatalf("rcode_nxdomain = %v, mau 37", sample.RCNXDomain)
	}
	if sample.DNSSECSecure != 75 {
		t.Fatalf("dnssec_secure = %v, mau 75", sample.DNSSECSecure)
	}
	if sample.QueryTCP != 15 {
		t.Fatalf("query_tcp = %v, mau 15", sample.QueryTCP)
	}
	if sample.QtypeHTTPS != 18 {
		t.Fatalf("qtype_https = %v, mau 18", sample.QtypeHTTPS)
	}
}

func TestBucketStart(t *testing.T) {
	if got := bucketStart(1796804938, 600); got%600 != 0 || got > 1796804938 {
		t.Fatalf("bucketStart = %d", got)
	}
	if got := bucketEnd(1796804938, 600); got-bucketStart(1796804938, 600) != 600 {
		t.Fatalf("bucketEnd = %d", got)
	}
}

func TestCombineSemantics(t *testing.T) {
	// Dua sampel dalam satu bucket: counter dijumlahkan, gauge dirata-rata,
	// total kumulatif memakai nilai terakhir, puncak memakai maksimum.
	first := Sample{At: 1000, QPS: 2, BlacklistHits: 3, IPRateLimited: 1, Queries: 100, CacheHits: 50, RequestMax: 10, DiskFreeBytes: 1000}
	second := Sample{At: 1030, QPS: 4, BlacklistHits: 5, IPRateLimited: 2, Queries: 200, CacheHits: 90, RequestMax: 4, DiskFreeBytes: 2000}
	out := combine(1000, []Sample{first, second})
	if out.QPS != 3 {
		t.Fatalf("QPS rata-rata = %v, mau 3", out.QPS)
	}
	if out.BlacklistHits != 8 || out.IPRateLimited != 3 {
		t.Fatalf("counter tidak dijumlahkan: %#v", out)
	}
	if out.Queries != 200 || out.CacheHits != 90 {
		t.Fatalf("total kumulatif harus nilai terakhir: %#v", out)
	}
	if out.RequestMax != 10 {
		t.Fatalf("RequestMax harus maksimum = 10, dapat %v", out.RequestMax)
	}
	if out.DiskFreeBytes != 1500 || out.At != 1000 {
		t.Fatalf("disk_free_bytes rata-rata / At bucket salah: %#v", out)
	}
}

func TestAppendBucketsMergesSameBucket(t *testing.T) {
	base := int64(1796800000)
	first := []Sample{{At: base + 5, QPS: 1}, {At: base + 15, QPS: 3}}
	second := []Sample{{At: base + 25, QPS: 5}}
	out := appendBuckets(appendBuckets(nil, first, 600), second, 600)
	if len(out) != 1 {
		t.Fatalf("harus 1 bucket, dapat %d", len(out))
	}
	if out[0].QPS != 3 {
		t.Fatalf("QPS = %v, mau 3", out[0].QPS)
	}
	if out[0].At%600 != 0 {
		t.Fatalf("At bucket tidak align: %d", out[0].At)
	}
}

func newTestStore(t *testing.T) *Store {
	t.Helper()
	dir := t.TempDir()
	return &Store{cfg: &config.Config{MetricsFile: filepath.Join(dir, "metrics.json")}, prev: map[string]float64{}}
}

func TestPersistRoundTrip(t *testing.T) {
	store := newTestStore(t)
	store.raw = []Sample{{At: 100, QPS: 1}, {At: 130, QPS: 2}}
	store.mid = []Sample{{At: 0, QPS: 3}}
	store.persist()

	reloaded := &Store{cfg: store.cfg, prev: map[string]float64{}}
	reloaded.load()
	if len(reloaded.raw) != 2 || len(reloaded.mid) != 1 {
		t.Fatalf("round trip gagal: raw=%d mid=%d", len(reloaded.raw), len(reloaded.mid))
	}
	if reloaded.latest == nil || reloaded.latest.At != 130 {
		t.Fatalf("latest tidak dipulihkan: %#v", reloaded.latest)
	}
}

func TestLoadLegacyArrayFormat(t *testing.T) {
	store := newTestStore(t)
	legacy, _ := json.Marshal([]Sample{{At: 10, QPS: 5}})
	if err := os.WriteFile(store.cfg.MetricsFile, legacy, 0o640); err != nil {
		t.Fatal(err)
	}
	reloaded := &Store{cfg: store.cfg, prev: map[string]float64{}}
	reloaded.load()
	if len(reloaded.raw) != 1 || reloaded.raw[0].QPS != 5 {
		t.Fatalf("format lama tidak terbaca: %#v", reloaded.raw)
	}
}

func TestRollupMovesOldSamples(t *testing.T) {
	store := newTestStore(t)
	now := time.Now().Unix()
	// Satu sampel tua (> 48 jam) dan satu sampel baru.
	store.raw = []Sample{{At: now - 49*3600, QPS: 2}, {At: now, QPS: 4}}
	store.rollup(now)
	if len(store.raw) != 1 || store.raw[0].At != now {
		t.Fatalf("raw harus menyisakan sampel baru: %#v", store.raw)
	}
	if len(store.mid) != 1 {
		t.Fatalf("sampel tua harus masuk mid: %#v", store.mid)
	}
}

func TestPointsRanges(t *testing.T) {
	store := newTestStore(t)
	now := time.Now().Unix()
	// Sampel 30 detik selama 2 jam = 240 titik.
	for i := 240; i >= 0; i-- {
		store.raw = append(store.raw, Sample{At: now - int64(i)*30, QPS: 1})
	}
	hour, err := store.Points("hour")
	if err != nil {
		t.Fatal(err)
	}
	if len(hour) < 100 || len(hour) > 130 {
		t.Fatalf("range hour harus ~120 titik, dapat %d", len(hour))
	}
	day, err := store.Points("day")
	if err != nil {
		t.Fatal(err)
	}
	if len(day) > 30 {
		t.Fatalf("range day harus teragregasi 5 menit (<=30 titik), dapat %d", len(day))
	}
	week, err := store.Points("week")
	if err != nil {
		t.Fatal(err)
	}
	if len(week) == 0 || len(week) > 40 {
		t.Fatalf("range week harus teragregasi (<=40 titik), dapat %d", len(week))
	}
	for i := 1; i < len(day); i++ {
		if day[i].At <= day[i-1].At {
			t.Fatalf("titik harus urut menaik di indeks %d", i)
		}
	}
	if _, err := store.Points("bogus"); err == nil {
		t.Fatal("range tidak dikenal harus error")
	}
}

func TestPointsIncludesRolledUpHistory(t *testing.T) {
	store := newTestStore(t)
	now := time.Now().Unix()
	// Riwayat 20 hari yang sudah di-rollup ke mid (bucket 10 menit).
	for i := 20 * 24 * 6; i > 0; i-- {
		store.mid = append(store.mid, Sample{At: now - int64(i)*600, QPS: 1})
	}
	store.coarse = append(store.coarse, Sample{At: now - 200*24*3600, QPS: 1})
	month, err := store.Points("month")
	if err != nil {
		t.Fatal(err)
	}
	if len(month) < 100 {
		t.Fatalf("range month harus memuat riwayat mid, dapat %d titik", len(month))
	}
	year, err := store.Points("year")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, point := range year {
		if point.At <= now-190*24*3600 {
			found = true
		}
	}
	if !found {
		t.Fatal("range year harus memuat riwayat coarse")
	}
}

// Reset menghapus riwayat panjang tapi mempertahankan sampel terakhir supaya
// KPI tidak kosong, dan file metrics.json ikut dipangkas.
func TestResetClearsHistoryKeepsLatest(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{MetricsFile: filepath.Join(dir, "metrics.json")}
	store := NewStore(cfg, nil)
	base := time.Now().Unix() - 600
	for i := 0; i < 5; i++ {
		store.raw = append(store.raw, Sample{At: base + int64(i*30), Queries: float64(i)})
		store.mid = append(store.mid, Sample{At: base + int64(i*30)})
		store.coarse = append(store.coarse, Sample{At: base + int64(i*30)})
	}
	last := store.raw[len(store.raw)-1]
	store.latest = &last
	store.prev["total.num.queries"] = 100

	store.Reset()

	if len(store.raw) != 1 || store.raw[0].At != last.At {
		t.Fatalf("raw setelah reset = %d sampel (harus 1 = sampel terakhir)", len(store.raw))
	}
	if len(store.mid) != 0 || len(store.coarse) != 0 {
		t.Fatalf("mid/coarse harus kosong, dapat %d/%d", len(store.mid), len(store.coarse))
	}
	if store.prev["total.num.queries"] != 100 {
		t.Fatal("counter kumulatif tidak boleh dihapus (delta sampel berikutnya jadi salah)")
	}
	data, err := os.ReadFile(cfg.MetricsFile)
	if err != nil {
		t.Fatalf("metrics.json tidak ditulis: %v", err)
	}
	var snap snapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		t.Fatal(err)
	}
	if len(snap.Raw) != 1 || len(snap.Mid) != 0 || len(snap.Coarse) != 0 {
		t.Fatalf("isi file setelah reset = raw:%d mid:%d coarse:%d", len(snap.Raw), len(snap.Mid), len(snap.Coarse))
	}
}
