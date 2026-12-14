package metrics

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"dnstrust-admin-lite/internal/blacklist"
	"dnstrust-admin-lite/internal/config"
)

type Sample struct {
	At                 int64   `json:"at"`
	QPS                float64 `json:"qps"`
	CacheHitPct        float64 `json:"cache_hit_pct"`
	CacheMissRate      float64 `json:"cache_miss_rate"`
	BlacklistHits      float64 `json:"blacklist_hits"`
	Expired            float64 `json:"expired"`
	Timeouts           float64 `json:"timeouts"`
	DiscardTimeout     float64 `json:"discard_timeout"`
	RequestCurrent     float64 `json:"request_current"`
	RequestUser        float64 `json:"request_user"`
	RequestReplies     float64 `json:"request_replies"`
	RequestRepliesNow  float64 `json:"request_current_replies"`
	CookieValid        float64 `json:"cookie_valid"`
	CookieClient       float64 `json:"cookie_client"`
	UptimeSeconds      float64 `json:"uptime_seconds"`
	RequestExceeded    float64 `json:"request_exceeded"`
	RequestOverwritten float64 `json:"request_overwritten"`
	RequestAvg         float64 `json:"request_avg"`
	RecursionMS        float64 `json:"recursion_ms"`
	RecursionMedianMS  float64 `json:"recursion_median_ms"`
	QueueTimeMaxMS     float64 `json:"queue_time_max_ms"`
	RecursiveReplies   float64 `json:"recursive_replies"`
	IPRateLimited      float64 `json:"ip_rate_limited"`
	// DomainRateLimited = delta num.query.ratelimited (rate limit per nama domain).
	DomainRateLimited float64 `json:"domain_rate_limited"`
	CookieInvalid     float64 `json:"cookie_invalid"`
	ReplyaddrLimit    float64 `json:"replyaddr_limit"`
	WaitLimit         float64 `json:"wait_limit"`
	DNSErrorReports   float64 `json:"dns_error_reports"`
	// Statistik lanjutan (butuh extended-statistics: yes di unbound.conf). Semua
	// counter, jadi dihitung sebagai delta per sampel.
	RCNoError     float64 `json:"rcode_noerror"`
	RCNXDomain    float64 `json:"rcode_nxdomain"`
	RCServfail    float64 `json:"rcode_servfail"`
	RCRefused     float64 `json:"rcode_refused"`
	DNSSECSecure  float64 `json:"dnssec_secure"`
	DNSSECBogus   float64 `json:"dnssec_bogus"`
	QueryTCP      float64 `json:"query_tcp"`
	QtypeA        float64 `json:"qtype_a"`
	QtypeAAAA     float64 `json:"qtype_aaaa"`
	QtypeHTTPS    float64 `json:"qtype_https"`
	MemoryUsedPct float64 `json:"memory_used_pct"`
	Load1         float64 `json:"load1"`
	DiskFreeBytes uint64  `json:"disk_free_bytes"`
	Queries       float64 `json:"queries"`
	CacheHits     float64 `json:"cache_hits"`
	CacheMisses   float64 `json:"cache_misses"`
	Blacklist     float64 `json:"blacklist"`
	Prefetch      float64 `json:"prefetch"`
	RequestMax    float64 `json:"request_max"`
	TCPUsage      float64 `json:"tcp_usage"`
	// Samples menyimpan jumlah sampel mentah di dalam bucket hasil agregasi.
	// Dipakai untuk rata-rata berbobot saat bucket digabung lagi.
	Samples int `json:"samples,omitempty"`
}

// Resolusi penyimpanan berjenjang: sampel mentah 30 detik disimpan 48 jam,
// lalu di-rollup ke bucket 10 menit (30 hari) dan 1 jam (1 tahun). Tanpa
// rollup, tombol 30D/1Y hanya menampilkan ~7 hari terakhir karena batas
// jumlah titik.
const (
	rawHoldSeconds      = int64(48 * 3600)
	rawCap              = 6000
	midBucketSeconds    = int64(600)
	midHoldSeconds      = int64(30 * 24 * 3600)
	midCap              = 4500
	coarseBucketSeconds = int64(3600)
	coarseHoldSeconds   = int64(366 * 24 * 3600)
	coarseCap           = 8900
)

type Store struct {
	mu  sync.Mutex
	cfg *config.Config
	// sampleHook dipanggil setiap sampel selesai dikumpulkan (dipakai dashboard
	// untuk mencatat event rate limit ke Activity log). Hook TIDAK boleh
	// memanggil method Store lain: Collect masih memegang mu saat memanggilnya.
	sampleHook func(Sample)
	blacklist  *blacklist.Manager
	raw        []Sample
	mid        []Sample
	coarse     []Sample
	prev       map[string]float64
	prevAt     int64
	latest     *Sample
}

// snapshot adalah format file metrics.json. Versi lama menyimpan array
// Sample langsung; load() tetap menerimanya sebagai raw.
type snapshot struct {
	Raw    []Sample `json:"raw"`
	Mid    []Sample `json:"mid"`
	Coarse []Sample `json:"coarse"`
}

func NewStore(cfg *config.Config, bl *blacklist.Manager) *Store {
	s := &Store{cfg: cfg, blacklist: bl, prev: map[string]float64{}}
	s.load()
	return s
}

func (s *Store) load() {
	data, err := os.ReadFile(s.cfg.MetricsFile)
	if err != nil {
		return
	}
	var snap snapshot
	if err := json.Unmarshal(data, &snap); err == nil && (len(snap.Raw)+len(snap.Mid)+len(snap.Coarse) > 0) {
		s.raw, s.mid, s.coarse = snap.Raw, snap.Mid, snap.Coarse
	} else {
		var legacy []Sample
		if err := json.Unmarshal(data, &legacy); err == nil {
			s.raw = legacy
		}
	}
	if len(s.raw) > 0 {
		last := s.raw[len(s.raw)-1]
		s.latest = &last
	} else if len(s.mid) > 0 {
		last := s.mid[len(s.mid)-1]
		s.latest = &last
	}
}

func (s *Store) persist() {
	// Slice nil akan menjadi null di JSON; pakai array kosong supaya format
	// file stabil dan mudah dibaca tooling.
	if s.raw == nil {
		s.raw = []Sample{}
	}
	if s.mid == nil {
		s.mid = []Sample{}
	}
	if s.coarse == nil {
		s.coarse = []Sample{}
	}
	data, err := json.Marshal(snapshot{Raw: s.raw, Mid: s.mid, Coarse: s.coarse})
	if err != nil {
		return
	}
	_ = os.MkdirAll(filepath.Dir(s.cfg.MetricsFile), 0o750)
	tmp := s.cfg.MetricsFile + ".tmp"
	if err := os.WriteFile(tmp, data, 0o640); err == nil {
		_ = os.Rename(tmp, s.cfg.MetricsFile)
	}
}

// Reset menghapus riwayat sampel (grafik) tetapi mempertahankan sampel terakhir
// supaya KPI di dashboard tidak kosong sampai siklus collect berikutnya.
// Penghitung kumulatif (s.prev) sengaja tidak dihapus agar delta sampel
// berikutnya tetap benar.
func (s *Store) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	var keep []Sample
	if s.latest != nil {
		keep = []Sample{*s.latest}
	}
	s.raw = keep
	s.mid = []Sample{}
	s.coarse = []Sample{}
	s.persist()
}

func parseStats(output string) map[string]float64 {
	out := map[string]float64{}
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		idx := strings.IndexByte(line, '=')
		if idx <= 0 {
			continue
		}
		value, err := strconv.ParseFloat(strings.TrimSpace(line[idx+1:]), 64)
		if err == nil {
			out[line[:idx]] = value
		}
	}
	return out
}

func memInfo() (total, available float64) {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, 0
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		value, _ := strconv.ParseFloat(fields[1], 64)
		switch fields[0] {
		case "MemTotal:":
			total = value * 1024
		case "MemAvailable:":
			available = value * 1024
		}
	}
	return total, available
}

func loadAverage() float64 {
	data, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(data))
	if len(fields) == 0 {
		return 0
	}
	value, _ := strconv.ParseFloat(fields[0], 64)
	return value
}

func diskFree() uint64 {
	var stat syscall.Statfs_t
	if err := syscall.Statfs("/", &stat); err != nil {
		return 0
	}
	return stat.Bavail * uint64(stat.Bsize)
}

func (s *Store) Collect() (Sample, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	out, err := exec.Command(s.cfg.UnboundControl, "stats_noreset").Output()
	if err != nil {
		return Sample{}, err
	}
	stats := parseStats(string(out))
	now := time.Now().Unix()
	delta := func(key string) float64 {
		value := stats[key]
		previous := s.prev[key]
		s.prev[key] = value
		if s.prevAt == 0 || value < previous {
			return 0
		}
		return value - previous
	}
	seconds := float64(0)
	if s.prevAt > 0 && now > s.prevAt {
		seconds = float64(now - s.prevAt)
	}
	perSecond := func(key string) float64 {
		value := delta(key)
		if seconds <= 0 {
			return 0
		}
		return value / seconds
	}
	// delta() memajukan s.prev, jadi satu counter HANYA boleh di-delta sekali per
	// pengambilan sampel. Dulu total.num.recursivereplies di-delta dua kali
	// (RequestReplies & RecursiveReplies) sehingga panggilan kedua selalu
	// menghasilkan 0 dan grafik "Recursive replies" tampak kosong.
	recursiveReplies := delta("total.num.recursivereplies")
	// delta() hanya boleh sekali per counter per sampel; dipakai di Sample di bawah.
	domainRateLimited := delta("num.query.ratelimited")

	sample := Sample{
		At:                now,
		QPS:               perSecond("total.num.queries"),
		CacheMissRate:     perSecond("total.num.cachemiss"),
		BlacklistHits:     delta("total.num.blacklist"),
		Expired:           delta("total.num.expired"),
		Timeouts:          delta("total.num.queries_timed_out"),
		DiscardTimeout:    delta("total.num.queries_discard_timeout"),
		RequestCurrent:    stats["total.requestlist.current.all"],
		RequestUser:       stats["total.requestlist.current.user"],
		RequestReplies:    recursiveReplies,
		RequestRepliesNow: stats["total.requestlist.current.replies"],
		// total.num.queries_cookie_{valid,client} adalah counter; delta supaya
		// sebanding dengan cookie_invalid yang juga delta per sampel.
		CookieValid:        delta("total.num.queries_cookie_valid"),
		CookieClient:       delta("total.num.queries_cookie_client"),
		UptimeSeconds:      stats["time.up"],
		RequestExceeded:    stats["total.requestlist.exceeded"],
		RequestOverwritten: stats["total.requestlist.overwritten"],
		RequestAvg:         stats["total.requestlist.avg"],
		RecursionMS:        stats["total.recursion.time.avg"] * 1000,
		RecursionMedianMS:  stats["total.recursion.time.median"] * 1000,
		// total.query.queue_time_us.max = waktu tunggu maksimum di socket buffer
		// (mikrodetik), hanya terisi bila sock-queue-timeout di-set. Dulu field ini
		// diisi total.requestlist.max (jumlah query), sehingga grafik "Queue max ms"
		// menampilkan satuan yang salah.
		QueueTimeMaxMS:   stats["total.query.queue_time_us.max"] / 1000,
		RecursiveReplies: recursiveReplies,
		// Counter proteksi harus delta per sampel, bukan nilai kumulatif:
		// kalau tidak, grafik hanya naik dan reset counter terlihat seperti drop.
		IPRateLimited:     delta("total.num.queries_ip_ratelimited"),
		DomainRateLimited: domainRateLimited,
		CookieInvalid:     delta("total.num.queries_cookie_invalid"),
		ReplyaddrLimit:    delta("total.num.queries_replyaddr_limit"),
		WaitLimit:         delta("total.num.queries_wait_limit"),
		DNSErrorReports:   delta("total.num.dns_error_reports"),
		// Extended statistics: key hanya ada bila unbound.conf memuat
		// extended-statistics: yes. PENTING: key ini TIDAK berprefix `total.`
		// (verifikasi unbound 1.25.1: `num.answer.rcode.NOERROR`, bukan
		// `total.num.answer.rcode.NOERROR`); yang berprefix hanya counter klasik.
		RCNoError:     delta("num.answer.rcode.NOERROR"),
		RCNXDomain:    delta("num.answer.rcode.NXDOMAIN"),
		RCServfail:    delta("num.answer.rcode.SERVFAIL"),
		RCRefused:     delta("num.answer.rcode.REFUSED"),
		DNSSECSecure:  delta("num.answer.secure"),
		DNSSECBogus:   delta("num.answer.bogus"),
		QueryTCP:      delta("num.query.tcp"),
		QtypeA:        delta("num.query.type.A"),
		QtypeAAAA:     delta("num.query.type.AAAA"),
		QtypeHTTPS:    delta("num.query.type.HTTPS"),
		Load1:         loadAverage(),
		DiskFreeBytes: diskFree(),
		Queries:       stats["total.num.queries"],
		CacheHits:     stats["total.num.cachehits"],
		CacheMisses:   stats["total.num.cachemiss"],
		Blacklist:     stats["total.num.blacklist"],
		Prefetch:      stats["total.num.prefetch"],
		RequestMax:    stats["total.requestlist.max"],
		// Nama key di unbound-control adalah total.tcpusage (bukan total.tcp.usage);
		// key lama tidak ada sehingga tcp_usage selalu 0.
		TCPUsage: stats["total.tcpusage"],
	}
	if sample.Queries > 0 {
		sample.CacheHitPct = sample.CacheHits / sample.Queries * 100
	}
	total, available := memInfo()
	if total > 0 {
		sample.MemoryUsedPct = (total - available) / total * 100
	}
	s.prevAt = now

	if len(s.raw) > 0 {
		last := s.raw[len(s.raw)-1]
		if now-last.At < 30 {
			s.raw[len(s.raw)-1] = sample
		} else {
			s.raw = append(s.raw, sample)
		}
	} else {
		s.raw = append(s.raw, sample)
	}
	s.rollup(now)
	if len(s.raw) > rawCap {
		s.raw = s.raw[len(s.raw)-rawCap:]
	}
	s.latest = &sample
	s.persist()
	if s.sampleHook != nil {
		s.sampleHook(sample)
	}
	return sample, nil
}

// rollup memindahkan sampel mentah yang sudah lewat masa simpan ke bucket
// 10 menit, lalu bucket 10 menit yang sudah lewat ke bucket 1 jam.
func (s *Store) rollup(now int64) {
	cutRaw := now - rawHoldSeconds
	var keepRaw, oldRaw []Sample
	for _, point := range s.raw {
		if bucketEnd(point.At, midBucketSeconds) <= cutRaw {
			oldRaw = append(oldRaw, point)
			continue
		}
		keepRaw = append(keepRaw, point)
	}
	if len(oldRaw) > 0 {
		s.raw = keepRaw
		s.mid = appendBuckets(s.mid, oldRaw, midBucketSeconds)
	}
	cutMid := now - midHoldSeconds
	var keepMid, oldMid []Sample
	for _, point := range s.mid {
		if bucketEnd(point.At, coarseBucketSeconds) <= cutMid {
			oldMid = append(oldMid, point)
			continue
		}
		keepMid = append(keepMid, point)
	}
	if len(oldMid) > 0 {
		s.mid = keepMid
		s.coarse = appendBuckets(s.coarse, oldMid, coarseBucketSeconds)
	}
	if len(s.mid) > midCap {
		s.mid = s.mid[len(s.mid)-midCap:]
	}
	if len(s.coarse) > coarseCap {
		s.coarse = s.coarse[len(s.coarse)-coarseCap:]
	}
}

func bucketStart(at, size int64) int64 { return at - ((at%size)+size)%size }
func bucketEnd(at, size int64) int64   { return bucketStart(at, size) + size }

// appendBuckets menggabungkan sampel ke bucket yang sudah ada (bila At sama)
// atau menambahkan bucket baru, lalu mengurutkan menaik.
func appendBuckets(dst, samples []Sample, size int64) []Sample {
	grouped := map[int64][]Sample{}
	order := []int64{}
	for _, sample := range samples {
		start := bucketStart(sample.At, size)
		if _, ok := grouped[start]; !ok {
			order = append(order, start)
		}
		grouped[start] = append(grouped[start], sample)
	}
	for _, start := range order {
		merged := combine(start, grouped[start])
		replaced := false
		for i := range dst {
			if dst[i].At == start {
				dst[i] = combine(start, []Sample{dst[i], merged})
				replaced = true
				break
			}
		}
		if !replaced {
			dst = append(dst, merged)
		}
	}
	sort.Slice(dst, func(i, j int) bool { return dst[i].At < dst[j].At })
	return dst
}

// combine merata-ratakan field gauge, menjumlahkan field counter, memakai
// nilai terakhir untuk total kumulatif, dan maksimum untuk nilai puncak.
// Bobot rata-rata diambil dari Sample.Samples supaya penggabungan bucket yang
// sudah teragregasi tetap benar.
func combine(at int64, samples []Sample) Sample {
	if len(samples) == 0 {
		return Sample{At: at}
	}
	out := samples[0]
	out.At = at
	if out.Samples <= 0 {
		out.Samples = 1
	}
	for _, sample := range samples[1:] {
		out = mergeTwo(out, sample)
	}
	return out
}

func mergeTwo(prev, next Sample) Sample {
	weight := float64(prev.Samples)
	if weight <= 0 {
		weight = 1
	}
	nextWeight := float64(next.Samples)
	if nextWeight <= 0 {
		nextWeight = 1
	}
	total := weight + nextWeight
	mean := func(a, b float64) float64 { return (a*weight + b*nextWeight) / total }
	sum := func(a, b float64) float64 { return a + b }
	maxv := func(a, b float64) float64 {
		if a > b {
			return a
		}
		return b
	}
	return Sample{
		At:                 prev.At,
		QPS:                mean(prev.QPS, next.QPS),
		CacheHitPct:        mean(prev.CacheHitPct, next.CacheHitPct),
		CacheMissRate:      mean(prev.CacheMissRate, next.CacheMissRate),
		BlacklistHits:      sum(prev.BlacklistHits, next.BlacklistHits),
		Expired:            sum(prev.Expired, next.Expired),
		Timeouts:           sum(prev.Timeouts, next.Timeouts),
		DiscardTimeout:     sum(prev.DiscardTimeout, next.DiscardTimeout),
		RequestCurrent:     mean(prev.RequestCurrent, next.RequestCurrent),
		RequestUser:        mean(prev.RequestUser, next.RequestUser),
		RequestReplies:     sum(prev.RequestReplies, next.RequestReplies),
		RequestRepliesNow:  mean(prev.RequestRepliesNow, next.RequestRepliesNow),
		CookieValid:        sum(prev.CookieValid, next.CookieValid),
		CookieClient:       sum(prev.CookieClient, next.CookieClient),
		UptimeSeconds:      next.UptimeSeconds,
		RequestExceeded:    mean(prev.RequestExceeded, next.RequestExceeded),
		RequestOverwritten: mean(prev.RequestOverwritten, next.RequestOverwritten),
		RequestAvg:         mean(prev.RequestAvg, next.RequestAvg),
		RecursionMS:        mean(prev.RecursionMS, next.RecursionMS),
		RecursionMedianMS:  mean(prev.RecursionMedianMS, next.RecursionMedianMS),
		QueueTimeMaxMS:     maxv(prev.QueueTimeMaxMS, next.QueueTimeMaxMS),
		RecursiveReplies:   sum(prev.RecursiveReplies, next.RecursiveReplies),
		IPRateLimited:      sum(prev.IPRateLimited, next.IPRateLimited),
		CookieInvalid:      sum(prev.CookieInvalid, next.CookieInvalid),
		ReplyaddrLimit:     sum(prev.ReplyaddrLimit, next.ReplyaddrLimit),
		WaitLimit:          sum(prev.WaitLimit, next.WaitLimit),
		DNSErrorReports:    sum(prev.DNSErrorReports, next.DNSErrorReports),
		RCNoError:          sum(prev.RCNoError, next.RCNoError),
		RCNXDomain:         sum(prev.RCNXDomain, next.RCNXDomain),
		RCServfail:         sum(prev.RCServfail, next.RCServfail),
		RCRefused:          sum(prev.RCRefused, next.RCRefused),
		DNSSECSecure:       sum(prev.DNSSECSecure, next.DNSSECSecure),
		DNSSECBogus:        sum(prev.DNSSECBogus, next.DNSSECBogus),
		QueryTCP:           sum(prev.QueryTCP, next.QueryTCP),
		QtypeA:             sum(prev.QtypeA, next.QtypeA),
		QtypeAAAA:          sum(prev.QtypeAAAA, next.QtypeAAAA),
		QtypeHTTPS:         sum(prev.QtypeHTTPS, next.QtypeHTTPS),
		MemoryUsedPct:      mean(prev.MemoryUsedPct, next.MemoryUsedPct),
		Load1:              mean(prev.Load1, next.Load1),
		DiskFreeBytes:      uint64(mean(float64(prev.DiskFreeBytes), float64(next.DiskFreeBytes))),
		Queries:            next.Queries,
		CacheHits:          next.CacheHits,
		CacheMisses:        next.CacheMisses,
		Blacklist:          next.Blacklist,
		Prefetch:           next.Prefetch,
		RequestMax:         maxv(prev.RequestMax, next.RequestMax),
		TCPUsage:           mean(prev.TCPUsage, next.TCPUsage),
		Samples:            int(total),
	}
}

// Points mengembalikan deret untuk rentang yang diminta. Bucket dipilih per
// rentang supaya jumlah titik tetap wajar dan sumbu X menampilkan periode
// yang benar-benar diminta (bukan cuma ~7 hari terakhir).
func (s *Store) Points(rangeName string) ([]Sample, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().Unix()
	var (
		window int64
		bucket int64
		source []Sample
	)
	switch rangeName {
	case "hour":
		window, bucket, source = 3600, 0, s.raw
	case "day":
		window, bucket, source = 86400, 300, s.raw
	case "week":
		window, bucket, source = 7*86400, 1800, mergeSources(s.raw, s.mid)
	case "month":
		window, bucket, source = 30*86400, 7200, mergeSources(s.raw, s.mid)
	case "year":
		window, bucket, source = 365*86400, 86400, mergeSources(s.raw, s.mid, s.coarse)
	case "all":
		window, bucket, source = 0, 86400, mergeSources(s.raw, s.mid, s.coarse)
	default:
		return nil, fmt.Errorf("range harus hour, day, week, month, year, atau all")
	}
	filtered := make([]Sample, 0, len(source))
	for _, point := range source {
		if window == 0 || now-point.At <= window {
			filtered = append(filtered, point)
		}
	}
	if bucket > 0 && len(filtered) > 0 {
		filtered = appendBuckets(nil, filtered, bucket)
	}
	sort.Slice(filtered, func(i, j int) bool { return filtered[i].At < filtered[j].At })
	return filtered, nil
}

func mergeSources(lists ...[]Sample) []Sample {
	total := 0
	for _, list := range lists {
		total += len(list)
	}
	out := make([]Sample, 0, total)
	for _, list := range lists {
		out = append(out, list...)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].At < out[j].At })
	return out
}

type Latest struct {
	At                 int64   `json:"at"`
	UnboundUp          bool    `json:"unbound_up"`
	UpdateAge          int64   `json:"update_age"`
	Version            string  `json:"version"`
	Queries            float64 `json:"queries"`
	CacheHits          float64 `json:"cache_hits"`
	CacheMisses        float64 `json:"cache_misses"`
	Blacklist          float64 `json:"blacklist"`
	Timeouts           float64 `json:"timeouts"`
	DiscardTimeout     float64 `json:"discard_timeout"`
	Prefetch           float64 `json:"prefetch"`
	Expired            float64 `json:"expired"`
	RequestCurrent     float64 `json:"request_current"`
	RequestMax         float64 `json:"request_max"`
	RequestRepliesNow  float64 `json:"request_current_replies"`
	CookieValid        float64 `json:"cookie_valid"`
	CookieClient       float64 `json:"cookie_client"`
	UptimeSeconds      float64 `json:"uptime_seconds"`
	RequestExceeded    float64 `json:"request_exceeded"`
	RequestOverwritten float64 `json:"request_overwritten"`
	RequestAvg         float64 `json:"request_avg"`
	RecursionAvgMS     float64 `json:"recursion_avg_ms"`
	RecursionMedianMS  float64 `json:"recursion_median_ms"`
	RecursiveReplies   float64 `json:"recursive_replies"`
	QueueTimeMaxMS     float64 `json:"queue_time_max_ms"`
	TCPUsage           float64 `json:"tcp_usage"`
	IPRateLimited      float64 `json:"ip_rate_limited"`
	CookieInvalid      float64 `json:"cookie_invalid"`
	ReplyaddrLimit     float64 `json:"replyaddr_limit"`
	WaitLimit          float64 `json:"wait_limit"`
	DNSErrorReports    float64 `json:"dns_error_reports"`
	RCNoError          float64 `json:"rcode_noerror"`
	RCNXDomain         float64 `json:"rcode_nxdomain"`
	RCServfail         float64 `json:"rcode_servfail"`
	RCRefused          float64 `json:"rcode_refused"`
	DNSSECSecure       float64 `json:"dnssec_secure"`
	DNSSECBogus        float64 `json:"dnssec_bogus"`
	QueryTCP           float64 `json:"query_tcp"`
	QtypeA             float64 `json:"qtype_a"`
	QtypeAAAA          float64 `json:"qtype_aaaa"`
	QtypeHTTPS         float64 `json:"qtype_https"`
	MemoryUsedPct      float64 `json:"memory_used_pct"`
	Load1              float64 `json:"load1"`
	DiskFreeBytes      uint64  `json:"disk_free_bytes"`
	ActiveDomains      int     `json:"active_domains"`
}

type Status struct {
	Version string `json:"version"`
	Latest  Latest `json:"latest"`
}

func (s *Store) Status() Status {
	s.mu.Lock()
	sample := s.latest
	s.mu.Unlock()
	_ = sample
	if sample == nil {
		collected, err := s.Collect()
		if err == nil {
			sample = &collected
		}
	}
	latest := Latest{Version: s.cfg.Version, ActiveDomains: s.blacklist.Count(), UpdateAge: s.blacklist.UpdateAgeSeconds(), UnboundUp: sample != nil}
	if sample != nil {
		latest.At = sample.At
		latest.Queries = sample.Queries
		latest.CacheHits = sample.CacheHits
		latest.CacheMisses = sample.CacheMisses
		latest.Blacklist = sample.Blacklist
		latest.Timeouts = sample.Timeouts
		latest.DiscardTimeout = sample.DiscardTimeout
		latest.Prefetch = sample.Prefetch
		latest.Expired = sample.Expired
		latest.RequestCurrent = sample.RequestCurrent
		latest.RequestMax = sample.RequestMax
		latest.RequestRepliesNow = sample.RequestRepliesNow
		latest.CookieValid = sample.CookieValid
		latest.CookieClient = sample.CookieClient
		latest.UptimeSeconds = sample.UptimeSeconds
		latest.RequestExceeded = sample.RequestExceeded
		latest.RequestOverwritten = sample.RequestOverwritten
		latest.RequestAvg = sample.RequestAvg
		latest.RecursionAvgMS = sample.RecursionMS
		latest.RecursionMedianMS = sample.RecursionMedianMS
		latest.RecursiveReplies = sample.RecursiveReplies
		latest.QueueTimeMaxMS = sample.QueueTimeMaxMS
		latest.TCPUsage = sample.TCPUsage
		latest.IPRateLimited = sample.IPRateLimited
		latest.CookieInvalid = sample.CookieInvalid
		latest.ReplyaddrLimit = sample.ReplyaddrLimit
		latest.WaitLimit = sample.WaitLimit
		latest.DNSErrorReports = sample.DNSErrorReports
		latest.RCNoError = sample.RCNoError
		latest.RCNXDomain = sample.RCNXDomain
		latest.RCServfail = sample.RCServfail
		latest.RCRefused = sample.RCRefused
		latest.DNSSECSecure = sample.DNSSECSecure
		latest.DNSSECBogus = sample.DNSSECBogus
		latest.QueryTCP = sample.QueryTCP
		latest.QtypeA = sample.QtypeA
		latest.QtypeAAAA = sample.QtypeAAAA
		latest.QtypeHTTPS = sample.QtypeHTTPS
		latest.MemoryUsedPct = sample.MemoryUsedPct
		latest.Load1 = sample.Load1
		latest.DiskFreeBytes = sample.DiskFreeBytes
	}
	return Status{Version: s.cfg.Version, Latest: latest}
}

// SetOnSample memasang hook yang dipanggil setiap sampel selesai dikumpulkan.
// Pasang SEBELUM Start supaya sampel pertama ikut terpantau.
func (s *Store) SetOnSample(hook func(Sample)) { s.sampleHook = hook }

func (s *Store) Start(interval time.Duration) {
	go func() {
		_, _ = s.Collect()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for range ticker.C {
			_, _ = s.Collect()
		}
	}()
}
