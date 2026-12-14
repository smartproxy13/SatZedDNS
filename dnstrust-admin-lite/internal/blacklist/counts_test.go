package blacklist

import (
	"os"
	"path/filepath"
	"testing"

	"dnstrust-admin-lite/internal/config"
)

// FeedCounts harus meneruskan angka duplikat dan raw dari trust.metadata
// supaya dashboard tidak lagi selalu menampilkan 0 duplikat.
func TestFeedCountsIncludesDuplicates(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{TrustMetadataFile: filepath.Join(dir, "trust.metadata")}
	metadata := "raw_domains=10620377\n" +
		"feed_domains=10618205\n" +
		"active_domains=10618205\n" +
		"manual_domains=0\n" +
		"duplicate_domains=2172\n"
	if err := os.WriteFile(cfg.TrustMetadataFile, []byte(metadata), 0o640); err != nil {
		t.Fatal(err)
	}
	counts := New(cfg).FeedCounts()
	want := map[string]int{
		"raw": 10620377, "feed": 10618205, "active": 10618205,
		"manual": 0, "duplicates": 2172,
	}
	for key, value := range want {
		if counts[key] != value {
			t.Fatalf("counts[%q] = %d, mau %d (semua: %#v)", key, counts[key], value, counts)
		}
	}
}

func TestFeedCountsMissingMetadata(t *testing.T) {
	cfg := &config.Config{TrustMetadataFile: filepath.Join(t.TempDir(), "tidak-ada")}
	counts := New(cfg).FeedCounts()
	for key, value := range counts {
		if value != 0 {
			t.Fatalf("counts[%q] = %d, mau 0", key, value)
		}
	}
}
