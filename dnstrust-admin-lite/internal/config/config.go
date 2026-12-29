package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// Config mengikuti file /etc/dnstrust-admin/config.json yang sudah dipakai
// dashboard lama. Field baru diberi default supaya upgrade tidak butuh edit manual.
type Config struct {
	Listen       string `json:"listen"`
	DataDir      string `json:"data_dir"`
	PasswordHash string `json:"password_hash"`
	SessionKey   string `json:"session_key"`
	TLSCertFile  string `json:"tls_cert_file"`
	TLSKeyFile   string `json:"tls_key_file"`
	// HostIP adalah IP publik server yang diharapkan. Dipakai untuk SAN
	// sertifikat dashboard setelah migrasi IP; kosong = deteksi otomatis.
	HostIP  string `json:"host_ip"`
	Version string `json:"version"`

	UnboundControl     string `json:"unbound_control"`
	UnboundCheckconf   string `json:"unbound_checkconf"`
	UnboundConfig      string `json:"unbound_config"`
	UnboundService     string `json:"unbound_service"`
	BlockConfig        string `json:"block_config"`
	HostsConfig        string `json:"hosts_config"`
	WhitelistConfig    string `json:"whitelist_config"`
	ACLConfig          string `json:"acl_config"`
	SafesearchConfig   string `json:"safesearch_config"`
	SafesearchSource   string `json:"safesearch_source"`
	SafesearchZonefile string `json:"safesearch_zonefile"`
	ModuleConfig       string `json:"module_config"`
	ModuleConfigECS    string `json:"module_config_ecs"`
	// RateLimitConfig = berkas ratelimit.conf yang dikelola dashboard
	// (ip-ratelimit/ratelimit). Di-include dari dalam blok server:.
	RateLimitConfig     string `json:"rate_limit_config"`
	ForwarderConfig     string `json:"forwarder_config"`
	AliasResolverList   string `json:"alias_resolver_list"`
	AliasResolverHelper string `json:"alias_resolver_helper"`

	UpdaterService     string `json:"updater_service"`
	UpdaterTimer       string `json:"updater_timer"`
	UpdaterOverride    string `json:"updater_override"`
	ManualUnit         string `json:"manual_unit"`
	TrustCountFile     string `json:"trust_count_file"`
	TrustMetadataFile  string `json:"trust_metadata_file"`
	TrustLastcheckFile string `json:"trust_lastcheck_file"`
	TrustFeedFile      string `json:"trust_feed_file"`
	ManualFile         string `json:"manual_file"`
	ManualStatus       string `json:"manual_status"`
	ManualPending      string `json:"manual_pending"`
	SourcesDir         string `json:"sources_dir"`
	// Sinkronisasi Komdigi via AXFR: daftar master yang bisa diubah dari
	// dashboard, plus berkas status yang ditulis dnstrust-komdigi-sync.
	KomdigiMastersFile   string `json:"komdigi_masters_file"`
	KomdigiMetaFile      string `json:"komdigi_meta_file"`
	KomdigiMastersStatus string `json:"komdigi_masters_status"`
	KomdigiAppliedAtFile string `json:"komdigi_applied_at_file"`
	KomdigiSyncService   string `json:"komdigi_sync_service"`
	// KomdigiFullService: unit oneshot AXFR penuh (timer harian + tombol dashboard).
	KomdigiFullService string `json:"komdigi_full_service"`
	NormalTestDomain   string `json:"normal_test_domain"`

	MetricsFile string `json:"metrics_file"`
	ActionsFile string `json:"actions_file"`

	// Konfigurasi jaringan host (ifupdown) dan firewall (nftables). Diedit dari dashboard.
	InterfacesFile       string `json:"interfaces_file"`
	NetworkingService    string `json:"networking_service"`
	NftablesConfig       string `json:"nftables_config"`
	NftablesSettingsFile string `json:"nftables_settings_file"`

	// Integrasi RTBH NMS (blackhole prefix via BGP). Dashboard hanya meneruskan
	// request ke API v1 RTBH; token dibaca dari EnvironmentFile systemd.
	RTBHEnabled   bool   `json:"rtbh_enabled"`
	RTBHAPIURL    string `json:"rtbh_api_url"`
	RTBHTokenFile string `json:"rtbh_token_file"`
}

func defaults(c *Config) {
	set := func(v *string, d string) {
		if *v == "" {
			*v = d
		}
	}
	set(&c.Listen, "0.0.0.0:9080")
	set(&c.DataDir, "/var/lib/dnstrust-admin-lite")
	set(&c.Version, "0.12.0-lite")
	set(&c.UnboundControl, "/usr/local/sbin/unbound-control")
	set(&c.UnboundCheckconf, "/usr/local/sbin/unbound-checkconf")
	set(&c.UnboundConfig, "/etc/unbound/unbound.conf")
	set(&c.UnboundService, "dnstrust-unbound.service")
	set(&c.BlockConfig, "/etc/unbound/lamanlabuh.conf")
	set(&c.HostsConfig, "/etc/unbound/hosts.conf")
	set(&c.WhitelistConfig, "/etc/unbound/whitelist.conf")
	set(&c.ACLConfig, "/etc/unbound/acl.conf")
	set(&c.SafesearchConfig, "/etc/unbound/safesearch.conf")
	set(&c.SafesearchSource, "/var/lib/dnstrust-admin/rpz.safesearch.source")
	set(&c.SafesearchZonefile, "/etc/unbound/rpz.safesearch")
	set(&c.ModuleConfig, "/etc/unbound/module-config.conf")
	set(&c.ModuleConfigECS, "/etc/unbound/module-config-ecs.conf")
	set(&c.RateLimitConfig, "/etc/unbound/ratelimit.conf")
	set(&c.ForwarderConfig, "/etc/unbound/forwarder.conf")
	set(&c.AliasResolverList, "/etc/unbound/alias-resolver.ips")
	set(&c.AliasResolverHelper, "/usr/local/libexec/dnstrust-alias-resolver")
	set(&c.UpdaterService, "unbound-blacklist-update.service")
	set(&c.UpdaterTimer, "unbound-blacklist-update.timer")
	set(&c.UpdaterOverride, "/etc/systemd/system/unbound-blacklist-update.timer.d/dashboard.conf")
	set(&c.ManualUnit, "unbound-blacklist-manual.service")
	set(&c.TrustCountFile, "/var/lib/dnstrust/trust.count")
	set(&c.TrustMetadataFile, "/var/lib/dnstrust/trust.metadata")
	set(&c.TrustLastcheckFile, "/var/lib/dnstrust/trust.lastcheck")
	set(&c.TrustFeedFile, "/var/lib/dnstrust/trust.feed")
	set(&c.ManualFile, "/var/lib/dnstrust/manual-blacklist.tsv")
	set(&c.ManualStatus, "/var/lib/dnstrust/manual-blacklist.status")
	set(&c.ManualPending, "/var/lib/dnstrust/.manual.pending")
	set(&c.SourcesDir, "/etc/unbound/blacklist-sources.d")
	set(&c.KomdigiMastersFile, "/etc/unbound/komdigi-masters.conf")
	set(&c.KomdigiMetaFile, "/var/lib/dnstrust/sources/komdigi.meta")
	set(&c.KomdigiMastersStatus, "/var/lib/dnstrust/sources/komdigi.masters")
	set(&c.KomdigiAppliedAtFile, "/var/lib/dnstrust/sources/komdigi.applied_at")
	set(&c.KomdigiSyncService, "dnstrust-komdigi-sync.service")
	set(&c.KomdigiFullService, "dnstrust-komdigi-full.service")
	set(&c.NormalTestDomain, "example.com")
	set(&c.MetricsFile, "/var/lib/dnstrust-admin-lite/metrics.json")
	set(&c.ActionsFile, "/var/lib/dnstrust-admin-lite/actions.json")
	set(&c.InterfacesFile, "/etc/network/interfaces")
	set(&c.NetworkingService, "networking.service")
	set(&c.NftablesConfig, "/etc/nftables.conf")
	set(&c.NftablesSettingsFile, "/var/lib/dnstrust-admin-lite/nftables.json")
	set(&c.RTBHAPIURL, "http://127.0.0.1:5000")
	set(&c.RTBHTokenFile, "/etc/default/rtbh-app")
}

func Load(path string) (*Config, error) {
	cfg := &Config{}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("baca config: %w", err)
	}
	if err := json.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	defaults(cfg)
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func (c *Config) Validate() error {
	if c.Listen == "" {
		return errors.New("listen wajib diisi")
	}
	if c.PasswordHash == "" {
		return errors.New("password_hash belum diisi (jalankan installer)")
	}
	if c.SessionKey == "" {
		return errors.New("session_key belum diisi (jalankan installer)")
	}
	return nil
}

func (c *Config) Save(path string) error {
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
