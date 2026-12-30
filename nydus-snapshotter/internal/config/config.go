/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

// Package config defines the snapshotter configuration, its defaults and
// validation, decoded strictly from YAML with the snake_case keys of the
// nydus daemon config.
package config

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"time"

	"github.com/alecthomas/units"
	"github.com/containerd/log"
	"github.com/sirupsen/logrus"
	"gopkg.in/yaml.v3"
	"k8s.io/apimachinery/pkg/labels"
)

// systemdSlicePattern matches valid systemd slice unit names.
var systemdSlicePattern = regexp.MustCompile(`^[A-Za-z0-9:_.\\]+(-[A-Za-z0-9:_.\\]+)*\.slice$`)

// Config is the snapshotter config.
type Config struct {
	// path is the file the config was loaded from, which Reload reads again.
	path string

	// RootDir is the directory of persistent data: snapshots, the cache and
	// daemon directories.
	RootDir string `yaml:"root_dir"`

	// RuntimeDir is the directory of transient data on tmpfs: daemon API
	// sockets and rendered configs, named as nydus-config names its own.
	RuntimeDir string `yaml:"runtime_dir"`

	// WatchInterval is how often the snapshotter and the installer poll the
	// config file for changes.
	WatchInterval time.Duration `yaml:"watch_interval"`

	// GRPC is the gRPC server config.
	GRPC GRPCConfig `yaml:"grpc"`

	// Log is the logging config.
	Log LogConfig `yaml:"log"`

	// Metrics is the metrics server config.
	Metrics MetricsConfig `yaml:"metrics"`

	// Containerd is the config of the containerd the snapshotter serves.
	Containerd ContainerdConfig `yaml:"containerd"`

	// Registry is the registry host config.
	Registry RegistryConfig `yaml:"registry"`

	// Keychain is the registry credential config.
	Keychain KeychainConfig `yaml:"keychain"`

	// Cgroup is the daemon resource config.
	Cgroup CgroupConfig `yaml:"cgroup"`

	// GC is the blob cache GC config.
	GC GCConfig `yaml:"gc"`

	// Preheat is the image preheat config.
	Preheat PreheatConfig `yaml:"preheat"`

	// Installer is the installer config, which the snapshotter ignores.
	Installer InstallerConfig `yaml:"installer"`

	// Nydusd is the daemon config.
	Nydusd NydusdConfig `yaml:"nydusd"`
}

// GRPCConfig is the gRPC server config, a section of its own as in
// containerd's and BuildKit's configs.
type GRPCConfig struct {
	// Addr is the unix socket path containerd connects to.
	Addr string `yaml:"addr"`
}

// LogConfig is the logging config.
type LogConfig struct {
	// Level is the log level, one logrus parses: trace, debug, info, warn or
	// error.
	Level string `yaml:"level"`
}

// MetricsConfig is the metrics server config.
type MetricsConfig struct {
	// Addr is the listen address of /metrics, empty to disable.
	Addr string `yaml:"addr"`
}

// ContainerdConfig is the config of the containerd the snapshotter serves.
type ContainerdConfig struct {
	// Addr is the socket of containerd. A preheat asks it for the layers of
	// an image, and the installer whether it loaded the snapshotter.
	Addr string `yaml:"addr"`
}

// RegistryConfig is the registry host config.
type RegistryConfig struct {
	// ConfigPath is the certs.d directory holding <host>/hosts.toml.
	ConfigPath string `yaml:"config_path"`
}

// KeychainConfig is the registry credential config.
type KeychainConfig struct {
	// DockerConfig is the docker config.json source, always on.
	DockerConfig KeychainDockerConfig `yaml:"docker_config"`

	// KubeSecret is the Kubernetes secret source, optional.
	KubeSecret KeychainKubeSecretConfig `yaml:"kube_secret"`
}

// KeychainDockerConfig is the docker config.json source config.
type KeychainDockerConfig struct {
	// Path is the config.json path, empty for kubelet's search order.
	Path string `yaml:"path"`
}

// KeychainKubeSecretConfig is the Kubernetes secret source config.
type KeychainKubeSecretConfig struct {
	// Enable turns on the secret informer.
	Enable bool `yaml:"enable"`

	// Kubeconfig is the kubeconfig path.
	Kubeconfig string `yaml:"kubeconfig"`

	// LabelSelector narrows the watched secrets.
	LabelSelector string `yaml:"label_selector"`
}

// CgroupConfig is the daemon cgroup manager and resource config.
type CgroupConfig struct {
	// Manager selects who creates cgroups and runs daemons: "systemd" or
	// "cgroupfs".
	Manager string `yaml:"manager"`

	// Parent is the parent cgroup daemons run under: a systemd slice name
	// ending in ".slice" with systemd, or an absolute cgroup v2 path below
	// /sys/fs/cgroup with cgroupfs.
	Parent string `yaml:"parent"`

	// MemoryMax is the total memory.max of all daemons, 0 for no limit.
	MemoryMax units.Base2Bytes `yaml:"memory_max"`

	// MemoryHigh is the total memory.high of all daemons, 0 for no limit.
	MemoryHigh units.Base2Bytes `yaml:"memory_high"`

	// CPUs is the total CPU limit of all daemons in cores, 0 for no limit.
	// systemd enforces CPUQuota on a 10ms (0.01 CPU) granularity; smaller
	// non-zero values round down to 0 (unlimited).
	CPUs float64 `yaml:"cpus"`

	// Daemon is the per-daemon budget.
	Daemon CgroupDaemonConfig `yaml:"daemon"`
}

// CgroupDaemonConfig is the per-daemon resource config.
type CgroupDaemonConfig struct {
	// MemoryHigh is the per-daemon memory.high, 0 for no limit.
	MemoryHigh units.Base2Bytes `yaml:"memory_high"`

	// CPUs is the per-daemon CPU limit in cores, 0 for no limit.
	// systemd enforces CPUQuota on a 10ms (0.01 CPU) granularity; smaller
	// non-zero values round down to 0 (unlimited).
	CPUs float64 `yaml:"cpus"`
}

// GCConfig is the blob cache GC config.
type GCConfig struct {
	// Interval is the GC interval.
	Interval time.Duration `yaml:"interval"`

	// Policy is the eviction policy.
	Policy GCPolicyConfig `yaml:"policy"`
}

// GCPolicyConfig is the blob cache eviction policy.
type GCPolicyConfig struct {
	// BlobTTL evicts blobs unused for longer.
	BlobTTL time.Duration `yaml:"blob_ttl"`

	// DiskThreshold is the capacity the percentages apply to, 0 for the
	// whole filesystem.
	DiskThreshold units.Base2Bytes `yaml:"disk_threshold"`

	// DiskHighThresholdPercent starts disk usage eviction.
	DiskHighThresholdPercent int `yaml:"disk_high_threshold_percent"`

	// DiskLowThresholdPercent stops disk usage eviction.
	DiskLowThresholdPercent int `yaml:"disk_low_threshold_percent"`
}

// PreheatConfig is the image preheat config. A preheat downloads every blob
// of an image containerd has pulled, refer to the Preheat section of
// docs/design/snapshotter.md.
type PreheatConfig struct {
	// MaxConcurrentImages is the maximum number of images preheated at once;
	// further requests fail with ResourceExhausted.
	MaxConcurrentImages int `yaml:"max_concurrent_images"`
}

// InstallerConfig is the config of the installer, the DaemonSet Pod that
// installs the snapshotter onto the host, read once when it starts. It holds
// what every node shares.
type InstallerConfig struct {
	// ServiceAccountPath is where the Pod mounts its service account token
	// and CA.
	ServiceAccountPath string `yaml:"service_account_path"`

	// SyncInterval is how often the token is copied to the host and the node
	// label is checked.
	SyncInterval time.Duration `yaml:"sync_interval"`

	// Registries is the registries config of the installer.
	Registries InstallerRegistriesConfig `yaml:"registries"`

	// NodeLabel is the node label config.
	NodeLabel InstallerNodeLabelConfig `yaml:"node_label"`
}

// InstallerRegistriesConfig is the registries config of the installer.
type InstallerRegistriesConfig struct {
	// Enable installs the certs.d of the ConfigMap to the host, where
	// registry.config_path reads it. Without it the host keeps its own.
	Enable bool `yaml:"enable"`
}

// InstallerNodeLabelConfig is the node label config of the installer.
type InstallerNodeLabelConfig struct {
	// Enable labels the node while its Pods can use the snapshotter. The
	// node is the one NODE_NAME names.
	Enable bool `yaml:"enable"`
}

// NydusdConfig is the daemon config.
type NydusdConfig struct {
	// Driver is the mount driver: fuse, fileio or fanotify.
	Driver string `yaml:"driver"`

	// ErofsMountOptions is the extra EROFS mount option list forwarded to the
	// fileio and fanotify drivers, e.g. `inode_share,domain_id=example`. It is
	// ignored by the fuse driver, which mounts through FUSE.
	ErofsMountOptions string `yaml:"erofs_mount_options"`

	// Binary is the nydus binary; symlinks are resolved when a daemon starts
	// so an upgrade never changes a running unit.
	Binary string `yaml:"binary"`

	// Log is the logging config of a daemon.
	Log NydusdLogConfig `yaml:"log"`

	// MountTimeout bounds a daemon start and a mount wait.
	MountTimeout time.Duration `yaml:"mount_timeout"`

	// WatchdogTimeout is how long the snapshotter waits without WATCHDOG=1
	// from a daemon before stopping it.
	WatchdogTimeout time.Duration `yaml:"watchdog_timeout"`

	// Config is the template every daemon config is rendered from.
	Config NydusConfig `yaml:"config"`
}

// NydusdLogConfig is the logging config of a daemon, laid out as the
// snapshotter's own log section. A daemon logs to files under its directory.
type NydusdLogConfig struct {
	// Level is the log level of a daemon: trace, debug, info, warn or
	// error.
	Level string `yaml:"level"`
}

// New returns a config holding the defaults.
func New() *Config {
	return &Config{
		RootDir:       DefaultRootDir,
		RuntimeDir:    DefaultRuntimeDir,
		WatchInterval: DefaultWatchInterval,
		GRPC: GRPCConfig{
			Addr: DefaultGRPCAddr,
		},
		Log: LogConfig{
			Level: DefaultLogLevel,
		},
		Metrics: MetricsConfig{
			Addr: DefaultMetricsAddr,
		},
		Containerd: ContainerdConfig{
			Addr: DefaultContainerdAddr,
		},
		Registry: RegistryConfig{
			ConfigPath: DefaultRegistryConfigPath,
		},
		Keychain: KeychainConfig{
			KubeSecret: KeychainKubeSecretConfig{
				Kubeconfig: DefaultAuthKubeconfig,
			},
		},
		Cgroup: CgroupConfig{
			Manager:    DefaultCgroupManager,
			Parent:     DefaultCgroupParent,
			MemoryMax:  DefaultCgroupMemoryMax,
			MemoryHigh: DefaultCgroupMemoryHigh,
			CPUs:       DefaultCgroupCPUs,
			Daemon: CgroupDaemonConfig{
				MemoryHigh: DefaultCgroupDaemonMemoryHigh,
				CPUs:       DefaultCgroupDaemonCPUs,
			},
		},
		GC: GCConfig{
			Interval: DefaultGCInterval,
			Policy: GCPolicyConfig{
				BlobTTL:                  DefaultGCBlobTTL,
				DiskHighThresholdPercent: DefaultGCDiskHighThresholdPercent,
				DiskLowThresholdPercent:  DefaultGCDiskLowThresholdPercent,
			},
		},
		Preheat: PreheatConfig{
			MaxConcurrentImages: DefaultPreheatMaxConcurrentImages,
		},
		Installer: InstallerConfig{
			ServiceAccountPath: DefaultInstallerServiceAccountPath,
			SyncInterval:       DefaultInstallerSyncInterval,
		},
		Nydusd: NydusdConfig{
			Driver: DriverFUSE,
			Binary: DefaultNydusdBinary,
			Log: NydusdLogConfig{
				Level: DefaultNydusdLogLevel,
			},
			MountTimeout:    DefaultNydusdMountTimeout,
			WatchdogTimeout: DefaultNydusdWatchdogTimeout,
			Config: NydusConfig{
				RuntimeDir: DefaultNydusdRuntimeDir,
				Backend: NydusBackendConfig{
					Config: NydusRegistryConfig{
						HTTP: NydusHTTPConfig{
							RequestTimeout:     DefaultNydusdHTTPRequestTimeout,
							RequestReadTimeout: DefaultNydusdHTTPRequestReadTimeout,
							MaxRetries:         DefaultNydusdHTTPMaxRetries,
						},
						Dragonfly: NydusDragonflyConfig{
							RequestTimeout:     DefaultNydusdDragonflyRequestTimeout,
							RequestReadTimeout: DefaultNydusdDragonflyRequestReadTimeout,
							MaxRetries:         DefaultNydusdDragonflyMaxRetries,
						},
						Fallback: NydusFallbackConfig{
							RequestTimeout:     DefaultNydusdFallbackRequestTimeout,
							RequestReadTimeout: DefaultNydusdFallbackRequestReadTimeout,
							MaxRetries:         DefaultNydusdFallbackMaxRetries,
							RateLimit:          DefaultNydusdFallbackRateLimit,
						},
					},
				},
				Storage: NydusStorageConfig{
					FetchSize: DefaultNydusdStorageFetchSize,
				},
				Prefetch: NydusPrefetchConfig{
					ConcurrentBlobCount:    DefaultNydusdPrefetchConcurrentBlobCount,
					ConcurrentRequestCount: DefaultNydusdPrefetchConcurrentRequestCount,
					RequestTimeout:         DefaultNydusdPrefetchRequestTimeout,
					RetryInterval:          DefaultNydusdPrefetchRetryInterval,
					Delay:                  DefaultNydusdPrefetchDelay,
					Scope:                  DefaultNydusdPrefetchScope,
				},
			},
		},
	}
}

// Parse decodes a YAML config strictly over the defaults and validates the
// result into c. An empty document sets c to the defaults, and a config that
// fails leaves c as it was.
func (c *Config) Parse(data []byte) error {
	cfg := New()
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(cfg); err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("decode config: %w", err)
	}

	// The keys of a second document would be dropped without a word.
	if err := decoder.Decode(&yaml.Node{}); !errors.Is(err, io.EOF) {
		return errors.New("decode config: more than one YAML document")
	}

	if err := cfg.Validate(); err != nil {
		return err
	}

	*c = *cfg
	return nil
}

// Validate validates the config.
func (c *Config) Validate() error {
	if !filepath.IsAbs(c.RootDir) {
		return fmt.Errorf("root_dir must be an absolute path, got %q", c.RootDir)
	}

	if !filepath.IsAbs(c.RuntimeDir) {
		return fmt.Errorf("runtime_dir must be an absolute path, got %q", c.RuntimeDir)
	}

	if c.WatchInterval <= 0 {
		return errors.New("watch_interval must be positive")
	}

	if !filepath.IsAbs(c.GRPC.Addr) {
		return fmt.Errorf("grpc.addr must be an absolute path, got %q", c.GRPC.Addr)
	}

	if _, err := logrus.ParseLevel(c.Log.Level); err != nil {
		return fmt.Errorf("invalid log.level: %w", err)
	}

	if c.Metrics.Addr != "" {
		if _, _, err := net.SplitHostPort(c.Metrics.Addr); err != nil {
			return fmt.Errorf("invalid metrics.addr: %w", err)
		}
	}

	if !filepath.IsAbs(c.Containerd.Addr) {
		return fmt.Errorf("containerd.addr must be an absolute path, got %q", c.Containerd.Addr)
	}

	if c.Registry.ConfigPath != "" && !filepath.IsAbs(c.Registry.ConfigPath) {
		return fmt.Errorf("registry.config_path must be an absolute path, got %q", c.Registry.ConfigPath)
	}

	if c.Keychain.DockerConfig.Path != "" && !filepath.IsAbs(c.Keychain.DockerConfig.Path) {
		return fmt.Errorf("keychain.docker_config.path must be an absolute path, got %q", c.Keychain.DockerConfig.Path)
	}

	if !filepath.IsAbs(c.Keychain.KubeSecret.Kubeconfig) {
		return fmt.Errorf("keychain.kube_secret.kubeconfig must be an absolute path, got %q", c.Keychain.KubeSecret.Kubeconfig)
	}

	if _, err := labels.Parse(c.Keychain.KubeSecret.LabelSelector); err != nil {
		return fmt.Errorf("invalid keychain.kube_secret.label_selector: %w", err)
	}

	switch c.Cgroup.Manager {
	case CgroupManagerSystemd:
		if len(c.Cgroup.Parent) > 255 || !systemdSlicePattern.MatchString(c.Cgroup.Parent) {
			return fmt.Errorf("invalid cgroup.parent %q, want a systemd slice name ending in .slice", c.Cgroup.Parent)
		}
	case CgroupManagerCgroupfs:
		if len(c.Cgroup.Parent) > 255 || !filepath.IsAbs(c.Cgroup.Parent) || c.Cgroup.Parent == "/" || c.Cgroup.Parent != filepath.Clean(c.Cgroup.Parent) {
			return fmt.Errorf("invalid cgroup.parent %q, want a clean absolute cgroup path other than /", c.Cgroup.Parent)
		}
	default:
		return fmt.Errorf("unsupported cgroup.manager %q, want %s or %s", c.Cgroup.Manager, CgroupManagerSystemd, CgroupManagerCgroupfs)
	}

	if c.Cgroup.MemoryMax < 0 {
		return errors.New("cgroup.memory_max must not be negative")
	}

	if c.Cgroup.MemoryHigh < 0 {
		return errors.New("cgroup.memory_high must not be negative")
	}

	if math.IsNaN(c.Cgroup.CPUs) || c.Cgroup.CPUs < 0 {
		return errors.New("cgroup.cpus must not be negative")
	}

	if math.IsInf(c.Cgroup.CPUs, 0) || c.Cgroup.CPUs*1_000_000 >= math.MaxUint64 {
		return errors.New("cgroup.cpus is out of range")
	}

	if c.Cgroup.Daemon.MemoryHigh < 0 {
		return errors.New("cgroup.daemon.memory_high must not be negative")
	}

	if math.IsNaN(c.Cgroup.Daemon.CPUs) || c.Cgroup.Daemon.CPUs < 0 {
		return errors.New("cgroup.daemon.cpus must not be negative")
	}

	if math.IsInf(c.Cgroup.Daemon.CPUs, 0) || c.Cgroup.Daemon.CPUs*1_000_000 >= math.MaxUint64 {
		return errors.New("cgroup.daemon.cpus is out of range")
	}

	if c.GC.Interval <= 0 {
		return errors.New("gc.interval must be positive")
	}

	if c.GC.Policy.BlobTTL <= 0 {
		return errors.New("gc.policy.blob_ttl must be positive")
	}

	if c.GC.Policy.DiskThreshold < 0 {
		return errors.New("gc.policy.disk_threshold must not be negative")
	}

	if c.GC.Policy.DiskHighThresholdPercent < 1 || c.GC.Policy.DiskHighThresholdPercent > 99 {
		return errors.New("gc.policy.disk_high_threshold_percent must be within [1, 99]")
	}

	if c.GC.Policy.DiskLowThresholdPercent < 1 || c.GC.Policy.DiskLowThresholdPercent >= c.GC.Policy.DiskHighThresholdPercent {
		return errors.New("gc.policy.disk_low_threshold_percent must be at least 1 and below gc.policy.disk_high_threshold_percent")
	}

	if c.Preheat.MaxConcurrentImages <= 0 {
		return errors.New("preheat.max_concurrent_images must be positive")
	}

	if !filepath.IsAbs(c.Installer.ServiceAccountPath) {
		return fmt.Errorf("installer.service_account_path must be an absolute path, got %q", c.Installer.ServiceAccountPath)
	}

	if c.Installer.SyncInterval <= 0 {
		return errors.New("installer.sync_interval must be positive")
	}

	if c.Installer.Registries.Enable && c.Registry.ConfigPath == "" {
		return errors.New("registry.config_path must not be empty with installer.registries.enable, which installs certs.d there")
	}

	switch c.Nydusd.Driver {
	case DriverFUSE, DriverFileio, DriverFanotify:
	default:
		return fmt.Errorf("unsupported nydusd.driver %q", c.Nydusd.Driver)
	}

	if err := validateEROFSMountOptions(c.Nydusd.ErofsMountOptions); err != nil {
		return err
	}

	if !filepath.IsAbs(c.Nydusd.Binary) {
		return fmt.Errorf("nydusd.binary must be an absolute path, got %q", c.Nydusd.Binary)
	}

	if c.Nydusd.MountTimeout <= 0 {
		return errors.New("nydusd.mount_timeout must be positive")
	}

	if c.Nydusd.WatchdogTimeout <= 0 {
		return errors.New("nydusd.watchdog_timeout must be positive")
	}

	return c.Nydusd.Config.validate()
}

// Load reads the config at path into c: the file decoded strictly over the
// defaults and validated. A file that does not load leaves c as it was.
func (c *Config) Load(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read config: %w", err)
	}

	if err := c.Parse(data); err != nil {
		return fmt.Errorf("load config %s: %w", path, err)
	}

	c.path = path

	return nil
}

// NeedsRestart reports whether replacing c with next changes any setting that
// applies only on a restart: anything outside the hot-reloaded cgroup and
// nydusd.config keys and the installer section.
func (c *Config) NeedsRestart(next *Config) bool {
	_, _, restartOnly := c.reload(*next)
	return restartOnly
}

// reload merges next's hot-reloadable settings onto c and reports whether the
// merged config differs from c and whether next changes any restart-only key.
//
//	cgroup, nydusd.config                       ─▶ from next
//	cgroup.manager, cgroup.parent,
//	nydusd.config.runtime_dir,
//	nydusd.config.storage.dir                   ─▶ c's, the running daemons live there
//	installer                                   ─▶ c's, the snapshotter ignores it
//	any other key                               ─▶ c's until the next restart
func (c *Config) reload(next Config) (*Config, bool, bool) {
	next.path = c.path
	next.Installer = c.Installer

	reloaded := *c
	reloaded.Cgroup = next.Cgroup
	reloaded.Cgroup.Manager = c.Cgroup.Manager
	reloaded.Cgroup.Parent = c.Cgroup.Parent
	reloaded.Nydusd.Config = next.Nydusd.Config
	reloaded.Nydusd.Config.RuntimeDir = c.Nydusd.Config.RuntimeDir
	reloaded.Nydusd.Config.Storage.Dir = c.Nydusd.Config.Storage.Dir

	return &reloaded, !reflect.DeepEqual(&reloaded, c), !reflect.DeepEqual(&reloaded, &next)
}

// Watch polls the file c was loaded from and calls onChange with every
// reloaded config that differs from the running one, until ctx is done. A file
// that fails to load keeps the running config, and a config onChange fails to
// apply is logged and not passed again. Unchanged file bytes are skipped so an
// invalid or restart-only edit is parsed and warned once until the file changes
// again. Polling survives the symlink swap of a ConfigMap update, which
// fsnotify watches miss.
func (c *Config) Watch(ctx context.Context, onChange func(context.Context, *Config) error) {
	if c.path == "" {
		return
	}

	ticker := time.NewTicker(c.WatchInterval)
	defer ticker.Stop()

	cfg := c
	var previousData []byte
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}

		data, err := os.ReadFile(cfg.path)
		if err != nil {
			log.G(ctx).WithError(err).Warn("reload config, keeping the running one")
			continue
		}

		if len(data) == 0 {
			continue
		}

		if bytes.Equal(data, previousData) {
			continue
		}

		previousData = data
		next := &Config{}
		if err := next.Parse(data); err != nil {
			log.G(ctx).WithError(fmt.Errorf("load config %s: %w", cfg.path, err)).Warn("reload config, keeping the running one")
			continue
		}

		reloaded, changed, restartOnly := cfg.reload(*next)
		if restartOnly {
			log.G(ctx).Warn("config changes outside cgroup and nydusd.config apply after a restart")
		}

		if !changed {
			continue
		}

		cfg = reloaded
		log.G(ctx).Info("config changed, reloading")
		if err := onChange(ctx, reloaded); err != nil {
			log.G(ctx).WithError(err).Error("apply reloaded config")
		}
	}
}

// Path returns the file the config was loaded from, empty for a config that
// was not loaded from one.
func (c *Config) Path() string {
	return c.path
}

// DaemonRuntimesDir returns the tmpfs parent of the daemons' runtime
// directories and API sockets (default: /run/nydus-snapshotter/nydusd).
func (c *Config) DaemonRuntimesDir() string {
	return filepath.Join(c.RuntimeDir, "nydusd")
}

// DaemonRootsDir returns the persistent parent of the daemons' directories
// (default: /var/lib/nydus-snapshotter/nydusd).
func (c *Config) DaemonRootsDir() string {
	return filepath.Join(c.RootDir, "nydusd")
}

// DaemonSocketPath returns the path of the API socket of a daemon
// (default: /run/nydus-snapshotter/nydusd/<id>.sock).
func (c *Config) DaemonSocketPath(id string) string {
	return filepath.Join(c.DaemonRuntimesDir(), id+".sock")
}

// DaemonRuntimeDir returns the tmpfs directory of a daemon
// (default: /run/nydus-snapshotter/nydusd/<id>).
func (c *Config) DaemonRuntimeDir(id string) string {
	return filepath.Join(c.DaemonRuntimesDir(), id)
}

// DaemonRootDir returns the persistent directory of a daemon
// (default: /var/lib/nydus-snapshotter/nydusd/<id>).
func (c *Config) DaemonRootDir(id string) string {
	return filepath.Join(c.DaemonRootsDir(), id)
}

// DaemonNotifySocketPath returns the sd_notify unixgram socket path of a
// daemon, named without a suffix like /run/systemd/notify to stay well under
// the 107-byte sun_path limit
// (default: /run/nydus-snapshotter/nydusd/<id>/notify).
func (c *Config) DaemonNotifySocketPath(id string) string {
	return filepath.Join(c.DaemonRuntimeDir(id), "notify")
}

// DaemonLogDir returns the persistent log directory of a daemon
// (default: /var/lib/nydus-snapshotter/nydusd/<id>/log).
func (c *Config) DaemonLogDir(id string) string {
	return filepath.Join(c.DaemonRootDir(id), "log")
}

// PreheatRuntimesDir returns the tmpfs parent of the preheats' directories
// (default: /run/nydus-snapshotter/preheat).
func (c *Config) PreheatRuntimesDir() string {
	return filepath.Join(c.RuntimeDir, "preheat")
}

// PreheatRuntimeDir returns the tmpfs directory of a preheat
// (default: /run/nydus-snapshotter/preheat/<id>).
func (c *Config) PreheatRuntimeDir(id string) string {
	return filepath.Join(c.PreheatRuntimesDir(), id)
}

// PreheatRootsDir returns the persistent parent of the preheats' directories
// (default: /var/lib/nydus-snapshotter/preheat).
func (c *Config) PreheatRootsDir() string {
	return filepath.Join(c.RootDir, "preheat")
}

// PreheatRootDir returns the persistent directory of a preheat
// (default: /var/lib/nydus-snapshotter/preheat/<id>).
func (c *Config) PreheatRootDir(id string) string {
	return filepath.Join(c.PreheatRootsDir(), id)
}

// PreheatLogDir returns the persistent log directory of a preheat
// (default: /var/lib/nydus-snapshotter/preheat/<id>/log).
func (c *Config) PreheatLogDir(id string) string {
	return filepath.Join(c.PreheatRootDir(id), "log")
}

// CacheDir returns the shared blob cache directory
// (default: /var/lib/nydus-snapshotter/cache).
func (c *Config) CacheDir() string {
	return cmp.Or(c.Nydusd.Config.Storage.Dir, filepath.Join(c.RootDir, "cache"))
}

// ResolveNydusBinary returns the versioned binary nydusd.binary links to, so a
// unit names the binary it runs and an upgrade switching the link meanwhile
// cannot change it (default: /opt/nydus-snapshotter/bin/current/nydus ->
// /opt/nydus-snapshotter/versions/<version>/nydus).
func (c *Config) ResolveNydusBinary() (string, error) {
	binary, err := filepath.EvalSymlinks(c.Nydusd.Binary)
	if err != nil {
		return "", fmt.Errorf("resolve nydus binary: %w", err)
	}

	return binary, nil
}

// validateEROFSMountOptions validates the admin-configured EROFS mount
// options forwarded to the fileio/fanotify drivers. Only page-cache-sharing
// and explicit direct-I/O options are accepted; reserved or injected options
// (device=, source=, dax, superblock_share, fsoffset, duplicates, ...) are
// rejected here as well as by the daemon.
func validateEROFSMountOptions(input string) error {
	if input == "" {
		return nil
	}
	inodeShare := false
	hasDomainID := false
	directio := ""
	for _, raw := range strings.Split(input, ",") {
		if raw == "" || strings.TrimSpace(raw) != raw {
			return fmt.Errorf("nydusd.erofs_mount_options: invalid option %q", raw)
		}
		switch {
		case raw == "inode_share":
			if inodeShare {
				return errors.New("nydusd.erofs_mount_options: duplicate inode_share")
			}
			inodeShare = true
		case raw == "directio" || raw == "nodirectio":
			if directio != "" && directio != raw {
				return errors.New("nydusd.erofs_mount_options: conflicting directio/nodirectio")
			}
			directio = raw
		case strings.HasPrefix(raw, "domain_id="):
			value := strings.TrimPrefix(raw, "domain_id=")
			if hasDomainID {
				return errors.New("nydusd.erofs_mount_options: duplicate domain_id")
			}
			if value == "" || len(value) > 255 {
				return errors.New("nydusd.erofs_mount_options: domain_id must be 1..=255 bytes")
			}
			for i := 0; i < len(value); i++ {
				if value[i] == ',' || value[i] < 0x20 || value[i] == 0x7f {
					return errors.New("nydusd.erofs_mount_options: domain_id contains invalid characters")
				}
			}
			hasDomainID = true
		default:
			return fmt.Errorf("nydusd.erofs_mount_options: unsupported or reserved option %q", raw)
		}
	}
	if inodeShare && !hasDomainID {
		return errors.New("nydusd.erofs_mount_options: inode_share requires domain_id=<id>")
	}
	return nil
}
