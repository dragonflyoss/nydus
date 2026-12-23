// Package mountoptions tests --erofs-mount-options, the EROFS mount options
// the fileio and fanotify daemons accept from their caller.
package mountoptions

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dragonflyoss/nydus/tests/e2e/experimental/fanotify"
	"github.com/dragonflyoss/nydus/tests/e2e/util/env"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fixture"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fstest"
	"github.com/dragonflyoss/nydus/tests/e2e/util/mount"
	"github.com/stretchr/testify/assert"
)

// daemons are the daemons taking --erofs-mount-options, with the arguments
// they need besides it.
var daemons = []struct {
	name string
	args func(dir string) []string
}{
	{
		name: "fanotify",
		args: func(dir string) []string {
			return []string{"--bootstrap", filepath.Join(dir, "none.boot"), "--config", filepath.Join(dir, "config.json"), "--mountpoint", filepath.Join(dir, "mnt")}
		},
	},
	{
		name: "fileio",
		args: func(dir string) []string {
			return []string{"--bootstrap", filepath.Join(dir, "none.boot"), "--config", filepath.Join(dir, "config.json"), "--export-dir", filepath.Join(dir, "export"), "--mountpoint", filepath.Join(dir, "mnt")}
		},
	},
}

// skipUnlessSubcommand skips t when the nydus binary was built without the
// subcommand. Unlike env.Skipf it also skips under CI: the image-tools suite
// builds only some of the daemons, and the others run in the experimental
// workflow.
func skipUnlessSubcommand(t *testing.T, name string) {
	t.Helper()

	if !env.HasSubcommand(t, name) {
		t.Skipf("%s lacks the %s subcommand (build with FEATURES=...,%s)", env.Nydus(t), name, name)
	}
}

// run starts a daemon with options and returns its output and exit error.
// The daemon gets a valid config but no bootstrap, so one that accepts the
// options fails later, on the bootstrap, rather than on them.
func run(t *testing.T, daemon string, args func(string) []string, options string) (string, error) {
	t.Helper()

	dir := env.WorkDir(t)
	mount.LocalConfig(filepath.Join(dir, "blobs"), filepath.Join(dir, "cache")).Write(t, dir, "config.json")

	cmd := env.Command(t, env.Nydus(t), append([]string{daemon, "--erofs-mount-options", options, "--log-dir", dir}, args(dir)...)...)
	out, err := cmd.CombinedOutput()

	return string(out), err
}

// TestMountOptionsRejected checks the options a daemon refuses: those that
// would override what the daemon itself puts on the mount, and ones it
// cannot make sense of. It needs no kernel support, as the daemon stops
// before it mounts anything.
func TestMountOptionsRejected(t *testing.T) {
	t.Parallel()

	rejected := map[string]string{
		"resets the mount source":    "device=/etc/passwd",
		"names a mount source":       "source=/etc/passwd",
		"a reserved kernel option":   "dax",
		"an incompatible option":     "superblock_share",
		"an offset":                  "fsoffset=4096",
		"makes the mount writable":   "rw",
		"remounts":                   "remount",
		"an unknown option":          "fscontext=xyz",
		"shares without a domain":    "inode_share",
		"an empty item":              "inode_share,,domain_id=a",
		"an empty domain":            "inode_share,domain_id=",
		"a domain with a comma":      "inode_share,domain_id=a,b",
		"a domain of over 255 bytes": "inode_share,domain_id=" + strings.Repeat("a", 256),
		"a duplicate":                "inode_share,domain_id=a,inode_share",
		"conflicting direct I/O":     "directio,nodirectio",
		"an item with spaces":        "inode_share, domain_id=a",
		"a control character":        "domain_id=a\nb",
	}

	for _, daemon := range daemons {
		t.Run(daemon.name, func(t *testing.T) {
			t.Parallel()
			skipUnlessSubcommand(t, daemon.name)

			for why, options := range rejected {
				t.Run(why, func(t *testing.T) {
					out, err := run(t, daemon.name, daemon.args, options)
					if !assert.Error(t, err, "the daemon refuses %q", options) {
						return
					}

					// A bad item is named as such; a bad domain by its rule.
					if !strings.Contains(out, "EROFS mount option") {
						assert.Contains(t, out, "domain_id", "the daemon names the rejected option")
					}
				})
			}
		})
	}
}

// TestMountOptionsAccepted checks the options a daemon takes: it then fails
// on the bootstrap that does not exist, and says so rather than blaming the
// options.
func TestMountOptionsAccepted(t *testing.T) {
	t.Parallel()

	for _, daemon := range daemons {
		t.Run(daemon.name, func(t *testing.T) {
			t.Parallel()
			skipUnlessSubcommand(t, daemon.name)

			for _, options := range []string{"", "inode_share,domain_id=e2e", "domain_id=alone", "directio", "nodirectio", "inode_share,domain_id=e2e,directio"} {
				t.Run(options, func(t *testing.T) {
					out, err := run(t, daemon.name, daemon.args, options)
					assert.Error(t, err, "there is no bootstrap to mount")
					assert.NotContains(t, out, "EROFS mount option")
				})
			}
		})
	}
}

// TestMountOptionsReachedKernel mounts an image with options through each
// daemon that mounts in-kernel EROFS and reads them back from the mount
// table. It needs a kernel that mounts with them (7.4 for inode_share) and
// is skipped on older kernels.
func TestMountOptionsReachedKernel(t *testing.T) {
	for _, a := range []mount.Adapter{mount.Fileio{}, fanotify.Fanotify{}} {
		t.Run(a.Name(), func(t *testing.T) {
			if !env.KernelAtLeast(7, 4) {
				major, minor := env.KernelVersion()
				t.Skipf("kernel %d.%d < 7.4: the inode_share mount option", major, minor)
			}
			skipUnlessSubcommand(t, a.Name())

			img := mountOptionsImage(t)
			m := mount.Mount(t, a, img, mount.Options{Args: []string{"--erofs-mount-options", "inode_share,domain_id=e2e,directio"}})

			defer m.Unmount()

			mount.ReadAll(t, m.Root)

			var found string
			for _, line := range strings.Split(env.Run(t, "cat", "/proc/mounts"), "\n") {
				fields := strings.Fields(line)
				if len(fields) > 3 && fields[1] == m.Root {
					found = fields[3]
				}
			}

			// domain_id is consumed by the filesystem and not listed.
			for _, option := range []string{"inode_share", "directio"} {
				assert.Contains(t, strings.Split(found, ","), option, "the mount carries %s", option)
			}
		})
	}
}

// mountOptionsImage builds a small chunked image with fingerprints, from a
// tree of its own. The kernel turns inode_share off on an image whose files
// carry none, so the mount options can only be observed on one that has them.
func mountOptionsImage(t *testing.T) fixture.Image {
	t.Helper()

	dir := env.WorkDir(t)
	src := filepath.Join(dir, "src")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatalf("create %s: %v", src, err)
	}

	if err := os.WriteFile(filepath.Join(src, "file"), []byte("mounted with options\n"), 0o644); err != nil {
		t.Fatalf("write source: %v", err)
	}

	var layout fixture.Layout
	for _, candidate := range fixture.Layouts {
		if candidate.Name == "zstd-4k" {
			layout = candidate
		}
	}

	if layout.Name == "" {
		t.Fatal("layout zstd-4k not found")
	}

	blobDir, bootstrap := filepath.Join(dir, "blobs"), filepath.Join(dir, "image.bootstrap")
	env.Run(t, env.Nydus(t), "build", "--fingerprint", "--blob-dir", blobDir, "--bootstrap", bootstrap, "--chunk-size", "4096", "--compressor", "zstd", src)

	var blobs []string
	for name := range fixture.ListDir(t, blobDir) {
		if strings.HasSuffix(name, ".blob.data") || !strings.Contains(name, ".") {
			blobs = append(blobs, filepath.Join(blobDir, name))
		}
	}

	if !assert.Len(t, blobs, 1, "the build adds exactly one blob") {
		t.FailNow()
	}

	return fixture.Image{
		Name:      layout.Name,
		Layout:    layout,
		Corpus:    filepath.Base(src),
		Bootstrap: bootstrap,
		BlobDir:   blobDir,
		Blobs:     blobs,
		Source:    src,
		Want:      fstest.ScanSource(t, src),
	}
}
