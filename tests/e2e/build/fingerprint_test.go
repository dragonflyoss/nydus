package build

import (
	"archive/tar"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/unix"

	"github.com/dragonflyoss/nydus/tests/e2e/util/env"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fixture"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fstest"
	"github.com/dragonflyoss/nydus/tests/e2e/util/mount"
)

// The xattr naming the ishare fingerprint of a file, the SHA-256 of its
// plaintext content.
const fingerprintXattr = "trusted.erofs.fingerprint"

// fingerprintLayouts are the layouts the fingerprint is exercised with: a
// chunked one, an uncompressed one and a native z_erofs one.
var fingerprintLayouts = []string{"zstd-4k", "none-4k", "erofs-zstd"}

func fingerprintLayout(t *testing.T, name string) fixture.Layout {
	t.Helper()

	for _, layout := range fixture.Layouts {
		if layout.Name == name {
			return layout
		}
	}

	t.Fatalf("unknown layout %q", name)

	return fixture.Layout{}
}

// writeFingerprintSource writes a small tree of known files and returns its
// directory with the content of each regular file, by relative path. It has
// a file in a subdirectory, a file of several blocks and an empty file, which
// shares no data page and so carries no fingerprint.
func writeFingerprintSource(t *testing.T, dir string) map[string]string {
	t.Helper()

	large := make([]byte, 3*4096+1000)
	for i := range large {
		large[i] = byte(rand.IntN(256))
	}

	files := map[string]string{
		"hello.txt":     "hello fingerprint\n",
		"sub/data.bin":  string(large),
		"sub/empty.txt": "",
	}

	for name, content := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatalf("create %s: %v", filepath.Dir(path), err)
		}

		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}

	if err := os.Symlink("hello.txt", filepath.Join(dir, "link")); err != nil {
		t.Fatalf("create symlink: %v", err)
	}

	return files
}

// buildFingerprinted runs `nydus build` of src, with or without
// `--fingerprint`, into blobDir and returns the bootstrap and the new blob.
// A tar layout streams an OCI layer tarball of src.
func buildFingerprinted(t *testing.T, blobDir, bootstrap, src string, layout fixture.Layout, fingerprint bool) string {
	t.Helper()

	if err := os.MkdirAll(blobDir, 0o755); err != nil {
		t.Fatalf("create %s: %v", blobDir, err)
	}

	before := fixture.ListDir(t, blobDir)
	args := append([]string{"build", "--blob-dir", blobDir, "--bootstrap", bootstrap}, layout.Args...)
	if fingerprint {
		args = append(args, "--fingerprint")
	}

	if layout.Tar {
		pr, pw := io.Pipe()
		go func() { _ = pw.CloseWithError(fstest.WriteTar(pw, src)) }()
		defer func() { _ = pr.Close() }()

		cmd := env.Command(t, env.Nydus(t), append(args, "--source-type", "tar", "/dev/stdin")...)
		cmd.Stdin = pr
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("nydus build: %v\n%s", err, out)
		}
	} else {
		env.Run(t, env.Nydus(t), append(args, src)...)
	}

	added := []string{}
	for name := range fixture.ListDir(t, blobDir) {
		if !before[name] && filepath.Ext(name) != ".meta" {
			added = append(added, name)
		}
	}

	if !assert.Len(t, added, 1, "the build adds exactly one blob") {
		t.FailNow()
	}

	return filepath.Join(blobDir, added[0])
}

func TestFingerprint(t *testing.T) {
	t.Parallel()

	for _, name := range append([]string{"tar-zstd"}, fingerprintLayouts...) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			layout := fingerprintLayout(t, name)
			dir := env.WorkDir(t)
			src := filepath.Join(dir, "src")
			if err := os.MkdirAll(src, 0o755); err != nil {
				t.Fatalf("create %s: %v", src, err)
			}

			files := writeFingerprintSource(t, src)
			blobDir := filepath.Join(dir, "blobs")
			bootstrap := filepath.Join(dir, "image.bootstrap")
			blob := buildFingerprinted(t, blobDir, bootstrap, src, layout, true)

			t.Run("Check", func(t *testing.T) {
				// A standalone bootstrap has no data: the fingerprints are
				// checked to exist and to be well-formed.
				_, err := nydusCheck(t, "--fingerprint", "--bootstrap", bootstrap, "--blob-dir", blobDir)
				assert.NoError(t, err)

				// A full blob has: each one is recomputed and compared.
				_, err = nydusCheck(t, "--fingerprint", "--blob", blob)
				assert.NoError(t, err)

				if layout.Native {
					return
				}

				// A chunked blob starts its data region with the first chunk
				// group, so a byte flipped there is file content and the
				// image no longer checks.
				f := blobFile(blob).footer(t)
				damaged := filepath.Join(t.TempDir(), "damaged.blob")
				content, err := os.ReadFile(blob)
				if err != nil {
					t.Fatalf("read %s: %v", blob, err)
				}

				if err := os.WriteFile(damaged, content, 0o644); err != nil {
					t.Fatalf("write %s: %v", damaged, err)
				}

				fixture.FlipByte(t, damaged, int64(f.dataOffset)+1)
				_, err = nydusCheck(t, "--fingerprint", "--blob", damaged)
				assert.Error(t, err)
			})

			t.Run("PlainImageIsRejected", func(t *testing.T) {
				plainDir := filepath.Join(dir, "plain")
				plainBlobDir := filepath.Join(plainDir, "blobs")
				plainBootstrap := filepath.Join(plainDir, "image.bootstrap")
				plainBlob := buildFingerprinted(t, plainBlobDir, plainBootstrap, src, layout, false)

				_, err := nydusCheck(t, "--fingerprint", "--bootstrap", plainBootstrap, "--blob-dir", plainBlobDir)
				assert.Error(t, err)
				_, err = nydusCheck(t, "--fingerprint", "--blob", plainBlob)
				assert.Error(t, err)

				// Without the flag the image is as valid as any other.
				_, err = nydusCheck(t, "--bootstrap", plainBootstrap, "--blob-dir", plainBlobDir)
				assert.NoError(t, err)
			})

			t.Run("Kernel", func(t *testing.T) {
				env.MustHaveRoot(t)
				mount.MustHaveEROFS(t, layout)

				mnt := filepath.Join(dir, "mnt")
				devices := mount.DeviceFiles(t, bootstrap, blobDir, "")

				// A kernel without long xattr prefix support refuses the
				// image's incompat feature; one that predates the ishare
				// xattr hides the xattr. Either way there is nothing to
				// compare against here.
				if err := mount.TryEROFS(t, mnt, bootstrap, devices); err != nil {
					env.Skipf(t, "kernel cannot mount the image: %v", err)
				}

				checked := 0
				for name, content := range files {
					got, err := readFingerprint(filepath.Join(mnt, name))
					if content == "" {
						// An empty file shares no data page.
						assert.ErrorIs(t, err, unix.ENODATA, "%s", name)
						continue
					}

					if err != nil {
						env.Skipf(t, "kernel does not expose %s: %v", fingerprintXattr, err)
					}

					want := sha256.Sum256([]byte(content))
					assert.Equal(t, hex.EncodeToString(want[:]), hex.EncodeToString(got), "%s", name)
					checked++
				}

				assert.Equal(t, len(files)-1, checked)
			})

			if layout.Tar {
				return
			}

			t.Run("Merge", func(t *testing.T) {
				t.Run("Fingerprinted", func(t *testing.T) {
					// A second layer, built with the flag too, merges into
					// an image that keeps its fingerprints.
					upper := filepath.Join(dir, "upper")
					if err := os.MkdirAll(upper, 0o755); err != nil {
						t.Fatalf("create %s: %v", upper, err)
					}

					writeFingerprintSource(t, upper)
					if err := os.WriteFile(filepath.Join(upper, "hello.txt"), []byte("upper\n"), 0o644); err != nil {
						t.Fatalf("write upper layer: %v", err)
					}

					upperBlob := buildFingerprinted(t, blobDir, filepath.Join(dir, "upper.bootstrap"), upper, layout, true)
					merged := filepath.Join(dir, "merged.bootstrap")
					env.Run(t, env.Nydus(t), "merge", "--bootstrap", merged, blob, upperBlob)

					_, err := nydusCheck(t, "--fingerprint", "--bootstrap", merged, "--blob-dir", blobDir)
					assert.NoError(t, err)
				})

				t.Run("MixedWithPlain", func(t *testing.T) {
					// A plain layer carries files without fingerprints, so
					// one superblock cannot describe the merged image: the
					// merge refuses it.
					plain := filepath.Join(dir, "plain-layer")
					if err := os.MkdirAll(plain, 0o755); err != nil {
						t.Fatalf("create %s: %v", plain, err)
					}

					writeFingerprintSource(t, plain)
					plainBlob := buildFingerprinted(t, blobDir, filepath.Join(dir, "plain.bootstrap"), plain, layout, false)
					merged := filepath.Join(dir, "mixed.bootstrap")

					cmd := env.Command(t, env.Nydus(t), "merge", "--bootstrap", merged, blob, plainBlob)
					out, err := cmd.CombinedOutput()
					if !assert.Error(t, err, "merging a plain layer is rejected") {
						_ = os.Remove(merged)
					} else {
						assert.Contains(t, string(out), "fingerprint")
					}
				})
			})
		})
	}
}

// TestFingerprintExport checks the fingerprint stays internal: an exported
// OCI layer does not carry it.
func TestFingerprintExport(t *testing.T) {
	t.Parallel()

	dir := env.WorkDir(t)
	src := filepath.Join(dir, "src")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatalf("create %s: %v", src, err)
	}

	writeFingerprintSource(t, src)
	blob := buildFingerprinted(t, filepath.Join(dir, "blobs"), filepath.Join(dir, "image.bootstrap"), src, fingerprintLayout(t, "zstd-4k"), true)

	output := filepath.Join(dir, "layer.tar")
	env.Run(t, env.Nydus(t), "export", blob, "--output", output)

	f, err := os.Open(output)
	if err != nil {
		t.Fatalf("open %s: %v", output, err)
	}

	defer func() { _ = f.Close() }()

	members := 0
	tr := tar.NewReader(f)
	for {
		header, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}

		if err != nil {
			t.Fatalf("read %s: %v", output, err)
		}

		members++
		for key := range header.PAXRecords {
			assert.NotContains(t, key, "erofs.fingerprint", "%s", header.Name)
		}

		if _, err := io.Copy(io.Discard, tr); err != nil {
			t.Fatalf("read %s: %v", header.Name, err)
		}
	}

	assert.NotZero(t, members)
}

// readFingerprint returns the fingerprint xattr of path.
func readFingerprint(path string) ([]byte, error) {
	size, err := unix.Getxattr(path, fingerprintXattr, nil)
	if err != nil {
		return nil, err
	}

	if size == 0 {
		return nil, unix.ENODATA
	}

	buf := make([]byte, size)
	n, err := unix.Getxattr(path, fingerprintXattr, buf)
	if err != nil {
		return nil, err
	}

	return buf[:n], nil
}
