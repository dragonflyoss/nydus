package snapshotter

import (
	"crypto/sha256"
	"debug/elf"
	"fmt"
	"maps"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/dragonflyoss/nydus/tests/e2e/util/env"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fixture"
	"github.com/dragonflyoss/nydus/tests/e2e/util/registry"
	"github.com/stretchr/testify/assert"
)

type image struct {
	oci, nydus string
	files      map[string]string
}

func newImage(t *testing.T, reg *registry.Registry, repo string) image {
	t.Helper()
	unique := t.TempDir()
	id := fmt.Sprintf("%s %016x\n", t.Name(), rand.Uint64())
	if !assert.NoError(t, os.WriteFile(filepath.Join(unique, "id"), []byte(id), 0o644)) {
		t.FailNow()
	}

	corpus := fixture.Corpus(t, fixture.Standard)
	img := image{oci: reg.Ref(repo, "oci"), nydus: reg.Ref(repo, "nydus"), files: map[string]string{"/id": sha256Hex(t, filepath.Join(unique, "id"))}}
	entries, err := os.ReadDir(filepath.Join(corpus, "files"))
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	for _, entry := range entries {
		if entry.Type().IsRegular() {
			img.files["/files/"+entry.Name()] = sha256Hex(t, filepath.Join(corpus, "files", entry.Name()))
		}
	}

	reg.PushDirs(t, img.oci, busyboxRoot(t), corpus, unique)
	env.Run(t, env.Nydusify(t), "convert", "--source", img.oci, "--target", img.nydus,
		"--builder", env.Nydus(t), "--source-plain-http", "--target-plain-http")

	return img
}

func (i image) on(host string) image {
	rehost := func(ref string) string {
		_, rest, _ := strings.Cut(ref, "/")
		return host + "/" + rest
	}
	i.oci, i.nydus = rehost(i.oci), rehost(i.nydus)
	return i
}

func assertFiles(t *testing.T, c *container, img image) {
	t.Helper()
	out, err := c.exec(append([]string{busybox, "sha256sum"}, slices.Collect(maps.Keys(img.files))...)...)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	sums := map[string]string{}
	for line := range strings.Lines(strings.TrimSpace(out)) {
		sum, path, ok := strings.Cut(strings.TrimSpace(line), "  ")
		if !assert.True(t, ok) {
			t.FailNow()
		}

		sums[path] = sum
	}

	assert.Equal(t, img.files, sums)
}

func busyboxRoot(t *testing.T) string {
	t.Helper()
	path := env.LookPath(t, "busybox")
	f, err := elf.Open(path)
	if !assert.NoError(t, err) {
		t.FailNow()
	}
	defer func() { _ = f.Close() }()

	for _, prog := range f.Progs {
		if prog.Type == elf.PT_INTERP {
			env.Skipf(t, "%s is dynamically linked: install busybox-static", path)
		}
	}

	data, err := os.ReadFile(path)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	root := filepath.Join(t.TempDir(), "busybox")
	assert.NoError(t, os.MkdirAll(filepath.Join(root, "bin"), 0o755))
	assert.NoError(t, os.WriteFile(filepath.Join(root, "bin", "busybox"), data, 0o755))

	return root
}

func sha256Hex(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	return fmt.Sprintf("%x", sha256.Sum256(data))
}
