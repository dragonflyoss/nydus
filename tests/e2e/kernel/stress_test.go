package kernel

import (
	"context"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/dragonflyoss/nydus/tests/e2e/util/env"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fixture"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fstest"
	"github.com/dragonflyoss/nydus/tests/e2e/util/mount"
)

const (
	stressReaders         = 16
	stressMaxRead         = 2 << 20
	stressDropInterval    = time.Second
	defaultStressDuration = 30 * time.Second
	dropCachesPath        = "/proc/sys/vm/drop_caches"
)

var stressLayouts = []string{"erofs-none", "erofs-lz4", "erofs-zstd"}

func TestStress(t *testing.T) {
	t.Parallel()
	duration := env.Duration(t, "NYDUS_E2E_SOAK_DURATION", defaultStressDuration)

	for _, name := range stressLayouts {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			mount.MustHaveEROFS(t, fixture.MustLayout(t, name))
			img := fixture.Get(t, name)
			mnt := mountEROFS(t, img.Bootstrap, img.Blobs)

			files := regularFiles(t, img.Want)
			seed := uint64(time.Now().UnixNano())
			t.Logf("reading %d files with seed %d", len(files), seed)

			ctx, cancel := context.WithTimeout(t.Context(), duration)
			defer cancel()

			errs := make([]error, stressReaders+1)
			var wg sync.WaitGroup

			for i := range stressReaders {
				wg.Go(func() {
					rng := rand.New(rand.NewPCG(seed, uint64(i)))

					for ctx.Err() == nil {
						f := files[rng.IntN(len(files))]
						off := rng.Int64N(f.Size)
						n := min(1+rng.Int64N(stressMaxRead), f.Size-off)

						if err := fstest.SameRangeCold(
							filepath.Join(img.Source, string(f.Path)),
							filepath.Join(mnt, string(f.Path)),
							off, n,
						); err != nil {
							errs[i] = err
							cancel()
							return
						}
					}
				})
			}

			wg.Go(func() {
				tick := time.NewTicker(stressDropInterval)
				defer tick.Stop()

				for {
					if err := os.WriteFile(dropCachesPath, []byte("3"), 0); err != nil {
						errs[stressReaders] = err
						cancel()
						return
					}

					select {
					case <-ctx.Done():
						return

					case <-tick.C:
					}
				}
			})

			for !t.Failed() && ctx.Err() == nil {
				fstest.VerifyMount(t, mnt, img.Want, img.Compare())
			}

			cancel()
			wg.Wait()

			for _, err := range errs {
				assert.NoError(t, err)
			}
		})
	}
}

func regularFiles(t testing.TB, entries []fstest.Entry) []fstest.Entry {
	t.Helper()
	var out []fstest.Entry

	for _, e := range entries {
		if e.Type == fstest.TypeReg && e.Size > 0 {
			out = append(out, e)
		}
	}

	if !assert.NotEmpty(t, out) {
		t.FailNow()
	}

	return out
}
