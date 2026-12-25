package cache

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dragonflyoss/nydus/tests/e2e/util/fixture"
	"github.com/dragonflyoss/nydus/tests/e2e/util/mount"
	"github.com/stretchr/testify/assert"
)

func TestPrefetchScope(t *testing.T) {
	t.Parallel()
	mount.FUSE{}.Require(t)
	image := fixture.Get(t, "zstd-4k")

	for _, scope := range []string{"none", "ondemand", "all", "auto"} {
		t.Run(scope, func(t *testing.T) {
			t.Parallel()
			m := mount.Mount(t, mount.FUSE{}, image, mount.Options{Config: func(c *mount.Config) {
				c.Prefetch = &mount.PrefetchConfig{Scope: scope, Delay: "0s"}
			}})

			if scope == "all" || scope == "auto" {
				m.Daemon.WaitFor(t, 30*time.Second, "completed prefetch", func() bool {
					body, err := m.API.Get("/metrics")
					if err != nil {
						return false
					}

					metrics := mount.ParseMetrics(string(body))

					return metrics.Sum("nydus_storage_prefetch_task_total") > 0 && metrics.Has("nydus_cache_bytes") &&
						metrics.Sum("nydus_cache_bytes", `status="uncached"`) == 0
				})

				assert.Positive(t, m.API.Metrics(t).Sum("nydus_backend_read_total", `type="prefetch"`))
			} else {
				_, err := os.ReadFile(filepath.Join(m.Root, "data/size/02097153"))
				assert.NoError(t, err)

				if !assert.Positive(t, m.API.Metrics(t).Sum("nydus_backend_read_total", `type="ondemand"`)) {
					t.FailNow()
				}

				assert.Zero(t, m.API.Metrics(t).Sum("nydus_backend_read_total", `type="prefetch"`))
			}

			log := map[string]string{"none": "blob prefetch disabled", "all": "prefetched ", "auto": "prefetch scope auto resolved to All"}[scope]
			if log != "" {
				m.Daemon.WaitFor(t, 5*time.Second, log, func() bool { return strings.Contains(m.Daemon.FileLog(), log) })
			}
		})
	}
}

func TestPrefetchDelay(t *testing.T) {
	t.Parallel()
	w := setup(t)
	cache := newCache(t)
	started := time.Now()

	delayed := cache.mount(t, w.lowerImage, func(c *mount.Config) {
		c.Prefetch = &mount.PrefetchConfig{Scope: "all", Delay: "5s"}
	})
	immediate := cache.mount(t, w.lowerImage, prefetchAll)
	cache.waitAllReady(t, w.lowerBlob, w.sharedBlob)

	assert.Zero(t, delayed.API.Metrics(t).Sum("nydus_storage_prefetch_task_total"))
	assert.Positive(t, immediate.API.Metrics(t).Sum("nydus_cache_write_total", `type="prefetch"`))

	delayed.Daemon.WaitFor(t, 30*time.Second, "completed prefetch", func() bool {
		return delayed.API.Metrics(t).Sum("nydus_storage_prefetch_task_total") >= 2
	})

	assert.GreaterOrEqual(t, time.Since(started), 5*time.Second)
	assert.Zero(t, delayed.API.Metrics(t).Sum("nydus_cache_write_total", `type="prefetch"`))
}
