/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package fs

import (
	"cmp"
	"context"
	"maps"
	"math"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/containerd/log"
	dto "github.com/prometheus/client_model/go"
	"golang.org/x/sync/singleflight"
	"google.golang.org/protobuf/proto"
	"k8s.io/client-go/util/workqueue"

	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/cgroup"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/config"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/nydusd"
)

const (
	// gatherTimeout bounds reading the metrics of every daemon, within
	// Prometheus's default scrape timeout of 10s.
	gatherTimeout = 8 * time.Second

	// daemonGatherTimeout bounds scraping a single daemon over its local unix
	// socket, so one hung daemon does not hold up the whole scrape.
	daemonGatherTimeout = 2 * time.Second

	// labelChainID is the label holding the chain ID of a daemon's image,
	// which tells apart two daemons of one image reference.
	labelChainID = "chain_id"

	// labelImage is the label holding the image reference of a daemon.
	labelImage = "image"
)

// daemonScrape pairs an active daemon ID with the MetricFamilies scraped from
// its API socket, or nil when the daemon did not answer in time.
type daemonScrape struct {
	// id is the active daemon identifier.
	id daemonID

	// families holds the raw MetricFamilies from the daemon, nil on error.
	families map[string]*dto.MetricFamily
}

// seriesKey uniquely identifies one aggregated time series across all families
// by family name and NUL-separated sorted label pairs.
type seriesKey struct {
	// family is the Prometheus metric family name.
	family string

	// labels is the NUL-separated sorted label pairs without chain_id or image.
	labels string
}

// metricsGatherer scrapes active daemon Unix sockets on demand (coalesced via
// singleflight) and serves two views:
//
//	GET /metrics or /metrics/daemons
//	  └─ singleflight.Do("scrape") ──▶ cgroup.List("nydusd-")
//	       └─ parallel (2s/daemon) ──▶ GET /metrics over /run/nydus-snapshotter/nydusd/<chainID>.sock
//	            ├─ Gather (/metrics):
//	            │    strip chain_id & image; accumulate monotonic COUNTER/HISTOGRAM
//	            │    deltas across daemon restarts/exits; sum live GAUGE series
//	            └─ GatherDaemons (/metrics/daemons):
//	                 attach chain_id="sha256:a1b2..." and image="registry/repo:tag"
//	                 without cross-daemon aggregation
type metricsGatherer struct {
	// cfg holds the current config, shared with fileSystem.
	cfg *atomic.Pointer[config.Config]

	// cgroup lists running daemon processes.
	cgroup cgroup.Cgroup

	// imageRefs maps chainID to imageRef for per-daemon metric labelling.
	imageRefs *sync.Map

	// newDaemonClient returns a client of a daemon API socket.
	newDaemonClient func(socket string) nydusd.Client

	// scrapeGroup coalesces concurrent daemon scrapes across /metrics and
	// /metrics/daemons.
	scrapeGroup singleflight.Group

	// mu guards families, totals, and last.
	mu sync.Mutex

	// families holds metadata (Name, Help, Type) of COUNTER and HISTOGRAM
	// families seen so far.
	families map[string]*dto.MetricFamily

	// totals maps each COUNTER or HISTOGRAM series to its monotonic total.
	totals map[seriesKey]*dto.Metric

	// last maps each active daemon to its previous COUNTER and HISTOGRAM
	// samples, pruned once the daemon leaves the active cgroup set.
	last map[daemonID]map[seriesKey]*dto.Metric
}

// newMetricsGatherer returns a metricsGatherer backed by the fileSystem's
// config, cgroup, image reference map, and daemon client factory.
func newMetricsGatherer(
	cfg *atomic.Pointer[config.Config],
	cg cgroup.Cgroup,
	imageRefs *sync.Map,
	newDaemonClient func(socket string) nydusd.Client,
) *metricsGatherer {
	return &metricsGatherer{
		cfg:             cfg,
		cgroup:          cg,
		imageRefs:       imageRefs,
		newDaemonClient: newDaemonClient,
		families:        make(map[string]*dto.MetricFamily),
		totals:          make(map[seriesKey]*dto.Metric),
		last:            make(map[daemonID]map[seriesKey]*dto.Metric),
	}
}

// Gather returns node-aggregated metrics across running daemons without
// chain_id or image labels.
//
//	[1] scrape active daemons in parallel (singleflight, 2s/daemon, 8s total)
//	[2] fold into monotonic node totals (COUNTER/HISTOGRAM) and live sums (GAUGE)
//	[3] return cloned MetricFamilies sorted by name
func (g *metricsGatherer) Gather() ([]*dto.MetricFamily, error) {
	scrapes, err := g.scrapeDaemons()
	if err != nil {
		return nil, err
	}

	return g.aggregate(scrapes), nil
}

// GatherDaemons returns unaggregated metrics of every running daemon, each
// labelled with its chain_id and image. A daemon that does not answer is left
// out.
//
//	[1] scrape active daemons in parallel (singleflight, 2s/daemon, 8s total)
//	[2] clone metrics, attach chain_id/image labels & merge families (first type wins)
//	[3] return MetricFamilies sorted by name
func (g *metricsGatherer) GatherDaemons() ([]*dto.MetricFamily, error) {
	scrapes, err := g.scrapeDaemons()
	if err != nil {
		return nil, err
	}

	if len(scrapes) == 0 {
		return nil, nil
	}

	mergedFamilies := make(map[string]*dto.MetricFamily)
	for _, scrape := range scrapes {
		if scrape.families == nil {
			continue
		}

		chainID := scrape.id.ChainID()
		var imageRef string
		if v, ok := g.imageRefs.Load(chainID); ok {
			imageRef = v.(string)
		}

		for name, family := range scrape.families {
			mergedFamily, ok := mergedFamilies[name]
			if !ok {
				mergedFamily = &dto.MetricFamily{
					Name: family.Name,
					Help: family.Help,
					Type: family.Type,
				}
				mergedFamilies[name] = mergedFamily
			}

			// Daemons of two nydus versions may disagree on a family; the first
			// one read defines it.
			if mergedFamily.GetType() != family.GetType() {
				continue
			}

			for _, metric := range family.GetMetric() {
				labels := make([]*dto.LabelPair, 0, len(metric.GetLabel())+2)
				for _, label := range metric.GetLabel() {
					if label.GetName() == labelChainID || label.GetName() == labelImage {
						continue
					}

					labels = append(labels, &dto.LabelPair{
						Name:  proto.String(label.GetName()),
						Value: proto.String(label.GetValue()),
					})
				}

				labels = append(labels,
					&dto.LabelPair{Name: proto.String(labelChainID), Value: proto.String(chainID)},
					&dto.LabelPair{Name: proto.String(labelImage), Value: proto.String(imageRef)},
				)
				slices.SortFunc(labels, func(a, b *dto.LabelPair) int {
					return cmp.Compare(a.GetName(), b.GetName())
				})

				cloned := proto.CloneOf(metric)
				cloned.Label = labels
				mergedFamily.Metric = append(mergedFamily.Metric, cloned)
			}
		}
	}

	// A Gatherer returns its families sorted by name.
	return slices.SortedFunc(maps.Values(mergedFamilies), func(a, b *dto.MetricFamily) int {
		return cmp.Compare(a.GetName(), b.GetName())
	}), nil
}

// scrapeDaemons lists active daemons and scrapes their /metrics endpoints in
// parallel, coalescing concurrent scrapes via singleflight. Returned families
// are shared read-only across callers and must not be mutated.
func (g *metricsGatherer) scrapeDaemons() ([]daemonScrape, error) {
	result, err, _ := g.scrapeGroup.Do("daemons", func() (any, error) {
		// A Gatherer takes no context, so the listing and scrape share one bound.
		ctx, cancel := context.WithTimeout(context.Background(), gatherTimeout)
		defer cancel()

		listed, err := g.cgroup.List(ctx, daemonNamePrefix)
		if err != nil {
			return nil, err
		}

		ids := make([]daemonID, 0, len(listed))
		for name, state := range listed {
			if state != cgroup.StateActive {
				continue
			}

			if id, ok := daemonIDFromName(name); ok {
				ids = append(ids, id)
			}
		}

		if len(ids) == 0 {
			return []daemonScrape(nil), nil
		}

		slices.Sort(ids)
		cfg := g.cfg.Load()

		scrapes := make([]daemonScrape, len(ids))
		workqueue.ParallelizeUntil(ctx, maxConcurrentDaemons, len(ids), func(i int) {
			daemonCtx, daemonCancel := context.WithTimeout(ctx, daemonGatherTimeout)
			defer daemonCancel()

			id := ids[i]
			scrapes[i].id = id
			families, err := g.newDaemonClient(cfg.DaemonSocketPath(string(id))).GetMetrics(daemonCtx)
			if err != nil {
				log.G(ctx).WithError(err).WithField("name", id.Name()).Debug("skip the metrics of a daemon")
				return
			}

			scrapes[i].families = families
		})

		return scrapes, nil
	})
	if err != nil {
		return nil, err
	}

	return result.([]daemonScrape), nil
}

// aggregate folds scrapes into monotonic cumulative totals and live gauge
// sums, prunes exited daemons, and returns cloned MetricFamilies sorted by
// name.
func (g *metricsGatherer) aggregate(scrapes []daemonScrape) []*dto.MetricFamily {
	g.mu.Lock()
	defer g.mu.Unlock()

	if g.families == nil {
		g.families = make(map[string]*dto.MetricFamily)
		g.totals = make(map[seriesKey]*dto.Metric)
		g.last = make(map[daemonID]map[seriesKey]*dto.Metric)
	}

	active := make(map[daemonID]struct{}, len(scrapes))
	for _, scrape := range scrapes {
		active[scrape.id] = struct{}{}
	}
	for id := range g.last {
		if _, ok := active[id]; !ok {
			delete(g.last, id)
		}
	}

	gaugeFamilies := make(map[string]*dto.MetricFamily)
	gauges := make(map[seriesKey]*dto.Metric)

	for _, scrape := range scrapes {
		if scrape.families == nil {
			// Active daemon timed out: keep g.last[scrape.id] so the next
			// successful scrape computes the exact delta.
			continue
		}

		prev := g.last[scrape.id]
		next := make(map[seriesKey]*dto.Metric)
		for name, family := range scrape.families {
			mtype := family.GetType()
			if mtype != dto.MetricType_COUNTER && mtype != dto.MetricType_HISTOGRAM && mtype != dto.MetricType_GAUGE {
				continue
			}

			// First daemon to define a family pins its type across versions.
			if existing, ok := g.families[name]; ok && existing.GetType() != mtype {
				continue
			}

			if existing, ok := gaugeFamilies[name]; ok && existing.GetType() != mtype {
				continue
			}

			dst := g.totals
			if mtype == dto.MetricType_GAUGE {
				dst = gauges
				if _, ok := gaugeFamilies[name]; !ok {
					gaugeFamilies[name] = &dto.MetricFamily{Name: family.Name, Help: family.Help, Type: family.Type}
				}
			} else if _, ok := g.families[name]; !ok {
				g.families[name] = &dto.MetricFamily{Name: family.Name, Help: family.Help, Type: family.Type}
			}

			for _, metric := range family.GetMetric() {
				labels := make([]*dto.LabelPair, 0, len(metric.GetLabel()))
				for _, label := range metric.GetLabel() {
					if label.GetName() == labelChainID || label.GetName() == labelImage {
						continue
					}

					labels = append(labels, &dto.LabelPair{
						Name:  proto.String(label.GetName()),
						Value: proto.String(label.GetValue()),
					})
				}

				slices.SortFunc(labels, func(a, b *dto.LabelPair) int {
					return cmp.Compare(a.GetName(), b.GetName())
				})

				var keyBuf strings.Builder
				for _, label := range labels {
					keyBuf.WriteString(label.GetName())
					keyBuf.WriteByte(0)
					keyBuf.WriteString(label.GetValue())
					keyBuf.WriteByte(0)
				}

				key := seriesKey{family: name, labels: keyBuf.String()}
				if mtype == dto.MetricType_GAUGE {
					g.accumulate(dst, mtype, key, labels, metric, nil)
				} else if g.accumulate(dst, mtype, key, labels, metric, prev[key]) {
					next[key] = proto.CloneOf(metric)
				}
			}
		}

		g.last[scrape.id] = next
	}

	byName := make(map[string]*dto.MetricFamily, len(g.families)+len(gaugeFamilies))
	appendSet := func(meta map[string]*dto.MetricFamily, series map[seriesKey]*dto.Metric) {
		keys := slices.SortedFunc(maps.Keys(series), func(a, b seriesKey) int {
			return cmp.Or(cmp.Compare(a.family, b.family), cmp.Compare(a.labels, b.labels))
		})
		for _, key := range keys {
			family, ok := byName[key.family]
			if !ok {
				info := meta[key.family]
				family = &dto.MetricFamily{Name: info.Name, Help: info.Help, Type: info.Type}
				byName[key.family] = family
			}

			family.Metric = append(family.Metric, proto.CloneOf(series[key]))
		}
	}

	appendSet(g.families, g.totals)
	appendSet(gaugeFamilies, gauges)

	return slices.SortedFunc(maps.Values(byName), func(a, b *dto.MetricFamily) int {
		return cmp.Compare(a.GetName(), b.GetName())
	})
}

// accumulate folds cur (or its monotonic delta from prev for COUNTER and
// HISTOGRAM) into dst[key], returning false when cur is invalid or has
// incompatible histogram bucket bounds.
func (g *metricsGatherer) accumulate(
	dst map[seriesKey]*dto.Metric,
	mtype dto.MetricType,
	key seriesKey,
	labels []*dto.LabelPair,
	cur, prev *dto.Metric,
) bool {
	switch mtype {
	case dto.MetricType_GAUGE:
		if cur.GetGauge() == nil || math.IsNaN(cur.GetGauge().GetValue()) {
			return false
		}

		target, ok := dst[key]
		if !ok {
			target = &dto.Metric{Label: labels, Gauge: &dto.Gauge{Value: proto.Float64(0)}}
			dst[key] = target
		}

		*target.Gauge.Value += cur.GetGauge().GetValue()
		return true

	case dto.MetricType_COUNTER:
		if cur.GetCounter() == nil || math.IsNaN(cur.GetCounter().GetValue()) || cur.GetCounter().GetValue() < 0 {
			return false
		}

		val := cur.GetCounter().GetValue()
		delta := val
		if prev != nil && val >= prev.GetCounter().GetValue() {
			delta = val - prev.GetCounter().GetValue()
		}

		target, ok := dst[key]
		if !ok {
			target = &dto.Metric{Label: labels, Counter: &dto.Counter{Value: proto.Float64(0)}}
			dst[key] = target
		}

		*target.Counter.Value += delta
		return true

	case dto.MetricType_HISTOGRAM:
		hist := cur.GetHistogram()
		if hist == nil || math.IsNaN(hist.GetSampleSum()) || hist.GetSampleSum() < 0 {
			return false
		}

		for _, bucket := range hist.GetBucket() {
			if math.IsNaN(bucket.GetUpperBound()) {
				return false
			}
		}

		target, ok := dst[key]
		if !ok {
			buckets := make([]*dto.Bucket, len(hist.GetBucket()))
			for i, bucket := range hist.GetBucket() {
				buckets[i] = &dto.Bucket{
					UpperBound:      proto.Float64(bucket.GetUpperBound()),
					CumulativeCount: proto.Uint64(0),
				}
			}

			target = &dto.Metric{
				Label: labels,
				Histogram: &dto.Histogram{
					SampleCount: proto.Uint64(0),
					SampleSum:   proto.Float64(0),
					Bucket:      buckets,
				},
			}
			dst[key] = target
		} else if !slices.EqualFunc(target.Histogram.GetBucket(), hist.GetBucket(), func(x, y *dto.Bucket) bool {
			return x.GetUpperBound() == y.GetUpperBound()
		}) {
			return false
		}

		var prevHist *dto.Histogram
		if prev != nil {
			p := prev.GetHistogram()
			if p.GetSampleCount() <= hist.GetSampleCount() &&
				p.GetSampleSum() <= hist.GetSampleSum() &&
				slices.EqualFunc(p.GetBucket(), hist.GetBucket(), func(x, y *dto.Bucket) bool {
					return x.GetUpperBound() == y.GetUpperBound() && x.GetCumulativeCount() <= y.GetCumulativeCount()
				}) {
				prevHist = p
			}
		}

		*target.Histogram.SampleCount += hist.GetSampleCount() - prevHist.GetSampleCount()
		*target.Histogram.SampleSum += hist.GetSampleSum() - prevHist.GetSampleSum()
		for i, bucket := range hist.GetBucket() {
			var prevCount uint64
			if prevHist != nil {
				prevCount = prevHist.GetBucket()[i].GetCumulativeCount()
			}

			*target.Histogram.Bucket[i].CumulativeCount += bucket.GetCumulativeCount() - prevCount
		}

		return true

	default:
		return false
	}
}
