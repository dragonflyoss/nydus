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
	"slices"
	"time"

	"github.com/containerd/log"
	dto "github.com/prometheus/client_model/go"
	"google.golang.org/protobuf/proto"
	"k8s.io/client-go/util/workqueue"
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

// Gather returns the metrics of every recorded daemon, each labelled with the
// chain ID and the image of its daemon. Prometheus cannot reach the daemons'
// sockets, so the snapshotter serves their metrics beside its own. A daemon
// that does not answer is left out.
//
//	[1] list recorded daemons
//	    <root_dir>/nydusd.db ─▶ ListDaemons (return nil if empty)
//
//	[2] scrape /metrics in parallel (bounded by gatherTimeout & daemonGatherTimeout)
//	    GET /metrics ─▶ <runtime_dir>/nydusd/<chainID>.sock (skip failures)
//
//	[3] merge families & attach chain_id/image labels (first type wins)
//	    replace any conflicting labels & sort labels per metric
//
//	[4] return MetricFamilies sorted by name
func (f *fileSystem) Gather() ([]*dto.MetricFamily, error) {
	daemons, err := f.store.ListDaemons()
	if err != nil {
		return nil, err
	}

	if len(daemons) == 0 {
		return nil, nil
	}

	// A Gatherer takes no context, so the scrape is bounded here.
	ctx, cancel := context.WithTimeout(context.Background(), gatherTimeout)
	defer cancel()

	daemonFamilies := make([]map[string]*dto.MetricFamily, len(daemons))
	workqueue.ParallelizeUntil(ctx, maxConcurrentDaemons, len(daemons), func(i int) {
		daemonCtx, daemonCancel := context.WithTimeout(ctx, daemonGatherTimeout)
		defer daemonCancel()

		families, err := f.newDaemonClient(daemons[i].SocketPath).GetMetrics(daemonCtx)
		if err != nil {
			log.G(ctx).WithError(err).WithField("unit", daemons[i].Unit).Debug("skip the metrics of a daemon")
			return
		}

		daemonFamilies[i] = families
	})

	mergedFamilies := make(map[string]*dto.MetricFamily)
	for i, families := range daemonFamilies {
		if families == nil {
			continue
		}

		daemon := daemons[i]
		for name, family := range families {
			mergedFamily, ok := mergedFamilies[name]
			if !ok {
				mergedFamily = &dto.MetricFamily{Name: family.Name, Help: family.Help, Type: family.Type}
				mergedFamilies[name] = mergedFamily
			}

			// Daemons of two nydus versions may disagree on a family; the first
			// one read defines it.
			if mergedFamily.GetType() != family.GetType() {
				continue
			}

			for _, metric := range family.GetMetric() {
				metric.Label = slices.DeleteFunc(metric.Label, func(label *dto.LabelPair) bool {
					return label.GetName() == labelChainID || label.GetName() == labelImage
				})

				metric.Label = append(metric.Label,
					&dto.LabelPair{Name: proto.String(labelChainID), Value: proto.String(daemon.ChainID)},
					&dto.LabelPair{Name: proto.String(labelImage), Value: proto.String(daemon.ImageRef)},
				)

				slices.SortFunc(metric.Label, func(a, b *dto.LabelPair) int {
					return cmp.Compare(a.GetName(), b.GetName())
				})

				mergedFamily.Metric = append(mergedFamily.Metric, metric)
			}
		}
	}

	// A Gatherer returns its families sorted by name.
	return slices.SortedFunc(maps.Values(mergedFamilies), func(a, b *dto.MetricFamily) int {
		return cmp.Compare(a.GetName(), b.GetName())
	}), nil
}
