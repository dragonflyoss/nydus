/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package metrics

import (
	"runtime"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/assert"

	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/version"
)

func TestVersionGauge(t *testing.T) {
	assert := assert.New(t)
	families, err := prometheus.DefaultGatherer.Gather()
	assert.NoError(err)

	var family *dto.MetricFamily
	for _, candidate := range families {
		if candidate.GetName() == "nydus_snapshotter_version" {
			family = candidate
			break
		}
	}

	if !assert.NotNil(family) || !assert.Len(family.GetMetric(), 1) {
		return
	}

	metric := family.GetMetric()[0]
	assert.Equal(float64(1), metric.GetGauge().GetValue())

	labels := make(map[string]string, len(metric.GetLabel()))
	for _, pair := range metric.GetLabel() {
		labels[pair.GetName()] = pair.GetValue()
	}

	assert.Equal(map[string]string{
		labelGitVersion: version.GitVersion,
		labelGitCommit:  version.GitCommit,
		labelPlatform:   runtime.GOOS + "/" + runtime.GOARCH,
		labelBuildTime:  version.BuildTime,
	}, labels)
}
