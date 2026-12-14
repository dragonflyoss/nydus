/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package fs

import (
	"errors"
	"math"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/assert"
	"go.uber.org/mock/gomock"
	"google.golang.org/protobuf/proto"

	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/cgroup"
	cgroupmocks "github.com/dragonflyoss/nydus/nydus-snapshotter/internal/cgroup/mocks"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/config"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/nydusd"
	nydusdmocks "github.com/dragonflyoss/nydus/nydus-snapshotter/internal/nydusd/mocks"
)

func mockCounterFamilies(value float64) map[string]*dto.MetricFamily {
	return map[string]*dto.MetricFamily{
		"nydus_backend_read_total": {
			Name:   proto.String("nydus_backend_read_total"),
			Help:   proto.String("Backend reads."),
			Type:   dto.MetricType_COUNTER.Enum(),
			Metric: []*dto.Metric{{Counter: &dto.Counter{Value: proto.Float64(value)}}},
		},
	}
}

func mockLabeledCounterFamily(name string, labels map[string]string, value float64) *dto.MetricFamily {
	pairs := make([]*dto.LabelPair, 0, len(labels))
	for k, v := range labels {
		pairs = append(pairs, &dto.LabelPair{Name: proto.String(k), Value: proto.String(v)})
	}

	return &dto.MetricFamily{
		Name:   proto.String(name),
		Help:   proto.String("help " + name),
		Type:   dto.MetricType_COUNTER.Enum(),
		Metric: []*dto.Metric{{Label: pairs, Counter: &dto.Counter{Value: proto.Float64(value)}}},
	}
}

func mockGaugeFamily(name string, labels map[string]string, value float64) *dto.MetricFamily {
	pairs := make([]*dto.LabelPair, 0, len(labels))
	for k, v := range labels {
		pairs = append(pairs, &dto.LabelPair{Name: proto.String(k), Value: proto.String(v)})
	}

	return &dto.MetricFamily{
		Name:   proto.String(name),
		Help:   proto.String("help " + name),
		Type:   dto.MetricType_GAUGE.Enum(),
		Metric: []*dto.Metric{{Label: pairs, Gauge: &dto.Gauge{Value: proto.Float64(value)}}},
	}
}

func mockHistogramFamily(name string, labels map[string]string, count uint64, sum float64, bounds []float64, counts []uint64) *dto.MetricFamily {
	pairs := make([]*dto.LabelPair, 0, len(labels))
	for k, v := range labels {
		pairs = append(pairs, &dto.LabelPair{Name: proto.String(k), Value: proto.String(v)})
	}

	buckets := make([]*dto.Bucket, len(bounds))
	for i := range bounds {
		buckets[i] = &dto.Bucket{
			UpperBound:      proto.Float64(bounds[i]),
			CumulativeCount: proto.Uint64(counts[i]),
		}
	}

	return &dto.MetricFamily{
		Name: proto.String(name),
		Help: proto.String("help " + name),
		Type: dto.MetricType_HISTOGRAM.Enum(),
		Metric: []*dto.Metric{{
			Label: pairs,
			Histogram: &dto.Histogram{
				SampleCount: proto.Uint64(count),
				SampleSum:   proto.Float64(sum),
				Bucket:      buckets,
			},
		}},
	}
}

func newTestMetricsGatherer(
	t *testing.T,
	mockCgroup *cgroupmocks.MockCgroup,
	client, other nydusd.Client,
	imageRefs map[string]string,
) *metricsGatherer {
	t.Helper()

	cfg := config.New()
	cfg.RuntimeDir = filepath.Join(t.TempDir(), "run")
	var cfgPtr atomic.Pointer[config.Config]
	cfgPtr.Store(cfg)

	var refs sync.Map
	for chainID, ref := range imageRefs {
		refs.Store(chainID, ref)
	}

	otherSocket := cfg.DaemonSocketPath(mockOtherID)
	return newMetricsGatherer(&cfgPtr, mockCgroup, &refs, func(socket string) nydusd.Client {
		if socket == otherSocket {
			return other
		}

		return client
	})
}

func TestMetricsGatherer_Gather(t *testing.T) {
	tests := []struct {
		name    string
		states  map[string]cgroup.State
		listErr error
		mock    func(m, other *nydusdmocks.MockClientMockRecorder)
		expect  func(t *testing.T, families []*dto.MetricFamily, err error)
	}{
		{
			name:   "aggregate counters across daemons without chain_id or image",
			states: map[string]cgroup.State{mockName: cgroup.StateActive, mockOtherName: cgroup.StateActive},
			mock: func(m, other *nydusdmocks.MockClientMockRecorder) {
				m.GetMetrics(gomock.Any()).Return(mockCounterFamilies(3), nil).Times(1)
				other.GetMetrics(gomock.Any()).Return(mockCounterFamilies(5), nil).Times(1)
			},
			expect: func(t *testing.T, families []*dto.MetricFamily, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				if assert.Len(families, 1) {
					assert.Equal("nydus_backend_read_total", families[0].GetName())
					assert.Equal(dto.MetricType_COUNTER, families[0].GetType())
					assert.Len(families[0].GetMetric(), 1)
					assert.Empty(families[0].GetMetric()[0].GetLabel())
					assert.Equal(float64(8), families[0].GetMetric()[0].GetCounter().GetValue())
				}
			},
		},
		{
			name:   "skip a daemon that does not answer",
			states: map[string]cgroup.State{mockName: cgroup.StateActive, mockOtherName: cgroup.StateActive},
			mock: func(m, other *nydusdmocks.MockClientMockRecorder) {
				m.GetMetrics(gomock.Any()).Return(mockCounterFamilies(3), nil).Times(1)
				other.GetMetrics(gomock.Any()).Return(nil, errors.New("foo")).Times(1)
			},
			expect: func(t *testing.T, families []*dto.MetricFamily, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				if assert.Len(families, 1) {
					assert.Equal(float64(3), families[0].GetMetric()[0].GetCounter().GetValue())
				}
			},
		},
		{
			name:   "return the aggregated families sorted by name",
			states: map[string]cgroup.State{mockName: cgroup.StateActive},
			mock: func(m, other *nydusdmocks.MockClientMockRecorder) {
				families := map[string]*dto.MetricFamily{}
				for _, name := range []string{"nydus_e", "nydus_c", "nydus_a", "nydus_d", "nydus_b", "nydus_f"} {
					families[name] = mockLabeledCounterFamily(name, nil, 1)
				}

				m.GetMetrics(gomock.Any()).Return(families, nil).Times(1)
			},
			expect: func(t *testing.T, families []*dto.MetricFamily, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				names := make([]string, 0, len(families))
				for _, family := range families {
					names = append(names, family.GetName())
				}

				assert.Equal([]string{"nydus_a", "nydus_b", "nydus_c", "nydus_d", "nydus_e", "nydus_f"}, names)
			},
		},
		{
			name: "no daemon",
			mock: func(m, other *nydusdmocks.MockClientMockRecorder) {},
			expect: func(t *testing.T, families []*dto.MetricFamily, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.Empty(families)
			},
		},
		{
			name:    "daemons that cannot be listed",
			listErr: errors.New("foo"),
			mock:    func(m, other *nydusdmocks.MockClientMockRecorder) {},
			expect: func(t *testing.T, families []*dto.MetricFamily, err error) {
				assert := assert.New(t)
				assert.EqualError(err, "foo")
				assert.Nil(families)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctl := gomock.NewController(t)
			defer ctl.Finish()
			client := nydusdmocks.NewMockClient(ctl)
			other := nydusdmocks.NewMockClient(ctl)
			tc.mock(client.EXPECT(), other.EXPECT())

			mockCgroup := cgroupmocks.NewMockCgroup(ctl)
			mockCgroup.EXPECT().List(gomock.Any(), daemonNamePrefix).Return(tc.states, tc.listErr).Times(1)

			g := newTestMetricsGatherer(t, mockCgroup, client, other, nil)
			families, err := g.Gather()
			tc.expect(t, families, err)
		})
	}
}

func TestMetricsGatherer_GatherDaemons(t *testing.T) {
	tests := []struct {
		name      string
		states    map[string]cgroup.State
		listErr   error
		imageRefs map[string]string
		mock      func(m, other *nydusdmocks.MockClientMockRecorder)
		expect    func(t *testing.T, families []*dto.MetricFamily, values map[string]float64, err error)
	}{
		{
			name:   "label the metrics of every daemon",
			states: map[string]cgroup.State{mockName: cgroup.StateActive, mockOtherName: cgroup.StateActive},
			imageRefs: map[string]string{
				mockChainID:      mockImageRef,
				mockOtherChainID: mockOtherImageRef,
			},
			mock: func(m, other *nydusdmocks.MockClientMockRecorder) {
				m.GetMetrics(gomock.Any()).Return(mockCounterFamilies(3), nil).Times(1)
				other.GetMetrics(gomock.Any()).Return(mockCounterFamilies(5), nil).Times(1)
			},
			expect: func(t *testing.T, families []*dto.MetricFamily, values map[string]float64, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.Len(families, 1)
				assert.Equal("nydus_backend_read_total", families[0].GetName())
				assert.Equal(dto.MetricType_COUNTER, families[0].GetType())
				assert.Equal(map[string]float64{
					mockChainID + " " + mockImageRef:           3,
					mockOtherChainID + " " + mockOtherImageRef: 5,
				}, values)
			},
		},
		{
			name:   "leave out a daemon that does not answer",
			states: map[string]cgroup.State{mockName: cgroup.StateActive, mockOtherName: cgroup.StateActive},
			imageRefs: map[string]string{
				mockChainID:      mockImageRef,
				mockOtherChainID: mockOtherImageRef,
			},
			mock: func(m, other *nydusdmocks.MockClientMockRecorder) {
				m.GetMetrics(gomock.Any()).Return(mockCounterFamilies(3), nil).Times(1)
				other.GetMetrics(gomock.Any()).Return(nil, errors.New("foo")).Times(1)
			},
			expect: func(t *testing.T, families []*dto.MetricFamily, values map[string]float64, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.Len(families, 1)
				assert.Equal(map[string]float64{mockChainID + " " + mockImageRef: 3}, values)
			},
		},
		{
			name:   "keep the family of the first daemon when two disagree on its type",
			states: map[string]cgroup.State{mockName: cgroup.StateActive, mockOtherName: cgroup.StateActive},
			imageRefs: map[string]string{
				mockChainID:      mockImageRef,
				mockOtherChainID: mockOtherImageRef,
			},
			mock: func(m, other *nydusdmocks.MockClientMockRecorder) {
				m.GetMetrics(gomock.Any()).Return(mockCounterFamilies(3), nil).Times(1)
				other.GetMetrics(gomock.Any()).Return(map[string]*dto.MetricFamily{
					"nydus_backend_read_total": {
						Name:   proto.String("nydus_backend_read_total"),
						Type:   dto.MetricType_GAUGE.Enum(),
						Metric: []*dto.Metric{{Gauge: &dto.Gauge{Value: proto.Float64(5)}}},
					},
				}, nil).Times(1)
			},
			expect: func(t *testing.T, families []*dto.MetricFamily, values map[string]float64, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.Len(families, 1)
				assert.Equal(map[string]float64{mockChainID + " " + mockImageRef: 3}, values)
			},
		},
		{
			name:      "return the families sorted by name",
			states:    map[string]cgroup.State{mockName: cgroup.StateActive},
			imageRefs: map[string]string{mockChainID: mockImageRef},
			mock: func(m, other *nydusdmocks.MockClientMockRecorder) {
				families := map[string]*dto.MetricFamily{}
				for _, name := range []string{"nydus_e", "nydus_c", "nydus_a", "nydus_d", "nydus_b", "nydus_f"} {
					families[name] = &dto.MetricFamily{Name: proto.String(name), Type: dto.MetricType_COUNTER.Enum()}
				}

				m.GetMetrics(gomock.Any()).Return(families, nil).Times(1)
			},
			expect: func(t *testing.T, families []*dto.MetricFamily, values map[string]float64, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				names := make([]string, 0, len(families))
				for _, family := range families {
					names = append(names, family.GetName())
				}

				assert.Equal([]string{"nydus_a", "nydus_b", "nydus_c", "nydus_d", "nydus_e", "nydus_f"}, names)
			},
		},
		{
			name:      "replace conflicting chain_id and image labels on a daemon metric",
			states:    map[string]cgroup.State{mockName: cgroup.StateActive},
			imageRefs: map[string]string{mockChainID: mockImageRef},
			mock: func(m, other *nydusdmocks.MockClientMockRecorder) {
				m.GetMetrics(gomock.Any()).Return(map[string]*dto.MetricFamily{
					"nydus_backend_read_total": {
						Name: proto.String("nydus_backend_read_total"),
						Help: proto.String("Backend reads."),
						Type: dto.MetricType_COUNTER.Enum(),
						Metric: []*dto.Metric{{
							Label: []*dto.LabelPair{
								{Name: proto.String("kind"), Value: proto.String("ondemand")},
								{Name: proto.String(labelChainID), Value: proto.String("stale")},
								{Name: proto.String(labelImage), Value: proto.String("stale")},
							},
							Counter: &dto.Counter{Value: proto.Float64(7)},
						}},
					},
				}, nil).Times(1)
			},
			expect: func(t *testing.T, families []*dto.MetricFamily, values map[string]float64, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.Len(families, 1)
				assert.Equal(map[string]float64{
					mockChainID + " " + mockImageRef + " ondemand": 7,
				}, values)
			},
		},
		{
			name: "no daemon",
			mock: func(m, other *nydusdmocks.MockClientMockRecorder) {},
			expect: func(t *testing.T, families []*dto.MetricFamily, values map[string]float64, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.Empty(families)
			},
		},
		{
			name:    "daemons that cannot be listed",
			listErr: errors.New("foo"),
			mock:    func(m, other *nydusdmocks.MockClientMockRecorder) {},
			expect: func(t *testing.T, families []*dto.MetricFamily, values map[string]float64, err error) {
				assert := assert.New(t)
				assert.EqualError(err, "foo")
				assert.Nil(families)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctl := gomock.NewController(t)
			defer ctl.Finish()
			client := nydusdmocks.NewMockClient(ctl)
			other := nydusdmocks.NewMockClient(ctl)
			tc.mock(client.EXPECT(), other.EXPECT())

			mockCgroup := cgroupmocks.NewMockCgroup(ctl)
			mockCgroup.EXPECT().List(gomock.Any(), daemonNamePrefix).Return(tc.states, tc.listErr).Times(1)

			g := newTestMetricsGatherer(t, mockCgroup, client, other, tc.imageRefs)
			families, err := g.GatherDaemons()
			values := map[string]float64{}
			for _, family := range families {
				for _, metric := range family.GetMetric() {
					labels := make([]string, 0, len(metric.GetLabel()))
					for _, label := range metric.GetLabel() {
						labels = append(labels, label.GetValue())
					}

					values[strings.Join(labels, " ")] = metric.GetCounter().GetValue()
				}
			}

			tc.expect(t, families, values, err)
		})
	}
}

func TestMetricsGatherer_ConcurrentGatherAndGatherDaemons(t *testing.T) {
	assert := assert.New(t)
	ctl := gomock.NewController(t)
	defer ctl.Finish()

	client := nydusdmocks.NewMockClient(ctl)
	client.EXPECT().GetMetrics(gomock.Any()).DoAndReturn(func(any) (map[string]*dto.MetricFamily, error) {
		time.Sleep(20 * time.Millisecond)
		return mockCounterFamilies(7), nil
	}).Times(1)

	mockCgroup := cgroupmocks.NewMockCgroup(ctl)
	mockCgroup.EXPECT().List(gomock.Any(), daemonNamePrefix).Return(
		map[string]cgroup.State{mockName: cgroup.StateActive}, nil,
	).Times(1)

	g := newTestMetricsGatherer(t, mockCgroup, client, nydusdmocks.NewMockClient(ctl), map[string]string{
		mockChainID: mockImageRef,
	})

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		families, err := g.Gather()
		assert.NoError(err)
		if assert.Len(families, 1) {
			assert.Empty(families[0].GetMetric()[0].GetLabel())
			assert.Equal(float64(7), families[0].GetMetric()[0].GetCounter().GetValue())
		}
	}()
	go func() {
		defer wg.Done()
		families, err := g.GatherDaemons()
		assert.NoError(err)
		if assert.Len(families, 1) {
			assert.Len(families[0].GetMetric()[0].GetLabel(), 2)
			assert.Equal(float64(7), families[0].GetMetric()[0].GetCounter().GetValue())
		}
	}()
	wg.Wait()
}

func TestMetricsGatherer_aggregate(t *testing.T) {
	idA := daemonID("aa")
	idB := daemonID("bb")
	bounds := []float64{1, 2, 4}

	tests := []struct {
		name   string
		rounds [][]daemonScrape
		expect func(t *testing.T, g *metricsGatherer, rounds [][]*dto.MetricFamily)
	}{
		{
			name: "sum counters, gauges, and histograms across daemons without chain_id or image",
			rounds: [][]daemonScrape{
				{
					{
						id: idA,
						families: map[string]*dto.MetricFamily{
							"nydus_backend_read_total": mockLabeledCounterFamily("nydus_backend_read_total", map[string]string{
								"type":       "ondemand",
								"source":     "dragonfly",
								labelChainID: "stale-a",
								labelImage:   "img-a",
							}, 3),
							"nydus_cache_bytes": mockGaugeFamily("nydus_cache_bytes", map[string]string{"status": "cached"}, 100),
							"nydus_fs_op_duration_milliseconds": mockHistogramFamily(
								"nydus_fs_op_duration_milliseconds",
								map[string]string{"operation": "read"},
								2, 3.5, bounds, []uint64{1, 2, 2},
							),
						},
					},
					{
						id: idB,
						families: map[string]*dto.MetricFamily{
							"nydus_backend_read_total": mockLabeledCounterFamily("nydus_backend_read_total", map[string]string{
								"type":   "ondemand",
								"source": "dragonfly",
							}, 5),
							"nydus_cache_bytes": mockGaugeFamily("nydus_cache_bytes", map[string]string{"status": "cached"}, 250),
							"nydus_fs_op_duration_milliseconds": mockHistogramFamily(
								"nydus_fs_op_duration_milliseconds",
								map[string]string{"operation": "read"},
								3, 6.5, bounds, []uint64{0, 1, 3},
							),
						},
					},
				},
			},
			expect: func(t *testing.T, _ *metricsGatherer, rounds [][]*dto.MetricFamily) {
				assert := assert.New(t)
				families := rounds[0]
				if !assert.Len(families, 3) {
					return
				}

				assert.Equal("nydus_backend_read_total", families[0].GetName())
				assert.Len(families[0].GetMetric(), 1)
				assert.Equal(float64(8), families[0].GetMetric()[0].GetCounter().GetValue())
				assert.Equal([]*dto.LabelPair{
					{Name: proto.String("source"), Value: proto.String("dragonfly")},
					{Name: proto.String("type"), Value: proto.String("ondemand")},
				}, families[0].GetMetric()[0].GetLabel())

				assert.Equal("nydus_cache_bytes", families[1].GetName())
				assert.Len(families[1].GetMetric(), 1)
				assert.Equal(float64(350), families[1].GetMetric()[0].GetGauge().GetValue())

				assert.Equal("nydus_fs_op_duration_milliseconds", families[2].GetName())
				hist := families[2].GetMetric()[0].GetHistogram()
				assert.Equal(uint64(5), hist.GetSampleCount())
				assert.Equal(float64(10), hist.GetSampleSum())
				assert.Len(hist.GetBucket(), 3)
				assert.Equal(uint64(1), hist.GetBucket()[0].GetCumulativeCount())
				assert.Equal(uint64(3), hist.GetBucket()[1].GetCumulativeCount())
				assert.Equal(uint64(5), hist.GetBucket()[2].GetCumulativeCount())
			},
		},
		{
			name: "preserve counter and histogram monotonicity when a daemon exits and prune its snapshot",
			rounds: [][]daemonScrape{
				{
					{
						id: idA,
						families: map[string]*dto.MetricFamily{
							"nydus_fs_op_total": mockLabeledCounterFamily("nydus_fs_op_total", map[string]string{"operation": "read"}, 100),
							"nydus_cache_bytes": mockGaugeFamily("nydus_cache_bytes", map[string]string{"status": "cached"}, 400),
							"nydus_fs_op_duration_milliseconds": mockHistogramFamily(
								"nydus_fs_op_duration_milliseconds",
								map[string]string{"operation": "read"},
								4, 8, bounds, []uint64{1, 3, 4},
							),
						},
					},
					{
						id: idB,
						families: map[string]*dto.MetricFamily{
							"nydus_fs_op_total": mockLabeledCounterFamily("nydus_fs_op_total", map[string]string{"operation": "read"}, 50),
							"nydus_cache_bytes": mockGaugeFamily("nydus_cache_bytes", map[string]string{"status": "cached"}, 200),
							"nydus_fs_op_duration_milliseconds": mockHistogramFamily(
								"nydus_fs_op_duration_milliseconds",
								map[string]string{"operation": "read"},
								2, 4, bounds, []uint64{1, 1, 2},
							),
						},
					},
				},
				{
					{
						id: idB,
						families: map[string]*dto.MetricFamily{
							"nydus_fs_op_total": mockLabeledCounterFamily("nydus_fs_op_total", map[string]string{"operation": "read"}, 65),
							"nydus_cache_bytes": mockGaugeFamily("nydus_cache_bytes", map[string]string{"status": "cached"}, 220),
							"nydus_fs_op_duration_milliseconds": mockHistogramFamily(
								"nydus_fs_op_duration_milliseconds",
								map[string]string{"operation": "read"},
								3, 5.5, bounds, []uint64{1, 2, 3},
							),
						},
					},
				},
				nil,
			},
			expect: func(t *testing.T, g *metricsGatherer, rounds [][]*dto.MetricFamily) {
				assert := assert.New(t)
				assert.Empty(g.last)

				assert.Equal(float64(150), rounds[0][2].GetMetric()[0].GetCounter().GetValue())
				assert.Equal(float64(600), rounds[0][0].GetMetric()[0].GetGauge().GetValue())

				assert.Equal(float64(165), rounds[1][2].GetMetric()[0].GetCounter().GetValue())
				assert.Equal(float64(220), rounds[1][0].GetMetric()[0].GetGauge().GetValue())
				hist1 := rounds[1][1].GetMetric()[0].GetHistogram()
				assert.Equal(uint64(7), hist1.GetSampleCount())
				assert.Equal(float64(13.5), hist1.GetSampleSum())
				assert.Equal(uint64(2), hist1.GetBucket()[0].GetCumulativeCount())
				assert.Equal(uint64(5), hist1.GetBucket()[1].GetCumulativeCount())
				assert.Equal(uint64(7), hist1.GetBucket()[2].GetCumulativeCount())

				if assert.Len(rounds[2], 2) {
					assert.Equal("nydus_fs_op_duration_milliseconds", rounds[2][0].GetName())
					assert.Equal(uint64(7), rounds[2][0].GetMetric()[0].GetHistogram().GetSampleCount())
					assert.Equal("nydus_fs_op_total", rounds[2][1].GetName())
					assert.Equal(float64(165), rounds[2][1].GetMetric()[0].GetCounter().GetValue())
				}
			},
		},
		{
			name: "recover exact delta after an active daemon misses one scrape",
			rounds: [][]daemonScrape{
				{
					{
						id:       idA,
						families: map[string]*dto.MetricFamily{"nydus_fs_op_total": mockLabeledCounterFamily("nydus_fs_op_total", nil, 100)},
					},
				},
				{
					{id: idA, families: nil},
				},
				{
					{
						id:       idA,
						families: map[string]*dto.MetricFamily{"nydus_fs_op_total": mockLabeledCounterFamily("nydus_fs_op_total", nil, 130)},
					},
				},
			},
			expect: func(t *testing.T, g *metricsGatherer, rounds [][]*dto.MetricFamily) {
				assert := assert.New(t)
				assert.Len(g.last, 1)
				assert.Equal(float64(100), rounds[0][0].GetMetric()[0].GetCounter().GetValue())
				assert.Equal(float64(100), rounds[1][0].GetMetric()[0].GetCounter().GetValue())
				assert.Equal(float64(130), rounds[2][0].GetMetric()[0].GetCounter().GetValue())
			},
		},
		{
			name: "handle daemon restart with same id as counter and histogram reset",
			rounds: [][]daemonScrape{
				{
					{
						id: idA,
						families: map[string]*dto.MetricFamily{
							"nydus_fs_op_total": mockLabeledCounterFamily("nydus_fs_op_total", nil, 100),
							"nydus_fs_op_duration_milliseconds": mockHistogramFamily(
								"nydus_fs_op_duration_milliseconds", nil, 5, 10, bounds, []uint64{1, 3, 5},
							),
						},
					},
				},
				{
					{
						id: idA,
						families: map[string]*dto.MetricFamily{
							"nydus_fs_op_total": mockLabeledCounterFamily("nydus_fs_op_total", nil, 12),
							"nydus_fs_op_duration_milliseconds": mockHistogramFamily(
								"nydus_fs_op_duration_milliseconds", nil, 2, 3, bounds, []uint64{1, 1, 2},
							),
						},
					},
				},
			},
			expect: func(t *testing.T, _ *metricsGatherer, rounds [][]*dto.MetricFamily) {
				assert := assert.New(t)
				assert.Equal(float64(112), rounds[1][1].GetMetric()[0].GetCounter().GetValue())
				hist := rounds[1][0].GetMetric()[0].GetHistogram()
				assert.Equal(uint64(7), hist.GetSampleCount())
				assert.Equal(float64(13), hist.GetSampleSum())
				assert.Equal(uint64(2), hist.GetBucket()[0].GetCumulativeCount())
				assert.Equal(uint64(4), hist.GetBucket()[1].GetCumulativeCount())
				assert.Equal(uint64(7), hist.GetBucket()[2].GetCumulativeCount())
			},
		},
		{
			name: "ignore summary, type mismatch, bucket mismatch, and invalid values",
			rounds: [][]daemonScrape{
				{
					{
						id: idA,
						families: map[string]*dto.MetricFamily{
							"nydus_backend_read_total": mockLabeledCounterFamily("nydus_backend_read_total", nil, 5),
							"nydus_summary": {
								Name:   proto.String("nydus_summary"),
								Type:   dto.MetricType_SUMMARY.Enum(),
								Metric: []*dto.Metric{{Summary: &dto.Summary{SampleCount: proto.Uint64(1)}}},
							},
							"nydus_fs_op_duration_milliseconds": mockHistogramFamily(
								"nydus_fs_op_duration_milliseconds", nil, 2, 3, []float64{1, 2}, []uint64{1, 2},
							),
							"nydus_invalid_counter": {
								Name: proto.String("nydus_invalid_counter"),
								Type: dto.MetricType_COUNTER.Enum(),
								Metric: []*dto.Metric{
									{Counter: &dto.Counter{Value: proto.Float64(-1)}},
									{Counter: &dto.Counter{Value: proto.Float64(math.NaN())}},
								},
							},
						},
					},
					{
						id: idB,
						families: map[string]*dto.MetricFamily{
							"nydus_backend_read_total": mockGaugeFamily("nydus_backend_read_total", nil, 99),
							"nydus_fs_op_duration_milliseconds": mockHistogramFamily(
								"nydus_fs_op_duration_milliseconds", nil, 10, 20, []float64{1, 4}, []uint64{5, 10},
							),
						},
					},
				},
			},
			expect: func(t *testing.T, _ *metricsGatherer, rounds [][]*dto.MetricFamily) {
				assert := assert.New(t)
				families := rounds[0]
				if !assert.Len(families, 2) {
					return
				}

				assert.Equal("nydus_backend_read_total", families[0].GetName())
				assert.Equal(dto.MetricType_COUNTER, families[0].GetType())
				assert.Equal(float64(5), families[0].GetMetric()[0].GetCounter().GetValue())

				assert.Equal("nydus_fs_op_duration_milliseconds", families[1].GetName())
				assert.Equal(uint64(2), families[1].GetMetric()[0].GetHistogram().GetSampleCount())
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			g := newMetricsGatherer(nil, nil, nil, nil)
			results := make([][]*dto.MetricFamily, 0, len(tc.rounds))
			for _, round := range tc.rounds {
				results = append(results, g.aggregate(round))
			}

			tc.expect(t, g, results)
		})
	}
}
