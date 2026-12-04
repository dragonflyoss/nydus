/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package fs

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/assert"
	"go.uber.org/mock/gomock"
	"google.golang.org/protobuf/proto"

	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/config"
	drivermocks "github.com/dragonflyoss/nydus/nydus-snapshotter/internal/fs/driver/mocks"
	keychainmocks "github.com/dragonflyoss/nydus/nydus-snapshotter/internal/keychain/mocks"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/nydusd"
	nydusdmocks "github.com/dragonflyoss/nydus/nydus-snapshotter/internal/nydusd/mocks"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/registry"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/store"
	systemdmocks "github.com/dragonflyoss/nydus/nydus-snapshotter/internal/systemd/mocks"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/util/kmutex"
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

func TestFileSystem_Gather(t *testing.T) {
	tests := []struct {
		name    string
		records []*store.Daemon
		closed  bool
		mock    func(m, other *nydusdmocks.MockClientMockRecorder)
		expect  func(t *testing.T, families []*dto.MetricFamily, values map[string]float64, err error)
	}{
		{
			name:    "label the metrics of every daemon",
			records: []*store.Daemon{mockRecord, mockOtherRecord},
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
					mockRecord.ChainID + " " + mockRecord.ImageRef:           3,
					mockOtherRecord.ChainID + " " + mockOtherRecord.ImageRef: 5,
				}, values)
			},
		},
		{
			name:    "leave out a daemon that does not answer",
			records: []*store.Daemon{mockRecord, mockOtherRecord},
			mock: func(m, other *nydusdmocks.MockClientMockRecorder) {
				m.GetMetrics(gomock.Any()).Return(mockCounterFamilies(3), nil).Times(1)
				other.GetMetrics(gomock.Any()).Return(nil, errors.New("foo")).Times(1)
			},
			expect: func(t *testing.T, families []*dto.MetricFamily, values map[string]float64, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.Len(families, 1)
				assert.Equal(map[string]float64{mockRecord.ChainID + " " + mockRecord.ImageRef: 3}, values)
			},
		},
		{
			name:    "keep the family of the first daemon when two disagree on its type",
			records: []*store.Daemon{mockRecord, mockOtherRecord},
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
				assert.Equal(map[string]float64{mockRecord.ChainID + " " + mockRecord.ImageRef: 3}, values)
			},
		},
		{
			name:    "return the families sorted by name",
			records: []*store.Daemon{mockRecord},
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
			name:    "replace conflicting chain_id and image labels on a daemon metric",
			records: []*store.Daemon{mockRecord},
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
					mockRecord.ChainID + " " + mockRecord.ImageRef + " ondemand": 7,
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
			name:    "records that cannot be read",
			records: []*store.Daemon{mockRecord},
			closed:  true,
			mock:    func(m, other *nydusdmocks.MockClientMockRecorder) {},
			expect: func(t *testing.T, families []*dto.MetricFamily, values map[string]float64, err error) {
				assert := assert.New(t)
				assert.Error(err)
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

			root := t.TempDir()
			cfg := config.New()
			cfg.RootDir = filepath.Join(root, "lib")
			cfg.RuntimeDir = filepath.Join(root, "run")
			cfg.Registry.ConfigPath = ""
			cfg.Nydusd.Binary = filepath.Join(root, "nydus")
			cfg.Nydusd.MountTimeout = 2 * time.Second
			cfg.Cgroup = config.CgroupConfig{Slice: config.DefaultCgroupSlice}
			assert.NoError(t, os.CopyFS(root, mockRootFS))
			assert.NoError(t, os.MkdirAll(cfg.CacheDir(), 0o700))

			s, err := store.New(filepath.Join(root, "nydusd.db"))
			assert.NoError(t, err)
			t.Cleanup(func() { s.Close() })

			f := &fileSystem{
				systemd:  systemdmocks.NewMockSystemd(ctl),
				store:    s,
				keychain: keychainmocks.NewMockKeychain(ctl),
				hosts:    registry.NewHosts(""),
				driver:   drivermocks.NewMockDriver(ctl),
				newDaemonClient: func(socket string) nydusd.Client {
					if socket == mockOtherRecord.SocketPath {
						return other
					}

					return client
				},
				daemonLocker: kmutex.New(),
			}
			f.cfg.Store(cfg)

			for _, record := range tc.records {
				assert.NoError(t, f.store.PutDaemon(record))
			}

			if tc.closed {
				assert.NoError(t, f.store.Close())
			}

			families, err := f.Gather()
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
