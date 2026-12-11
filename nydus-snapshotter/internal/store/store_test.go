/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package store

import (
	"path/filepath"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/containerd/errdefs"
	"github.com/stretchr/testify/assert"
	bolt "go.etcd.io/bbolt"
)

var (
	mockDaemon = &Daemon{
		ChainID:       "sha256:0000000000000000000000000000000000000000000000000000000000000001",
		Driver:        "fuse",
		ImageRef:      "registry.example.com/team/app:v1-nydus-v3",
		BootstrapPath: "/var/lib/nydus-snapshotter/nydusd/1/image.boot",
		Blobs:         []string{"a", "b"},
		Mountpoint:    "/var/lib/nydus-snapshotter/nydusd/1/mnt",
		SocketPath:    "/run/nydus-snapshotter/nydusd/1.sock",
		Unit:          "nydusd-1.service",
		CreatedAt:     time.Unix(1700000000, 0).UTC(),
	}

	mockTime = time.Unix(1800000000, 0).UTC()

	mockBlob = &Blob{
		ID:            "a",
		ContentLength: 4096,
		UsageCount:    2,
		PreheatedAt:   mockTime.Add(-time.Hour),
		FailedAt:      mockTime.Add(-2 * time.Hour),
		CreatedAt:     mockTime.Add(-3 * time.Hour),
		UpdatedAt:     mockTime,
	}
)

func TestStore_Daemons(t *testing.T) {
	tests := []struct {
		name   string
		expect func(t *testing.T, s Store)
	}{
		{
			name: "put and get daemon",
			expect: func(t *testing.T, s Store) {
				assert := assert.New(t)
				daemon := *mockDaemon
				assert.NoError(s.PutDaemon(&daemon))
				stored, err := s.GetDaemon(mockDaemon.ChainID)
				assert.NoError(err)
				assert.Equal(&daemon, stored)
				assert.Equal(mockDaemon.CreatedAt, stored.CreatedAt)
				assert.WithinDuration(time.Now(), stored.UpdatedAt, time.Minute)
			},
		},
		{
			name: "daemon does not exist",
			expect: func(t *testing.T, s Store) {
				assert := assert.New(t)
				_, err := s.GetDaemon(mockDaemon.ChainID)
				assert.ErrorIs(err, errdefs.ErrNotFound)
			},
		},
		{
			name: "list and delete daemons",
			expect: func(t *testing.T, s Store) {
				assert := assert.New(t)
				daemon := *mockDaemon
				assert.NoError(s.PutDaemon(&daemon))
				daemons, err := s.ListDaemons()
				assert.NoError(err)
				assert.Equal([]*Daemon{&daemon}, daemons)
				assert.NoError(s.DeleteDaemon(mockDaemon.ChainID))
				assert.NoError(s.DeleteDaemon(mockDaemon.ChainID))
				daemons, err = s.ListDaemons()
				assert.NoError(err)
				assert.Empty(daemons)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s, err := New(filepath.Join(t.TempDir(), "nydusd.db"))
			if !assert.NoError(t, err) {
				t.FailNow()
			}
			defer s.Close()
			tc.expect(t, s)
		})
	}
}

func TestStore_Blobs(t *testing.T) {
	tests := []struct {
		name   string
		expect func(t *testing.T, s Store)
	}{
		{
			name: "put and get blob",
			expect: func(t *testing.T, s Store) {
				assert := assert.New(t)
				assert.NoError(s.PutBlobs([]*Blob{mockBlob}))
				blob, err := s.GetBlob(mockBlob.ID)
				assert.NoError(err)
				assert.Equal(mockBlob, blob)
			},
		},
		{
			name: "blob does not exist",
			expect: func(t *testing.T, s Store) {
				assert := assert.New(t)
				_, err := s.GetBlob(mockBlob.ID)
				assert.ErrorIs(err, errdefs.ErrNotFound)
			},
		},
		{
			name: "replace a blob",
			expect: func(t *testing.T, s Store) {
				assert := assert.New(t)
				assert.NoError(s.PutBlobs([]*Blob{mockBlob}))
				assert.NoError(s.PutBlobs([]*Blob{{ID: mockBlob.ID, UsageCount: 3, UpdatedAt: mockTime.Add(time.Hour)}}))
				blob, err := s.GetBlob(mockBlob.ID)
				assert.NoError(err)
				assert.Equal(&Blob{ID: mockBlob.ID, UsageCount: 3, UpdatedAt: mockTime.Add(time.Hour)}, blob)
			},
		},
		{
			name: "list and delete blobs",
			expect: func(t *testing.T, s Store) {
				assert := assert.New(t)
				assert.NoError(s.PutBlobs([]*Blob{mockBlob, {ID: "b", UpdatedAt: mockTime}}))
				blobs, err := s.ListBlobs()
				assert.NoError(err)
				assert.Equal([]*Blob{mockBlob, {ID: "b", UpdatedAt: mockTime}}, blobs)
				assert.NoError(s.DeleteBlobs([]string{mockBlob.ID, "c"}))
				blobs, err = s.ListBlobs()
				assert.NoError(err)
				assert.Equal([]*Blob{{ID: "b", UpdatedAt: mockTime}}, blobs)
			},
		},
		{
			name: "blob without an ID",
			expect: func(t *testing.T, s Store) {
				assert := assert.New(t)
				assert.ErrorContains(s.PutBlobs([]*Blob{{UpdatedAt: mockTime}}), "put blob ")
				blobs, err := s.ListBlobs()
				assert.NoError(err)
				assert.Empty(blobs)
			},
		},
		{
			name: "update creates missing and modifies existing blobs atomically",
			expect: func(t *testing.T, s Store) {
				assert := assert.New(t)
				assert.NoError(s.PutBlobs([]*Blob{mockBlob}))
				assert.NoError(s.UpdateBlobs([]string{mockBlob.ID, "b"}, func(blob *Blob) {
					blob.UsageCount++
					blob.UpdatedAt = mockTime.Add(time.Hour)
				}))

				existing, err := s.GetBlob(mockBlob.ID)
				assert.NoError(err)
				assert.Equal(mockBlob.UsageCount+1, existing.UsageCount)
				assert.Equal(mockBlob.CreatedAt, existing.CreatedAt)
				assert.Equal(mockTime.Add(time.Hour), existing.UpdatedAt)

				created, err := s.GetBlob("b")
				assert.NoError(err)
				assert.Equal(uint64(1), created.UsageCount)
				assert.WithinDuration(time.Now(), created.CreatedAt, time.Minute)
				assert.Equal(mockTime.Add(time.Hour), created.UpdatedAt)
			},
		},
		{
			name: "update empty ids is a no-op",
			expect: func(t *testing.T, s Store) {
				assert := assert.New(t)
				assert.NoError(s.UpdateBlobs(nil, func(blob *Blob) {
					t.Fatal("should not be called")
				}))
			},
		},
		{
			name: "concurrent updates serialize atomically",
			expect: func(t *testing.T, s Store) {
				assert := assert.New(t)
				var wg sync.WaitGroup
				for range 16 {
					wg.Go(func() {
						assert.NoError(s.UpdateBlobs([]string{mockBlob.ID, "b"}, func(blob *Blob) {
							blob.UsageCount++
						}))
					})
				}
				wg.Wait()

				blobs, err := s.ListBlobs()
				assert.NoError(err)
				assert.Len(blobs, 2)
				assert.Equal(uint64(16), blobs[0].UsageCount)
				assert.Equal(uint64(16), blobs[1].UsageCount)
			},
		},
		{
			name: "blob that is a bucket",
			expect: func(t *testing.T, s Store) {
				assert := assert.New(t)
				assert.NoError(s.(*store).db.Update(func(tx *bolt.Tx) error {
					_, err := tx.Bucket(bucketKeyV1).Bucket(bucketKeyBlobs).CreateBucket([]byte("a"))
					return err
				}))
				assert.ErrorContains(s.DeleteBlobs([]string{"a"}), "delete blob a")
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s, err := New(filepath.Join(t.TempDir(), "nydusd.db"))
			if !assert.NoError(t, err) {
				t.FailNow()
			}
			defer s.Close()
			tc.expect(t, s)
		})
	}
}

func TestNew(t *testing.T) {
	tests := []struct {
		name    string
		prepare func(t *testing.T, path string)
		expect  func(t *testing.T, s Store, err error)
	}{
		{
			name: "reopen store",
			prepare: func(t *testing.T, path string) {
				s, err := New(path)
				if !assert.NoError(t, err) {
					t.FailNow()
				}

				daemon := *mockDaemon
				assert.NoError(t, s.PutDaemon(&daemon))
				assert.NoError(t, s.Close())
			},
			expect: func(t *testing.T, s Store, err error) {
				assert := assert.New(t)
				if !assert.NoError(err) {
					return
				}

				stored, err := s.GetDaemon(mockDaemon.ChainID)
				assert.NoError(err)
				daemon := *mockDaemon
				daemon.UpdatedAt = stored.UpdatedAt
				assert.Equal(&daemon, stored)
				assert.NoError(s.Close())
			},
		},
		{
			name: "store held by another process",
			prepare: func(t *testing.T, path string) {
				s, err := New(path)
				assert.NoError(t, err)
				t.Cleanup(func() { s.Close() })
			},
			expect: func(t *testing.T, s Store, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "timeout")
			},
		},
		{
			name: "read a newer compatible schema version",
			prepare: func(t *testing.T, path string) {
				db, err := bolt.Open(path, 0o600, nil)
				assert.NoError(t, err)
				assert.NoError(t, db.Update(func(tx *bolt.Tx) error {
					root, err := tx.CreateBucket(bucketKeyV1)
					if err != nil {
						return err
					}

					return root.Put(bucketKeyDBVersion, []byte("2"))
				}))
				assert.NoError(t, db.Close())
			},
			expect: func(t *testing.T, s Store, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.NoError(s.(*store).db.View(func(tx *bolt.Tx) error {
					assert.Equal([]byte("2"), tx.Bucket(bucketKeyV1).Get(bucketKeyDBVersion))
					return nil
				}))
				assert.NoError(s.Close())
			},
		},
		{
			name: "schema version that is no number",
			prepare: func(t *testing.T, path string) {
				db, err := bolt.Open(path, 0o600, nil)
				assert.NoError(t, err)
				assert.NoError(t, db.Update(func(tx *bolt.Tx) error {
					root, err := tx.CreateBucket(bucketKeyV1)
					if err != nil {
						return err
					}

					return root.Put(bucketKeyDBVersion, []byte("one"))
				}))
				assert.NoError(t, db.Close())
			},
			expect: func(t *testing.T, s Store, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "decode schema version")
				assert.Nil(s)
			},
		},
		{
			name: "advance an older compatible schema version",
			prepare: func(t *testing.T, path string) {
				db, err := bolt.Open(path, 0o600, nil)
				assert.NoError(t, err)
				assert.NoError(t, db.Update(func(tx *bolt.Tx) error {
					root, err := tx.CreateBucket(bucketKeyV1)
					if err != nil {
						return err
					}

					return root.Put(bucketKeyDBVersion, []byte("0"))
				}))
				assert.NoError(t, db.Close())
			},
			expect: func(t *testing.T, s Store, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.NoError(s.(*store).db.View(func(tx *bolt.Tx) error {
					assert.Equal([]byte("1"), tx.Bucket(bucketKeyV1).Get(bucketKeyDBVersion))
					return nil
				}))
				assert.NoError(s.Close())
			},
		},
		{
			name: "bucket name held by a value",
			prepare: func(t *testing.T, path string) {
				db, err := bolt.Open(path, 0o600, nil)
				assert.NoError(t, err)
				assert.NoError(t, db.Update(func(tx *bolt.Tx) error {
					root, err := tx.CreateBucket(bucketKeyV1)
					if err != nil {
						return err
					}

					return root.Put(bucketKeyDaemons, []byte("value"))
				}))
				assert.NoError(t, db.Close())
			},
			expect: func(t *testing.T, s Store, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "create bucket "+string(bucketKeyDaemons))
				assert.Nil(s)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "nydusd.db")
			tc.prepare(t, path)
			synctest.Test(t, func(t *testing.T) {
				s, err := New(path)
				tc.expect(t, s, err)
			})
		})
	}
}

func TestStore_decode(t *testing.T) {
	tests := []struct {
		name   string
		bucket []byte
		expect func(t *testing.T, s Store)
	}{
		{
			name:   "daemon that does not decode",
			bucket: bucketKeyDaemons,
			expect: func(t *testing.T, s Store) {
				assert := assert.New(t)
				_, err := s.GetDaemon(mockDaemon.ChainID)
				assert.ErrorContains(err, "decode daemon "+mockDaemon.ChainID)
				_, err = s.ListDaemons()
				assert.ErrorContains(err, "decode daemon "+mockDaemon.ChainID)
			},
		},
		{
			name:   "blob that does not decode",
			bucket: bucketKeyBlobs,
			expect: func(t *testing.T, s Store) {
				assert := assert.New(t)
				_, err := s.ListBlobs()
				assert.ErrorContains(err, "decode blob "+mockDaemon.ChainID)
				_, err = s.GetBlob(mockDaemon.ChainID)
				assert.ErrorContains(err, "decode blob "+mockDaemon.ChainID)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s, err := New(filepath.Join(t.TempDir(), "nydusd.db"))
			if !assert.NoError(t, err) {
				t.FailNow()
			}
			defer s.Close()
			assert.NoError(t, s.(*store).db.Update(func(tx *bolt.Tx) error {
				return tx.Bucket(bucketKeyV1).Bucket(tc.bucket).Put([]byte(mockDaemon.ChainID), []byte("{"))
			}))

			tc.expect(t, s)
		})
	}
}
