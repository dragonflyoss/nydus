/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

//go:generate mockgen -destination mocks/store_mock.go -source store.go -package mocks

// Package store persists daemons and blobs in bbolt, with a versioned bucket
// layout.
package store

import (
	"encoding/json"
	"fmt"
	"strconv"
	"time"

	"github.com/containerd/errdefs"
	bolt "go.etcd.io/bbolt"
)

const (
	// dbVersion counts the compatible additions to the v1 layout. An
	// incompatible change moves to a v2 bucket, so a rolled-back binary reads
	// a newer dbVersion as is.
	dbVersion = 1

	// defaultOpenTimeout bounds waiting for another process's file lock.
	defaultOpenTimeout = 10 * time.Second
)

var (
	// bucketKeyV1 is the root bucket of schema version 1.
	bucketKeyV1 = []byte("v1")

	// bucketKeyDaemons holds daemons keyed by chain ID.
	bucketKeyDaemons = []byte("daemons")

	// bucketKeyBlobs holds blobs keyed by blob ID.
	bucketKeyBlobs = []byte("blobs")

	// bucketKeyDBVersion holds dbVersion in the root bucket.
	bucketKeyDBVersion = []byte("version")
)

// DaemonState is the lifecycle state of a daemon record.
type DaemonState string

const (
	// DaemonStateStarting is a daemon whose start is in progress and whose
	// version has not been recorded yet.
	DaemonStateStarting DaemonState = "starting"

	// DaemonStateRunning is a daemon that started and reported its version.
	DaemonStateRunning DaemonState = "running"
)

// Daemon is the record of a daemon serving one image, keyed by its
// bootstrap chain ID.
type Daemon struct {
	// ChainID is the chain ID of the image's Nydus Bootstrap Layer.
	ChainID string `json:"chain_id"`

	// State is the lifecycle state of the daemon.
	State DaemonState `json:"state"`

	// Driver is the mount driver.
	Driver string `json:"driver"`

	// ImageRef is the image reference the daemon reads blobs from.
	ImageRef string `json:"image_ref"`

	// BootstrapPath is the path of the bootstrap file the daemon serves.
	BootstrapPath string `json:"bootstrap_path"`

	// Blobs are the IDs of the blobs the bootstrap references.
	Blobs []string `json:"blobs"`

	// Mountpoint is the daemon's mountpoint.
	Mountpoint string `json:"mountpoint"`

	// SocketPath is the path of the daemon's API socket.
	SocketPath string `json:"socket_path"`

	// Unit is the daemon's systemd unit.
	Unit string `json:"unit"`

	// Version is the nydus version of the daemon, empty until the daemon
	// told it.
	Version string `json:"version"`

	// FailedAt is when the daemon was found exited while its image was in
	// use, zero for a daemon that was not.
	FailedAt time.Time `json:"failed_at"`

	// CreatedAt is when the daemon was created.
	CreatedAt time.Time `json:"created_at"`

	// UpdatedAt is when the daemon was last put.
	UpdatedAt time.Time `json:"updated_at"`
}

// Blob is the record of a blob in the cache, keyed by its ID.
type Blob struct {
	// ID is the blob ID, the hex SHA256 digest of the blob.
	ID string `json:"id"`

	// ContentLength is the uncompressed size of the blob in bytes, 0 until
	// a preheat told it.
	ContentLength uint64 `json:"content_length"`

	// UsageCount is how many times a daemon referencing the blob started.
	UsageCount uint64 `json:"usage_count"`

	// PreheatedAt is when a preheat last downloaded the blob completely.
	PreheatedAt time.Time `json:"preheated_at"`

	// FailedAt is when a preheat last failed before it finished the blob.
	FailedAt time.Time `json:"failed_at"`

	// CreatedAt is when the blob was first recorded.
	CreatedAt time.Time `json:"created_at"`

	// UpdatedAt is when the blob was last used: a daemon referencing it
	// started or stopped, or a preheat finished.
	UpdatedAt time.Time `json:"updated_at"`
}

// Store persists daemons and blobs.
type Store interface {
	// PutDaemon creates or replaces a daemon and sets its UpdatedAt.
	PutDaemon(daemon *Daemon) error

	// GetDaemon returns the daemon of a chain ID, errdefs.ErrNotFound when
	// missing.
	GetDaemon(chainID string) (*Daemon, error)

	// DeleteDaemon deletes the daemon of a chain ID; a missing one is not
	// an error.
	DeleteDaemon(chainID string) error

	// ListDaemons returns all daemons.
	ListDaemons() ([]*Daemon, error)

	// PutBlobs creates or replaces blobs, all in one transaction.
	PutBlobs(blobs []*Blob) error

	// UpdateBlobs loads the blobs of ids (creating missing records with
	// CreatedAt set), applies fn to each, and persists them in one transaction.
	UpdateBlobs(ids []string, fn func(blob *Blob)) error

	// GetBlob returns the blob of an ID, errdefs.ErrNotFound when missing.
	GetBlob(id string) (*Blob, error)

	// ListBlobs returns all blobs.
	ListBlobs() ([]*Blob, error)

	// DeleteBlobs deletes the blobs of the IDs.
	DeleteBlobs(ids []string) error

	// Close closes the store.
	Close() error
}

// store is a bbolt-backed Store at <root_dir>/nydusd.db (separate from
// <root_dir>/metadata.db, which holds snapshots via containerd's
// storage.MetaStore, and from containerd's own meta.db).
//
// Compatible field additions stay under v1/ and bump dbVersion so a rolled-back
// binary can still read JSON values; incompatible layout changes move to a new
// root bucket (v2/).
//
// # Schema
//
//	<root_dir>/nydusd.db (bbolt)
//	└── v1/                                    bucketKeyV1 (schema root)
//	    ├── version : <ascii int>              bucketKeyDBVersion (dbVersion = 1)
//	    ├── daemons/                           bucketKeyDaemons (1 entry per image)
//	    │   └── <chainID> : <json Daemon>      key = "sha256:<hex>"
//	    │       ├── chain_id       string      Nydus Bootstrap Layer chain ID
//	    │       ├── state          string      "starting" | "running"
//	    │       ├── driver         string      mount driver (e.g. "fuse")
//	    │       ├── image_ref      string      normalized image reference
//	    │       ├── bootstrap_path string      <root_dir>/nydusd/<chainID>/image.boot
//	    │       ├── blobs          []string    referenced blob IDs (hex sha256)
//	    │       ├── mountpoint     string      <root_dir>/nydusd/<chainID>/mnt
//	    │       ├── socket_path    string      <runtime_dir>/nydusd/<chainID>.sock
//	    │       ├── unit           string      nydusd-<chainID>.service
//	    │       ├── version        string      nydusd version (empty while starting)
//	    │       ├── failed_at      RFC3339     unexpected exit time (zero if ok)
//	    │       ├── created_at     RFC3339     daemon creation time
//	    │       └── updated_at     RFC3339     last PutDaemon time
//	    └── blobs/                             bucketKeyBlobs (1 entry per blob)
//	        └── <blobID> : <json Blob>         key = "<hex sha256>"
//	            ├── id             string      blob ID (hex sha256)
//	            ├── content_length uint64      uncompressed bytes (0 until preheat)
//	            ├── usage_count    uint64      daemon starts referencing this blob
//	            ├── preheated_at   RFC3339     last full preheat time
//	            ├── failed_at      RFC3339     last failed preheat time
//	            ├── created_at     RFC3339     first recorded time (set by UpdateBlobs)
//	            └── updated_at     RFC3339     last use (daemon start/stop or preheat)
type store struct {
	// db is the bbolt database.
	db *bolt.DB
}

// New returns a store. It opens or creates the bbolt file at path, waiting at
// most defaultOpenTimeout for the file lock another process may hold, then
// creates the buckets and checks the version of the database.
func New(path string) (Store, error) {
	db, err := bolt.Open(path, 0o600, &bolt.Options{Timeout: defaultOpenTimeout})
	if err != nil {
		return nil, fmt.Errorf("open store %s: %w", path, err)
	}

	if err := db.Update(func(tx *bolt.Tx) error {
		root, err := tx.CreateBucketIfNotExists(bucketKeyV1)
		if err != nil {
			return fmt.Errorf("create bucket %s: %w", bucketKeyV1, err)
		}

		var version int
		if rawVersion := root.Get(bucketKeyDBVersion); rawVersion != nil {
			version, err = strconv.Atoi(string(rawVersion))
			if err != nil {
				return fmt.Errorf("decode schema version: %w", err)
			}
		}

		if version < dbVersion {
			if err := root.Put(bucketKeyDBVersion, strconv.AppendInt(nil, dbVersion, 10)); err != nil {
				return fmt.Errorf("put schema version: %w", err)
			}
		}

		for _, key := range [][]byte{bucketKeyDaemons, bucketKeyBlobs} {
			if _, err := root.CreateBucketIfNotExists(key); err != nil {
				return fmt.Errorf("create bucket %s: %w", key, err)
			}
		}

		return nil
	}); err != nil {
		db.Close()
		return nil, err
	}

	return &store{db: db}, nil
}

// PutDaemon creates or replaces a daemon and sets its UpdatedAt.
func (s *store) PutDaemon(daemon *Daemon) error {
	daemon.UpdatedAt = time.Now().UTC()
	value, err := json.Marshal(daemon)
	if err != nil {
		return fmt.Errorf("encode daemon %s: %w", daemon.ChainID, err)
	}

	return s.db.Update(func(tx *bolt.Tx) error {
		return s.bucket(tx, bucketKeyDaemons).Put([]byte(daemon.ChainID), value)
	})
}

// GetDaemon returns the daemon of a chain ID, errdefs.ErrNotFound when
// missing.
func (s *store) GetDaemon(chainID string) (*Daemon, error) {
	var daemon Daemon
	if err := s.db.View(func(tx *bolt.Tx) error {
		value := s.bucket(tx, bucketKeyDaemons).Get([]byte(chainID))
		if value == nil {
			return fmt.Errorf("daemon %s: %w", chainID, errdefs.ErrNotFound)
		}

		if err := json.Unmarshal(value, &daemon); err != nil {
			return fmt.Errorf("decode daemon %s: %w", chainID, err)
		}

		return nil
	}); err != nil {
		return nil, err
	}

	return &daemon, nil
}

// DeleteDaemon deletes the daemon of a chain ID; a missing one is not an
// error.
func (s *store) DeleteDaemon(chainID string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		return s.bucket(tx, bucketKeyDaemons).Delete([]byte(chainID))
	})
}

// ListDaemons returns all daemons.
func (s *store) ListDaemons() ([]*Daemon, error) {
	var daemons []*Daemon
	if err := s.db.View(func(tx *bolt.Tx) error {
		return s.bucket(tx, bucketKeyDaemons).ForEach(func(key, value []byte) error {
			var daemon Daemon
			if err := json.Unmarshal(value, &daemon); err != nil {
				return fmt.Errorf("decode daemon %s: %w", key, err)
			}

			daemons = append(daemons, &daemon)
			return nil
		})
	}); err != nil {
		return nil, err
	}

	return daemons, nil
}

// PutBlobs creates or replaces blobs, all in one transaction.
func (s *store) PutBlobs(blobs []*Blob) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		bucket := s.bucket(tx, bucketKeyBlobs)
		for _, blob := range blobs {
			value, err := json.Marshal(blob)
			if err != nil {
				return fmt.Errorf("encode blob %s: %w", blob.ID, err)
			}

			if err := bucket.Put([]byte(blob.ID), value); err != nil {
				return fmt.Errorf("put blob %s: %w", blob.ID, err)
			}
		}

		return nil
	})
}

// UpdateBlobs loads the blobs of ids (creating missing records with CreatedAt
// set), applies fn to each, and persists them in one transaction.
func (s *store) UpdateBlobs(ids []string, fn func(blob *Blob)) error {
	if len(ids) == 0 {
		return nil
	}

	now := time.Now().UTC()
	return s.db.Update(func(tx *bolt.Tx) error {
		bucket := s.bucket(tx, bucketKeyBlobs)
		for _, id := range ids {
			var blob Blob
			if raw := bucket.Get([]byte(id)); raw != nil {
				if err := json.Unmarshal(raw, &blob); err != nil {
					return fmt.Errorf("decode blob %s: %w", id, err)
				}
			} else {
				blob = Blob{ID: id, CreatedAt: now}
			}

			fn(&blob)

			value, err := json.Marshal(&blob)
			if err != nil {
				return fmt.Errorf("encode blob %s: %w", blob.ID, err)
			}

			if err := bucket.Put([]byte(blob.ID), value); err != nil {
				return fmt.Errorf("put blob %s: %w", blob.ID, err)
			}
		}

		return nil
	})
}

// GetBlob returns the blob of an ID, errdefs.ErrNotFound when missing.
func (s *store) GetBlob(id string) (*Blob, error) {
	var blob Blob
	if err := s.db.View(func(tx *bolt.Tx) error {
		value := s.bucket(tx, bucketKeyBlobs).Get([]byte(id))
		if value == nil {
			return fmt.Errorf("blob %s: %w", id, errdefs.ErrNotFound)
		}

		if err := json.Unmarshal(value, &blob); err != nil {
			return fmt.Errorf("decode blob %s: %w", id, err)
		}

		return nil
	}); err != nil {
		return nil, err
	}

	return &blob, nil
}

// ListBlobs returns all blobs.
func (s *store) ListBlobs() ([]*Blob, error) {
	var blobs []*Blob
	if err := s.db.View(func(tx *bolt.Tx) error {
		return s.bucket(tx, bucketKeyBlobs).ForEach(func(key, value []byte) error {
			var blob Blob
			if err := json.Unmarshal(value, &blob); err != nil {
				return fmt.Errorf("decode blob %s: %w", key, err)
			}

			blobs = append(blobs, &blob)
			return nil
		})
	}); err != nil {
		return nil, err
	}

	return blobs, nil
}

// DeleteBlobs deletes the blobs of the IDs.
func (s *store) DeleteBlobs(ids []string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		bucket := s.bucket(tx, bucketKeyBlobs)
		for _, id := range ids {
			if err := bucket.Delete([]byte(id)); err != nil {
				return fmt.Errorf("delete blob %s: %w", id, err)
			}
		}

		return nil
	})
}

// Close closes the store.
func (s *store) Close() error {
	return s.db.Close()
}

// bucket returns a bucket under the root bucket.
func (s *store) bucket(tx *bolt.Tx, key []byte) *bolt.Bucket {
	return tx.Bucket(bucketKeyV1).Bucket(key)
}
