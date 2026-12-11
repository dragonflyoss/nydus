/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

// Package atomicfile replaces a file through a temporary file, so a reader
// never sees it half written.
package atomicfile

import (
	"fmt"
	"io"
	"os"
)

// Copy copies src into tmp, a new file beside dst, sets its mode, syncs it and
// renames it over dst, so a reader of dst sees the old or the new content,
// never part of it. The caller names tmp; it is closed, and removed on error.
func Copy(dst string, src io.Reader, tmp *os.File, perm os.FileMode) (err error) {
	// A temporary file left behind would keep a full disk full.
	defer func() {
		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
		}
	}()

	if _, err := io.Copy(tmp, src); err != nil {
		return fmt.Errorf("copy to %s: %w", tmp.Name(), err)
	}

	// Set the exact mode: the file was created under the umask.
	if err := tmp.Chmod(perm); err != nil {
		return fmt.Errorf("chmod %s: %w", tmp.Name(), err)
	}

	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("sync %s: %w", tmp.Name(), err)
	}

	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close %s: %w", tmp.Name(), err)
	}

	if err := os.Rename(tmp.Name(), dst); err != nil {
		return fmt.Errorf("rename %s to %s: %w", tmp.Name(), dst, err)
	}

	return nil
}
