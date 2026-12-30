package mount

import (
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/unix"
)

// The suffixes, after the blob id, of the files the blob cache keeps in a
// cache directory: decoded data, chunk-group map, blob meta, prefetch lock and
// GC lock.
const (
	CacheDataSuffix    = ".blob.data"
	CacheMapSuffix     = ".group.map"
	CacheMetaSuffix    = ".blob.meta"
	PrefetchLockSuffix = ".prefetch.lock"
	GCLockSuffix       = ".gc.lock"
)

// CacheFiles returns the decoded blob data files under dir.
func CacheFiles(dir string) []string {
	files, _ := filepath.Glob(filepath.Join(dir, "*"+CacheDataSuffix))
	return files
}

// Allocated returns the bytes allocated to path, not its apparent size: a
// sparse cache file only grows as ranges are fetched.
func Allocated(path string) int64 {
	var st unix.Stat_t
	if unix.Stat(path, &st) != nil {
		return 0
	}

	return st.Blocks * 512
}

// CacheUsed sums the allocated bytes of every cache data file under dir.
func CacheUsed(dir string) int64 {
	var total int64

	for _, f := range CacheFiles(dir) {
		total += Allocated(f)
	}

	return total
}

// Resident returns the bytes of path the page cache holds, as mincore
// reports them: a page is counted whole as soon as any of it is resident.
func Resident(path string) int64 {
	f, err := os.Open(path)
	if err != nil {
		return 0
	}

	defer func() { _ = f.Close() }()

	var st unix.Stat_t
	if unix.Fstat(int(f.Fd()), &st) != nil || st.Size == 0 {
		return 0
	}

	size := int(st.Size)
	data, err := unix.Mmap(int(f.Fd()), 0, size, unix.PROT_READ, unix.MAP_SHARED)
	if err != nil {
		return 0
	}

	defer func() { _ = unix.Munmap(data) }()

	page := os.Getpagesize()
	vec := make([]byte, (size+page-1)/page)
	_, _, errno := unix.Syscall(unix.SYS_MINCORE, uintptr(unsafe.Pointer(&data[0])), uintptr(size), uintptr(unsafe.Pointer(&vec[0])))
	if errno != 0 {
		return 0
	}

	var resident int64
	for _, v := range vec {
		if v&1 != 0 {
			resident += int64(page)
		}
	}

	return resident
}

// CacheResident sums the page-cache bytes of every cache data file under
// dir, which is what the raw blob data costs in memory.
func CacheResident(dir string) int64 {
	var total int64

	for _, f := range CacheFiles(dir) {
		total += Resident(f)
	}

	return total
}
