package conformance

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/unix"

	"github.com/dragonflyoss/nydus/tests/e2e/util/fstest"
)

func testXattr(t *testing.T, m *mounted) {
	t.Run("SizeProbe", func(t *testing.T) {
		t.Parallel()
		size, err := unix.Lgetxattr(m.Path("xattrs/user_long_val"), "user.longval", nil)
		if !assert.NoError(t, err) {
			t.FailNow()
		}
		if !assert.Equal(t, 512, size) {
			t.FailNow()
		}

		want := fstest.ListXattr(t, m.Path("xattrs/user_multi"))
		size, err = unix.Llistxattr(m.Path("xattrs/user_multi"), nil)
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		assert.Equal(t, len(strings.Join(want, "\x00"))+1, size)
	})

	t.Run("BufferTooSmall", func(t *testing.T) {
		t.Parallel()
		_, err := unix.Lgetxattr(m.Path("xattrs/user_long_val"), "user.longval", make([]byte, 8))
		if !assert.ErrorIs(t, err, unix.ERANGE) {
			t.FailNow()
		}

		_, err = unix.Lgetxattr(m.Path("xattrs/user_long_val"), "user.longval", make([]byte, 511))
		if !assert.ErrorIs(t, err, unix.ERANGE) {
			t.FailNow()
		}

		_, err = unix.Llistxattr(m.Path("xattrs/user_huge_ibody"), make([]byte, 4))
		assert.ErrorIs(t, err, unix.ERANGE)
	})

	t.Run("MissingAttribute", func(t *testing.T) {
		t.Parallel()
		for _, rel := range []string{"xattrs/user_basic", "files/tiny_2b", "dirs"} {
			_, err := unix.Lgetxattr(m.Path(rel), "user.absent", make([]byte, 64))
			assert.ErrorIs(t, err, unix.ENODATA)
		}
	})

	t.Run("Values", func(t *testing.T) {
		t.Parallel()
		if !assert.Equal(t, []byte("hello"), fstest.Xattr(t, m.Path("xattrs/user_basic"), "user.test")) {
			t.FailNow()
		}
		if !assert.Empty(t, fstest.Xattr(t, m.Path("xattrs/user_empty_val"), "user.empty")) {
			t.FailNow()
		}

		for _, rel := range []string{"xattrs/user_binary", "xattrs/user_long_name", "xattrs/user_multi", "xattrs/dir_with_xattr"} {
			names := fstest.ListXattr(t, m.src(rel))
			if !assert.NotEmpty(t, names) {
				t.FailNow()
			}
			if !assert.Equal(t, names, fstest.ListXattr(t, m.Path(rel))) {
				t.FailNow()
			}

			for _, name := range names {
				assert.Equal(t, fstest.Xattr(t, m.src(rel), name), fstest.Xattr(t, m.Path(rel), name))
			}
		}
	})

	t.Run("PrivilegedNamespaces", func(t *testing.T) {
		t.Parallel()
		if m.Image.Layout.Tar {
			assert.NotContains(t, fstest.ListXattr(t, m.Path("xattrs/trusted_attr")), "trusted.test")
		} else if !assert.Equal(t, []byte("trusted_value"), fstest.Xattr(t, m.Path("xattrs/trusted_attr"), "trusted.test")) {
			t.FailNow()
		}

		assert.Equal(t, []byte("sec_value"), fstest.Xattr(t, m.Path("xattrs/security_attr"), "security.test"))
	})

	t.Run("InlineBodyOverflow", func(t *testing.T) {
		t.Parallel()
		rel := "xattrs/user_huge_ibody"
		if !assert.Len(t, fstest.ListXattr(t, m.Path(rel)), 3) {
			t.FailNow()
		}

		for i := 0; i < 3; i++ {
			name := fmt.Sprintf("user.large_%02d", i)
			assert.Equal(t, fstest.Xattr(t, m.src(rel), name), fstest.Xattr(t, m.Path(rel), name))
		}
	})

	t.Run("HashCollisions", func(t *testing.T) {
		t.Parallel()
		crcPath := m.Path("xattr/crc_collide")
		assert.Equal(t, []byte("v1"), fstest.Xattr(t, crcPath, "user.foobar"))
		assert.Equal(t, []byte("v2"), fstest.Xattr(t, crcPath, "user.WvG1c1Td"))
		assert.Equal(t, []byte("v3"), fstest.Xattr(t, crcPath, "user.J3__T_Km3dVsW_"))
	})

	t.Run("UnicodeNormalization", func(t *testing.T) {
		t.Parallel()
		nfcPath := m.Path("xattr/nfc_nfd")
		assert.Equal(t, []byte("nfc"), fstest.Xattr(t, nfcPath, "user.caf\xc3\xa9"))
		assert.Equal(t, []byte("nfd"), fstest.Xattr(t, nfcPath, "user.cafe\xcc\x81"))

		gotNFC, err := os.ReadFile(m.Path("names/caf\xc3\xa9"))
		assert.NoError(t, err)
		assert.Equal(t, "nfc", string(gotNFC))

		gotNFD, err := os.ReadFile(m.Path("names/cafe\xcc\x81"))
		assert.NoError(t, err)
		assert.Equal(t, "nfd", string(gotNFD))
	})

	t.Run("SpecialNames", func(t *testing.T) {
		t.Parallel()
		assert.Equal(t, []byte("slashval"), fstest.Xattr(t, m.Path("xattr/slash"), "user.boo/hoo"))
		assert.Equal(t, []byte("1"), fstest.Xattr(t, m.Path("xattr/onebyte"), "user.a"))
	})

	t.Run("SymlinkWithXattr", func(t *testing.T) {
		t.Parallel()
		t32, err := os.Readlink(m.Path("xattr/symlink_32"))
		assert.NoError(t, err)
		assert.Equal(t, strings.Repeat("s", 32), t32)

		t1024, err := os.Readlink(m.Path("xattr/symlink_1024"))
		assert.NoError(t, err)
		assert.Equal(t, strings.Repeat("l", 1024), t1024)

		if !m.Image.Layout.Tar {
			assert.Equal(t, []byte("t32"), fstest.Xattr(t, m.Path("xattr/symlink_32"), "trusted.sym"))
			assert.Equal(t, []byte("t1024"), fstest.Xattr(t, m.Path("xattr/symlink_1024"), "trusted.sym"))
		}
	})

	if m.isKernelEROFS() {
		return
	}

	t.Run("InternalNamespaceHidden", func(t *testing.T) {
		t.Parallel()
		for _, name := range fstest.ListXattr(t, m.Root) {
			assert.False(t, strings.HasPrefix(name, "trusted.nydus."))
		}
	})
}
