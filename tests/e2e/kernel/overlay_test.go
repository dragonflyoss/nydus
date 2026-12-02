package kernel

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/dragonflyoss/nydus/tests/e2e/util/env"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fixture"
	"github.com/dragonflyoss/nydus/tests/e2e/util/mount"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestOverlayUpperReuse(t *testing.T) {
	t.Parallel()

	layout := fixture.MustLayout(t, "erofs-lz4")
	mount.MustHaveEROFS(t, layout)
	env.MustHaveFilesystem(t, "overlay")

	dir := env.WorkDir(t)
	tmpfsDir := filepath.Join(dir, "tmpfs")
	mountTmpfs(t, tmpfsDir)

	upperDir := filepath.Join(tmpfsDir, "upper")
	workDir := filepath.Join(tmpfsDir, "work")
	require.NoError(t, os.Mkdir(upperDir, 0o755))
	require.NoError(t, os.Mkdir(workDir, 0o755))

	const (
		fileCount     = 16
		appendedBytes = "written in the upper directory\n"
	)

	first := buildOverlayImage(t, dir, "first", layout, fileCount, "")
	second := buildOverlayImage(t, dir, "second", layout, fileCount, "e")

	require.True(t, t.Run("WriteUpperLayer", func(t *testing.T) {
		mergedDir := mountOverlay(t, first, upperDir, workDir)
		for i := fileCount / 2; i < fileCount; i++ {
			appendFile(t, filepath.Join(mergedDir, fmt.Sprintf("f%02d", i)), appendedBytes)
		}
	}))

	tests := []struct {
		name               string
		verifyChangedFirst bool
	}{
		{
			name:               "ChangedFirst",
			verifyChangedFirst: true,
		},
		{
			name:               "UnchangedFirst",
			verifyChangedFirst: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert := assert.New(t)
			mergedDir := mountOverlay(t, second, upperDir, workDir)

			for _, wantChanged := range []bool{tc.verifyChangedFirst, !tc.verifyChangedFirst} {
				for i := range fileCount {
					if (i >= fileCount/2) != wantChanged {
						continue
					}

					want := fmt.Sprintf("file %02d of the image\n", i)
					if wantChanged {
						want += appendedBytes
					}

					filePath := filepath.Join(mergedDir, fmt.Sprintf("f%02d", i))
					got, err := os.ReadFile(filePath)
					if assert.NoError(err) {
						assert.Equal(want, string(got), filePath)
					}
				}
			}
		})
	}
}

func mountTmpfs(t testing.TB, target string) {
	t.Helper()
	require.NoError(t, os.Mkdir(target, 0o755))
	require.NoError(t, unix.Mount("tmpfs", target, "tmpfs", 0, ""))
	t.Cleanup(func() { mount.Unmount(target) })
}

func mountOverlay(t testing.TB, image fixture.Image, upperDir, workDir string) string {
	t.Helper()
	lowerDir := mountEROFS(t, image.Bootstrap, mount.DeviceFiles(t, image.Bootstrap, image.BlobDir, ""))
	mergedDir := filepath.Join(env.WorkDir(t), "merged")
	require.NoError(t, os.Mkdir(mergedDir, 0o755))

	options := fmt.Sprintf("lowerdir=%s,upperdir=%s,workdir=%s,index=off", lowerDir, upperDir, workDir)
	require.NoError(t, unix.Mount("overlay", mergedDir, "overlay", 0, options))
	t.Cleanup(func() { mount.Unmount(mergedDir) })

	return mergedDir
}

func buildOverlayImage(
	t testing.TB,
	dir, name string,
	layout fixture.Layout,
	fileCount int,
	extraFile string,
) fixture.Image {
	t.Helper()
	sourceDir := filepath.Join(dir, name, "source")
	require.NoError(t, os.MkdirAll(sourceDir, 0o755))

	if extraFile != "" {
		require.NoError(t, os.WriteFile(filepath.Join(sourceDir, extraFile), []byte("only in the second image\n"), 0o644))
	}

	for i := range fileCount {
		filePath := filepath.Join(sourceDir, fmt.Sprintf("f%02d", i))
		content := fmt.Sprintf("file %02d of the image\n", i)
		require.NoError(t, os.WriteFile(filePath, []byte(content), 0o644))
	}

	return fixture.BuildImage(t, filepath.Join(dir, name), sourceDir, layout)
}

func appendFile(t testing.TB, filePath, content string) {
	t.Helper()
	file, err := os.OpenFile(filePath, os.O_WRONLY|os.O_APPEND, 0)
	require.NoError(t, err)

	_, writeErr := file.WriteString(content)
	closeErr := file.Close()
	require.NoError(t, writeErr)
	require.NoError(t, closeErr)
}
