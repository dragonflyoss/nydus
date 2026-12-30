/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package main

import (
	"context"
	"io"
	"os"
	"os/signal"
	"strings"

	"github.com/containerd/containerd/v2/core/content"
	"github.com/containerd/log"
	"github.com/containerd/platforms"
	"github.com/dustin/go-humanize"
	digest "github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/pkg/errors"
	"github.com/sirupsen/logrus"
	"github.com/urfave/cli/v2"
	"golang.org/x/sync/errgroup"
	"golang.org/x/sys/unix"

	"github.com/dragonflyoss/nydus/nydusify/internal/checker"
	"github.com/dragonflyoss/nydus/nydusify/internal/mounter"
	"github.com/dragonflyoss/nydus/nydusify/internal/oci"
	"github.com/dragonflyoss/nydus/nydusify/internal/optimizer"
	"github.com/dragonflyoss/nydus/nydusify/internal/pipeline"
	"github.com/dragonflyoss/nydus/nydusify/internal/remote"
	"github.com/dragonflyoss/nydus/nydusify/internal/version"
	"github.com/dragonflyoss/nydus/nydusify/pkg/nydus"
)

// dragonflyStop releases the Dragonfly SDK proxy opened by the app Before hook.
var dragonflyStop func()

func main() {
	app := &cli.App{
		Name:    "nydusify",
		Usage:   "Convert OCI images to nydus images",
		Version: version.String(),
		Flags: []cli.Flag{
			&cli.StringFlag{
				Name:    "dragonfly-scheduler",
				Usage:   "Dragonfly scheduler endpoint (e.g. http://127.0.0.1:8002); pulls and nydus FUSE reads go through Dragonfly P2P",
				EnvVars: []string{"NYDUSIFY_DRAGONFLY_SCHEDULER"},
			},
		},
		Before: func(c *cli.Context) error {
			stop, err := remote.EnableDragonfly(context.Background(), c.String("dragonfly-scheduler"))
			dragonflyStop = stop
			return err
		},
		After: func(*cli.Context) error {
			if dragonflyStop != nil {
				dragonflyStop()
			}
			return nil
		},
		Commands: []*cli.Command{
			convertCommand(),
			checkCommand(),
			mountCommand(),
			optimizeCommand(),
		},
	}
	if err := app.Run(os.Args); err != nil {
		logrus.Fatal(err)
	}
}

func convertCommand() *cli.Command {
	manifestAnnotationFlag := &manifestAnnotationValue{}
	return &cli.Command{
		Name:  "convert",
		Usage: "Convert an image between OCI and nydus format and push the result",
		Flags: []cli.Flag{
			&cli.StringSliceFlag{
				Name:    "source",
				Aliases: []string{"s"},
				Usage:   "source image reference (e.g. registry/repo:tag) or local directory path; can be repeated to stack multiple sources (lower to upper) into one nydus image with a single merged bootstrap",
			},
			&cli.StringFlag{
				Name:     "target",
				Aliases:  []string{"t"},
				Usage:    "target image reference to push",
				Required: true,
			},
			&cli.StringFlag{
				Name:  "builder",
				Usage: "path to the nydus binary",
				Value: "nydus",
			},
			&cli.StringFlag{
				Name:  "work-dir",
				Usage: "scratch directory for conversion (defaults to a temp dir)",
			},
			&cli.StringFlag{
				Name:  "cache-dir",
				Usage: "cache layout directory holding the bootstrap and decoded data to encode",
			},
			&cli.StringFlag{
				Name:  "parent-cache-dir",
				Usage: "shared decoded blob cache used for parent reads during compaction",
			},
			&cli.StringFlag{
				Name:  "bootstrap",
				Usage: "existing nydus bootstrap path to package as image.boot instead of building from --source",
			},
			&cli.StringFlag{
				Name:  "output-bootstrap",
				Usage: "save the final artifact bootstrap after a successful push; may replace --bootstrap",
			},
			&cli.StringSliceFlag{
				Name:  "blob",
				Usage: "existing nydus full blob file to include; can be repeated and may be combined with --blob-dir",
			},
			&cli.StringFlag{
				Name:  "blob-dir",
				Usage: "directory containing digest-named nydus full blob files referenced by --bootstrap",
			},
			&cli.BoolFlag{
				Name:  "prune",
				Usage: "remove unreferenced devices when packaging --bootstrap; reads no blob data",
			},
			&cli.UintFlag{
				Name:  "compact-max-layers",
				Usage: "compact all data blobs into one when artifact packaging exceeds this data-layer count (0 disables; bootstrap excluded)",
			},

			&cli.StringSliceFlag{
				Name:  "parent-image",
				Usage: "existing nydus image whose blobs are reused; cross-repository blobs are mounted or copied into the target repository",
			},
			&cli.GenericFlag{
				Name:  "manifest-annotation",
				Usage: "OCI manifest annotation in key=value form; can be repeated",
				Value: manifestAnnotationFlag,
			},
			&cli.UintFlag{
				Name:  "chunk-size",
				Usage: "chunk size in bytes (power of two, >=4KiB; default 2MiB): the largest chunk a file is cut into; ignored for erofs-lz4 and erofs-zstd",
			},
			&cli.UintFlag{
				Name:  "erofs-data-alignment",
				Usage: "with an erofs-* compressor, align files of at least this size in bytes (power of two multiple of 4KiB, e.g. 2097152 for 2MiB); 0 packs files back to back",
			},
			&cli.StringFlag{
				Name:  "compressor",
				Usage: "OCI to nydus: none, zstd or lz4 (chunk-based layouts served on demand), erofs-none, erofs-lz4 or erofs-zstd (native EROFS layers without blob meta). nydus to OCI: oci-gzip, oci-zstd or oci-tar. Cache layout input uses its recorded algorithm; overrides are not supported",
				Value: "zstd",
			},
			&cli.StringFlag{
				Name:  "platform",
				Usage: "convert only the given platform (e.g. linux/amd64); defaults to all",
			},
			&cli.BoolFlag{
				Name:  "source-insecure",
				Usage: "skip TLS certificate verification for the source registry",
			},
			&cli.BoolFlag{
				Name:  "source-plain-http",
				Usage: "use plain HTTP to talk to the source registry",
			},
			&cli.BoolFlag{
				Name:  "target-insecure",
				Usage: "skip TLS certificate verification for the target registry",
			},
			&cli.BoolFlag{
				Name:  "target-plain-http",
				Usage: "use plain HTTP to talk to the target registry",
			},
			&cli.StringFlag{
				Name:  "log-level",
				Usage: "log level: trace, debug, info, warn, error",
				Value: "info",
			},
			&cli.StringSliceFlag{
				Name:  "append-in-bootstrap",
				Usage: "local file paths to bundle into the bootstrap layer alongside image.boot; files inside --source are excluded from the blob data region",
			},
		},
		Action: runConvert,
	}
}

type manifestAnnotationValue struct {
	values []string
}

func (v *manifestAnnotationValue) Set(value string) error {
	v.values = append(v.values, value)
	return nil
}

func (v *manifestAnnotationValue) String() string {
	return strings.Join(v.values, ",")
}

func manifestAnnotationValues(c *cli.Context) []string {
	value, _ := c.Generic("manifest-annotation").(*manifestAnnotationValue)
	if value == nil {
		return nil
	}
	return value.values
}

// setupCommand applies the --log-level flag and returns the logger-carrying
// base context shared by every subcommand. The context is canceled on
// SIGINT/SIGTERM/SIGHUP so `nydus` subprocesses are terminated and deferred
// cleanups (e.g. work dir removal) still run; the returned stop function
// releases the signal registration and must be deferred by the caller.
func setupCommand(c *cli.Context) (context.Context, context.CancelFunc) {
	if level, err := logrus.ParseLevel(c.String("log-level")); err == nil {
		logrus.SetLevel(level)
	}
	signals := []os.Signal{os.Interrupt, unix.SIGTERM}
	// Keep SIGHUP ignored for a command started with nohup.
	if !signal.Ignored(unix.SIGHUP) {
		signals = append(signals, unix.SIGHUP)
	}
	ctx, stop := signal.NotifyContext(context.Background(), signals...)
	return log.WithLogger(ctx, log.L), stop
}

// scratchWorkDir resolves --work-dir: an explicit directory is created and
// kept; otherwise a temp dir with the given prefix is created and the
// returned cleanup removes it.
func scratchWorkDir(c *cli.Context, prefix string) (string, func(), error) {
	workDir := c.String("work-dir")
	if workDir == "" {
		tmp, err := os.MkdirTemp("", prefix)
		if err != nil {
			return "", nil, errors.Wrap(err, "create work dir")
		}
		return tmp, func() { _ = os.RemoveAll(tmp) }, nil
	}
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		return "", nil, errors.Wrapf(err, "create work dir %q", workDir)
	}
	return workDir, func() {}, nil
}

func parseManifestAnnotations(values []string) (map[string]string, error) {
	if len(values) == 0 {
		return nil, nil
	}
	annotations := make(map[string]string, len(values))
	for _, entry := range values {
		key, value, ok := strings.Cut(entry, "=")
		if !ok {
			return nil, errors.Errorf("invalid --manifest-annotation %q: expected key=value", entry)
		}
		if key == "" {
			return nil, errors.Errorf("invalid --manifest-annotation %q: key must not be empty", entry)
		}
		annotations[key] = value
	}
	return annotations, nil
}

func runConvert(c *cli.Context) error {
	ctx, stop := setupCommand(c)
	defer stop()

	sources := c.StringSlice("source")
	target := c.String("target")
	appendFiles := c.StringSlice("append-in-bootstrap")
	bootstrapPath := c.String("bootstrap")
	blobPaths := c.StringSlice("blob")
	blobDir := c.String("blob-dir")
	parentImages := c.StringSlice("parent-image")
	var uploadedBlobs []pipeline.UploadedBlob
	manifestAnnotations, err := parseManifestAnnotations(manifestAnnotationValues(c))
	if err != nil {
		return err
	}
	artifactMode, err := pipeline.ValidateConvertInputs(pipeline.ConvertInput{
		CacheDir:      c.String("cache-dir"),
		Sources:       sources,
		BootstrapPath: bootstrapPath,
		BlobPaths:     blobPaths,
		BlobDir:       blobDir,
		ParentImages:  parentImages,
	})
	if err != nil {
		return err
	}
	if c.Bool("prune") && !artifactMode {
		return errors.New("--prune requires --bootstrap")
	}
	if c.Uint("compact-max-layers") > 0 && !artifactMode {
		return errors.New("--compact-max-layers requires --bootstrap")
	}
	if c.String("output-bootstrap") != "" && !artifactMode {
		return errors.New("--output-bootstrap requires --bootstrap")
	}
	if cache := c.String("cache-dir"); cache != "" {
		if err := validateCacheBootstrapOutput(cache, c.String("output-bootstrap")); err != nil {
			return err
		}
	}
	multiSource := len(sources) > 1

	// The compressor picks the conversion direction, so reject unknown values
	// instead of silently running the wrong one.
	compressor := c.String("compressor")
	toOCI := pipeline.IsOCICompressor(compressor)
	if !toOCI && !nydus.IsNydusCompressor(compressor) {
		return errors.Errorf("unsupported --compressor %q, expected none, zstd, lz4, erofs-none, erofs-lz4, erofs-zstd, oci-gzip, oci-zstd or oci-tar", compressor)
	}
	if c.String("parent-cache-dir") != "" && c.String("cache-dir") == "" {
		return errors.New("--parent-cache-dir requires --cache-dir")
	}
	if c.String("cache-dir") != "" && c.IsSet("compressor") {
		return errors.New("--cache-dir uses the recorded compressor; --compressor cannot be overridden")
	}
	if toOCI && len(manifestAnnotations) > 0 {
		return errors.New("--manifest-annotation is only supported when converting to nydus")
	}
	if uint64(c.Uint("chunk-size")) > uint64(^uint32(0)) {
		return errors.New("chunk-size must fit uint32")
	}
	if uint64(c.Uint("erofs-data-alignment")) > uint64(^uint32(0)) {
		return errors.New("erofs-data-alignment must fit uint32")
	}

	// Detect whether --source is a local directory (instead of an OCI image
	// reference). When the source is a directory, we use ConvertLocalDir
	// which builds a single-layer nydus image directly from the directory
	// tree, excluding any --append-in-bootstrap files that reside inside it.
	isLocalDir := len(sources) == 1 && isDir(sources[0])

	platform := platforms.DefaultSpec()
	platformMC := platforms.All
	if p := c.String("platform"); p != "" {
		parsed, err := platforms.Parse(p)
		if err != nil {
			return errors.Wrapf(err, "invalid platform %q", p)
		}
		platform = parsed
		platformMC = platforms.OnlyStrict(parsed)
	} else if multiSource || (artifactMode && len(parentImages) > 0) {
		// Multiple inputs are merged into one single-platform manifest, so image
		// inputs must be resolved to exactly one platform. Default to the host
		// platform when --platform is not given.
		logrus.Infof("merged image: defaulting to platform %s", platforms.Format(platform))
		platformMC = platforms.OnlyStrict(platform)
	}

	workDir, cleanupWorkDir, err := scratchWorkDir(c, "nydusify-")
	if err != nil {
		return err
	}
	defer cleanupWorkDir()

	contentDir := joinWork(workDir, "content")
	scratchDir := joinWork(workDir, "scratch")
	for _, d := range []string{contentDir, scratchDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return errors.Wrapf(err, "create dir %q", d)
		}
	}
	if c.String("cache-dir") != "" {
		if err := validateOCILayoutBootstrapOutput(contentDir, c.String("output-bootstrap")); err != nil {
			return err
		}
	}

	provider, err := remote.NewProvider(remote.Option{
		WorkDir:         contentDir,
		SourceInsecure:  c.Bool("source-insecure"),
		SourcePlainHTTP: c.Bool("source-plain-http"),
		TargetInsecure:  c.Bool("target-insecure"),
		TargetPlainHTTP: c.Bool("target-plain-http"),
		PlatformMC:      platformMC,
	})
	if err != nil {
		return errors.Wrap(err, "create provider")
	}

	var newDesc *ocispec.Descriptor
	var externalBlobs []ocispec.Descriptor
	var localBlobs []pipeline.LocalBlob
	var outputBootstrap string
	parentBlobSources := make(map[digest.Digest]string)

	if toOCI {
		if artifactMode {
			return errors.New("converting nydus artifacts back to OCI is not supported")
		}
		if multiSource || isLocalDir {
			return errors.New("converting back to OCI expects exactly one nydus image as --source")
		}

		source := sources[0]
		logrus.Infof("pulling nydus image %s", source)
		srcDesc, err := provider.Pull(ctx, source, remote.PullAll, remote.Source)
		if err != nil {
			return errors.Wrapf(err, "pull %q", source)
		}

		logrus.Infof("converting image back to OCI format")
		opt := pipeline.ToOCIOption{
			BuilderPath: c.String("builder"),
			WorkDir:     scratchDir,
			Compressor:  compressor,
			LogLevel:    c.String("log-level"),
		}
		if c.String("platform") != "" {
			opt.PlatformMC = platformMC
		}

		newDesc, err = pipeline.ConvertToOCI(ctx, provider.ContentStore(), srcDesc, opt)
		if err != nil {
			return errors.Wrap(err, "convert to oci")
		}

		logrus.Infof("pushing oci image %s", target)
		if err := provider.Push(ctx, *newDesc, target); err != nil {
			return errors.Wrapf(err, "push %q", target)
		}
		logrus.Infof("done: %s -> %s (%s)", source, target, newDesc.Digest)
		return nil
	}

	if artifactMode {
		parents := make([]pipeline.ParentImageMetadata, 0, len(parentImages))
		for _, parent := range parentImages {
			sameRepo, err := remote.SameRepository(parent, target)
			if err != nil {
				return err
			}
			logrus.Infof("pulling parent nydus metadata %s", parent)
			desc, err := provider.Pull(ctx, parent, remote.PullOption{PullOCILayers: false, PullNydusBlobs: false}, remote.Target)
			if err != nil {
				return errors.Wrapf(err, "pull parent metadata %q", parent)
			}
			metadata, err := pipeline.LoadParentNydusArtifact(ctx, provider.ContentStore(), desc, platformMC)
			if err != nil {
				return errors.Wrapf(err, "load parent metadata %q", parent)
			}
			for _, blob := range metadata.Blobs {
				if _, exists := parentBlobSources[blob.Digest]; !exists || sameRepo {
					parentBlobSources[blob.Digest] = parent
				}
			}
			parents = append(parents, metadata)
		}

		logrus.Infof("packaging nydus artifacts from bootstrap %s", bootstrapPath)
		artifactOptions := pipeline.ArtifactOption{
			BuilderPath:       c.String("builder"),
			CompactMaxLayers:  c.Uint("compact-max-layers"),
			Prune:             c.Bool("prune"),
			WorkDir:           scratchDir,
			CompactCompressor: compressor,
			OpenCompactBlob: func(ctx context.Context, desc ocispec.Descriptor, requestedRange string) (io.ReadSeekCloser, error) {
				ref := target
				if parent := parentBlobSources[desc.Digest]; parent != "" {
					ref = parent
				}
				return provider.OpenBlob(ctx, desc, ref, remote.Target, requestedRange)
			},
			BootstrapPath:     bootstrapPath,
			BlobPaths:         blobPaths,
			BlobDir:           blobDir,
			UploadedBlobs:     uploadedBlobs,
			ParentImages:      parents,
			AppendInBootstrap: appendFiles,
			Annotations:       manifestAnnotations,
			Platform:          platform,
		}
		if cache := c.String("cache-dir"); cache != "" {
			config, closeBackend, err := pipeline.PrepareCacheRepack(ctx, artifactOptions, c.String("parent-cache-dir"))
			if err != nil {
				return errors.Wrap(err, "prepare cache compact sources")
			}
			bootstrapPath, uploadedBlobs, err = pipeline.EncodeCache(ctx, nydus.EncodeOption{
				BuilderPath:      c.String("builder"),
				CacheDir:         cache,
				Prune:            artifactOptions.Prune,
				CompactMaxLayers: artifactOptions.CompactMaxLayers,
				ConfigPath:       config,
			}, provider, target)
			closeBackend()
			if err != nil {
				return err
			}
			artifactOptions.BootstrapPath = bootstrapPath
			artifactOptions.UploadedBlobs = uploadedBlobs
			// Cache encoding already pruned/compacted before streaming.
			artifactOptions.Prune = false
			artifactOptions.CompactMaxLayers = 0
		}
		artifact, err := pipeline.ConvertNydusArtifacts(ctx, provider.ContentStore(), artifactOptions)
		if err != nil {
			return errors.Wrap(err, "package nydus artifacts")
		}
		newDesc = artifact.Descriptor
		externalBlobs = artifact.ExternalBlobs
		localBlobs = artifact.LocalBlobs
		// The common no-compaction case already has the final input bootstrap.
		if path := c.String("output-bootstrap"); c.String("cache-dir") != "" || path != "" && (artifact.Pruned || artifact.Compacted || path != bootstrapPath) {
			outputBootstrap = artifact.BootstrapPath
		}
	} else if multiSource {
		srcs := make([]pipeline.Source, 0, len(sources))
		for _, s := range sources {
			if isDir(s) {
				srcs = append(srcs, pipeline.Source{Dir: s})
				continue
			}
			logrus.Infof("pulling source image %s", s)
			desc, err := provider.Pull(ctx, s, remote.PullAll, remote.Source)
			if err != nil {
				return errors.Wrapf(err, "pull %q", s)
			}
			srcs = append(srcs, pipeline.Source{Image: &desc})
		}

		logrus.Infof("converting %d sources to nydus format", len(srcs))
		newDesc, err = pipeline.ConvertMultiSource(ctx, provider.ContentStore(), pipeline.MultiSourceOption{
			BuilderPath:        c.String("builder"),
			WorkDir:            scratchDir,
			ChunkSize:          uint32(c.Uint("chunk-size")),
			EROFSDataAlignment: uint32(c.Uint("erofs-data-alignment")),
			Compressor:         compressor,
			LogLevel:           c.String("log-level"),
			Platform:           platform,
			Sources:            srcs,
			AppendInBootstrap:  appendFiles,
			Annotations:        manifestAnnotations,
		})
		if err != nil {
			return errors.Wrap(err, "convert multiple sources")
		}
	} else if isLocalDir {
		source := sources[0]
		logrus.Infof("converting local directory %s to nydus format", source)
		newDesc, err = pipeline.ConvertLocalDir(ctx, provider.ContentStore(), pipeline.LocalDirOption{
			BuilderPath:        c.String("builder"),
			WorkDir:            scratchDir,
			ChunkSize:          uint32(c.Uint("chunk-size")),
			EROFSDataAlignment: uint32(c.Uint("erofs-data-alignment")),
			Compressor:         compressor,
			LogLevel:           c.String("log-level"),
			SourceDir:          source,
			AppendInBootstrap:  appendFiles,
			Annotations:        manifestAnnotations,
			Platform:           platform,
		})
		if err != nil {
			return errors.Wrap(err, "convert local directory")
		}
	} else {
		source := sources[0]
		logrus.Infof("pulling source image %s", source)
		srcDesc, err := provider.Pull(ctx, source, remote.PullAll, remote.Source)
		if err != nil {
			return errors.Wrapf(err, "pull %q", source)
		}

		logrus.Infof("converting image to nydus format")
		// Converted layer blobs are uploaded as soon as they are built, so the
		// registry upload overlaps the remaining layer conversions; the final
		// push then skips the blobs that already landed. A failed conversion
		// cancels the uploads.
		var eagerPush errgroup.Group
		pushCtx, cancelPush := context.WithCancel(ctx)
		defer cancelPush()
		newDesc, err = pipeline.Convert(ctx, provider.ContentStore(), srcDesc, pipeline.Option{
			BuilderPath:        c.String("builder"),
			WorkDir:            scratchDir,
			ChunkSize:          uint32(c.Uint("chunk-size")),
			EROFSDataAlignment: uint32(c.Uint("erofs-data-alignment")),
			Compressor:         c.String("compressor"),
			LogLevel:           c.String("log-level"),
			PlatformMC:         platformMC,
			Annotations:        manifestAnnotations,
			OnBlobConverted: func(desc ocispec.Descriptor) {
				eagerPush.Go(func() error {
					if err := provider.PushBlob(pushCtx, desc, target); err != nil && pushCtx.Err() == nil {
						// Non-fatal: the final push uploads it again.
						logrus.Warnf("eager blob push %s: %v", desc.Digest, err)
					}
					return nil
				})
			},
		})
		if err != nil {
			cancelPush()
		}
		// Eager pushes never return errors (failures fall back to the final
		// push); waiting only bounds their lifetime.
		_ = eagerPush.Wait()
		if err != nil {
			return errors.Wrap(err, "convert")
		}

		// Report the total layer size of both images so the conversion's size
		// impact is visible. Errors here are non-fatal.
		cs := provider.ContentStore()
		if srcSize, err := totalLayerSize(ctx, cs, srcDesc, platformMC); err != nil {
			logrus.Warnf("failed to compute source image size: %v", err)
		} else if dstSize, err := totalLayerSize(ctx, cs, *newDesc, platformMC); err != nil {
			logrus.Warnf("failed to compute target image size: %v", err)
		} else {
			logrus.Infof("image size: oci %s -> nydus %s",
				humanize.IBytes(srcSize), humanize.IBytes(dstSize))
		}
	}

	for _, blob := range externalBlobs {
		parent := parentBlobSources[blob.Digest]
		if parent == "" {
			continue
		}
		sameRepo, err := remote.SameRepository(parent, target)
		if err != nil {
			return err
		}
		if !sameRepo {
			if err := provider.EnsureParentBlobs(ctx, []ocispec.Descriptor{blob}, parent, target); err != nil {
				return err
			}
		}
	}

	if len(localBlobs) > 0 {
		logrus.Infof("uploading %d local nydus artifact blob(s)", len(localBlobs))
		// Cancel the other uploads once one fails.
		uploads, uploadCtx := errgroup.WithContext(ctx)
		for _, blob := range localBlobs {
			blob := blob
			uploads.Go(func() error {
				if err := provider.PushBlobFile(uploadCtx, blob.Path, blob.Descriptor, target); err != nil {
					return errors.Wrapf(err, "push local artifact blob %s", blob.Descriptor.Digest)
				}
				return nil
			})
		}
		if err := uploads.Wait(); err != nil {
			return err
		}
	}

	logrus.Infof("pushing nydus image %s", target)
	if len(externalBlobs) == 0 && len(localBlobs) == 0 {
		if err := provider.Push(ctx, *newDesc, target); err != nil {
			return errors.Wrapf(err, "push %q", target)
		}
	} else {
		skip := map[digest.Digest]struct{}{}
		for _, blob := range externalBlobs {
			skip[blob.Digest] = struct{}{}
		}
		for _, blob := range localBlobs {
			skip[blob.Descriptor.Digest] = struct{}{}
		}
		if err := provider.PushSkipping(ctx, *newDesc, target, skip); err != nil {
			return errors.Wrapf(err, "push %q", target)
		}
	}

	if cache := c.String("cache-dir"); cache != "" {
		if err := completeCachePublication(cache, outputBootstrap, c.String("output-bootstrap"), contentDir, *newDesc, uploadedBlobs); err != nil {
			return errors.Wrap(err, "save cache publication result")
		}
	} else if path := c.String("output-bootstrap"); path != "" && outputBootstrap != "" {
		if err := saveBootstrap(path, outputBootstrap); err != nil {
			return errors.Wrap(err, "save published bootstrap")
		}
	}

	sourceLabel := strings.Join(sources, ", ")
	if artifactMode {
		sourceLabel = bootstrapPath
	}
	logrus.Infof("done: %s -> %s (%s)", sourceLabel, target, newDesc.Digest)
	return nil
}

// isDir reports whether path exists and is a local directory (as opposed to
// an OCI image reference).
func isDir(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

// totalLayerSize resolves rootDesc (a manifest or a multi-platform index) for
// the requested platform and returns the sum of its layer descriptor sizes.
func totalLayerSize(ctx context.Context, cs content.Store, rootDesc ocispec.Descriptor, platformMC platforms.MatchComparer) (uint64, error) {
	manifestDesc, err := oci.ResolveManifest(ctx, cs, rootDesc, platformMC)
	if err != nil {
		return 0, err
	}

	var manifest ocispec.Manifest
	if err := oci.ReadJSON(ctx, cs, manifestDesc, &manifest); err != nil {
		return 0, errors.Wrap(err, "read manifest")
	}

	var total uint64
	for _, layer := range manifest.Layers {
		if layer.Size > 0 {
			total += uint64(layer.Size)
		}
	}
	return total, nil
}

func checkCommand() *cli.Command {
	return &cli.Command{
		Name:  "check",
		Usage: "Validate the consistency of an OCI and/or nydus image",
		Flags: []cli.Flag{
			&cli.StringFlag{
				Name:    "source",
				Aliases: []string{"s"},
				Usage:   "source image reference (OCI or nydus); may be empty",
			},
			&cli.StringFlag{
				Name:    "target",
				Aliases: []string{"t"},
				Usage:   "target image reference (OCI or nydus); may be empty",
			},
			&cli.StringFlag{
				Name:  "builder",
				Usage: "path to the nydus binary",
				Value: "nydus",
			},
			&cli.StringFlag{
				Name:  "work-dir",
				Usage: "directory for checking artifacts and single-image exports",
				Value: "./output",
			},
			&cli.StringFlag{
				Name:  "platform",
				Usage: "check only the given platform (e.g. linux/amd64); defaults to the host platform",
			},
			&cli.BoolFlag{
				Name:  "source-insecure",
				Usage: "skip TLS certificate verification for the source registry",
			},
			&cli.BoolFlag{
				Name:  "source-plain-http",
				Usage: "use plain HTTP to talk to the source registry",
			},
			&cli.BoolFlag{
				Name:  "target-insecure",
				Usage: "skip TLS certificate verification for the target registry",
			},
			&cli.BoolFlag{
				Name:  "target-plain-http",
				Usage: "use plain HTTP to talk to the target registry",
			},
			&cli.StringFlag{
				Name:  "log-level",
				Usage: "log level: trace, debug, info, warn, error",
				Value: "info",
			},
		},
		Action: runCheck,
	}
}

func runCheck(c *cli.Context) error {
	ctx, stop := setupCommand(c)
	defer stop()

	source := c.String("source")
	target := c.String("target")
	if source == "" && target == "" {
		return errors.New("at least one of --source or --target must be provided")
	}

	platformMC := platforms.Default()
	if p := c.String("platform"); p != "" {
		parsed, err := platforms.Parse(p)
		if err != nil {
			return errors.Wrapf(err, "invalid platform %q", p)
		}
		platformMC = platforms.OnlyStrict(parsed)
	}

	// Prepare the work directory. It holds checking scratch state and, for
	// single-image checks, the exported metadata; it is never auto-removed.
	workDir := c.String("work-dir")
	if workDir == "" {
		workDir = "./output"
	}
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		return errors.Wrapf(err, "create work dir %q", workDir)
	}

	chk, err := checker.New(checker.Option{
		Source:          source,
		Target:          target,
		BuilderPath:     c.String("builder"),
		WorkDir:         workDir,
		SourceInsecure:  c.Bool("source-insecure"),
		SourcePlainHTTP: c.Bool("source-plain-http"),
		TargetInsecure:  c.Bool("target-insecure"),
		TargetPlainHTTP: c.Bool("target-plain-http"),
		LogLevel:        c.String("log-level"),
		PlatformMC:      platformMC,
	})
	if err != nil {
		return errors.Wrap(err, "create checker")
	}

	if err := chk.Check(ctx); err != nil {
		return errors.Wrap(err, "check")
	}

	logrus.Infof("check passed")
	return nil
}

func joinWork(base, sub string) string {
	return base + string(os.PathSeparator) + sub
}

func mountCommand() *cli.Command {
	return &cli.Command{
		Name:  "mount",
		Usage: "Mount an OCI or nydus image at a local mountpoint",
		Flags: []cli.Flag{
			&cli.StringFlag{
				Name:     "target",
				Aliases:  []string{"t"},
				Usage:    "target image reference (OCI or nydus)",
				Required: true,
			},
			&cli.StringFlag{
				Name:     "mountpoint",
				Aliases:  []string{"m"},
				Usage:    "directory to mount the image at",
				Required: true,
			},
			&cli.StringFlag{
				Name:  "builder",
				Usage: "path to the nydus binary",
				Value: "nydus",
			},
			&cli.StringFlag{
				Name:  "work-dir",
				Usage: "scratch directory for mounting (defaults to a temp dir)",
			},
			&cli.StringFlag{
				Name:  "platform",
				Usage: "mount only the given platform (e.g. linux/amd64); defaults to the host platform",
			},
			&cli.BoolFlag{
				Name:  "target-insecure",
				Usage: "skip TLS certificate verification for the target registry",
			},
			&cli.BoolFlag{
				Name:  "target-plain-http",
				Usage: "use plain HTTP to talk to the target registry",
			},
			&cli.BoolFlag{
				Name:  "prefetch",
				Usage: "enable background blob prefetch after mounting (off by default)",
			},
			&cli.StringFlag{
				Name:  "log-level",
				Usage: "log level: trace, debug, info, warn, error",
				Value: "info",
			},
		},
		Action: runMount,
	}
}

func runMount(c *cli.Context) error {
	ctx, stop := setupCommand(c)
	defer stop()

	target := c.String("target")
	mountpoint := c.String("mountpoint")

	platformMC := platforms.Default()
	if p := c.String("platform"); p != "" {
		parsed, err := platforms.Parse(p)
		if err != nil {
			return errors.Wrapf(err, "invalid platform %q", p)
		}
		platformMC = platforms.OnlyStrict(parsed)
	}

	if err := os.MkdirAll(mountpoint, 0o755); err != nil {
		return errors.Wrapf(err, "create mountpoint %q", mountpoint)
	}

	workDir, cleanupWorkDir, err := scratchWorkDir(c, "nydusify-mount-")
	if err != nil {
		return err
	}
	defer cleanupWorkDir()

	mnt, err := mounter.NewMounter(mounter.MountOption{
		Target:          target,
		Mountpoint:      mountpoint,
		BuilderPath:     c.String("builder"),
		WorkDir:         workDir,
		TargetInsecure:  c.Bool("target-insecure"),
		TargetPlainHTTP: c.Bool("target-plain-http"),
		Prefetch:        c.Bool("prefetch"),
		LogLevel:        c.String("log-level"),
		PlatformMC:      platformMC,
	})
	if err != nil {
		return errors.Wrap(err, "create mounter")
	}

	if err := mnt.Mount(ctx); err != nil {
		return errors.Wrap(err, "mount")
	}
	return nil
}

func optimizeCommand() *cli.Command {
	return &cli.Command{
		Name:  "optimize",
		Usage: "Build an ondemand blob from a /trace access pattern and push an optimized nydus image",
		Flags: []cli.Flag{
			&cli.StringFlag{
				Name:     "trace-file",
				Usage:    "path to the JSON saved from a mount's apiserver /trace endpoint: the chunk groups the workload read on demand, which the ondemand blob is built from",
				Required: true,
			},
			&cli.StringFlag{
				Name:  "type",
				Usage: "artifact to build, passed through to nydus optimize --type: ondemand",
				Value: nydus.DefaultOptimizeType,
			},
			&cli.StringFlag{
				Name:     "source",
				Aliases:  []string{"s"},
				Usage:    "source nydus image reference",
				Required: true,
			},
			&cli.StringFlag{
				Name:     "target",
				Aliases:  []string{"t"},
				Usage:    "optimized nydus image reference to push",
				Required: true,
			},
			&cli.StringFlag{
				Name:  "builder",
				Usage: "path to the nydus binary",
				Value: "nydus",
			},
			&cli.StringFlag{
				Name:  "work-dir",
				Usage: "scratch directory for optimizing (defaults to a temp dir)",
			},
			&cli.StringFlag{
				Name:  "platform",
				Usage: "optimize only the given platform (e.g. linux/amd64); defaults to the host platform",
			},
			&cli.BoolFlag{
				Name:  "source-insecure",
				Usage: "skip TLS certificate verification for the source registry",
			},
			&cli.BoolFlag{
				Name:  "source-plain-http",
				Usage: "use plain HTTP to talk to the source registry",
			},
			&cli.BoolFlag{
				Name:  "target-insecure",
				Usage: "skip TLS certificate verification for the target registry",
			},
			&cli.BoolFlag{
				Name:  "target-plain-http",
				Usage: "use plain HTTP to talk to the target registry",
			},
			&cli.StringFlag{
				Name:  "log-level",
				Usage: "log level: trace, debug, info, warn, error",
				Value: "info",
			},
		},
		Action: runOptimize,
	}
}

func runOptimize(c *cli.Context) error {
	ctx, stop := setupCommand(c)
	defer stop()

	platformMC := platforms.Default()
	if p := c.String("platform"); p != "" {
		parsed, err := platforms.Parse(p)
		if err != nil {
			return errors.Wrapf(err, "invalid platform %q", p)
		}
		platformMC = platforms.OnlyStrict(parsed)
	}

	workDir, cleanupWorkDir, err := scratchWorkDir(c, "nydusify-optimize-")
	if err != nil {
		return err
	}
	defer cleanupWorkDir()

	opt, err := optimizer.NewOptimizer(optimizer.OptimizeOption{
		Source:          c.String("source"),
		Target:          c.String("target"),
		TraceFile:       c.String("trace-file"),
		Type:            c.String("type"),
		BuilderPath:     c.String("builder"),
		WorkDir:         workDir,
		SourceInsecure:  c.Bool("source-insecure"),
		SourcePlainHTTP: c.Bool("source-plain-http"),
		TargetInsecure:  c.Bool("target-insecure"),
		TargetPlainHTTP: c.Bool("target-plain-http"),
		LogLevel:        c.String("log-level"),
		PlatformMC:      platformMC,
	})
	if err != nil {
		return errors.Wrap(err, "create optimizer")
	}

	if err := opt.Optimize(ctx); err != nil {
		return errors.Wrap(err, "optimize")
	}

	logrus.Infof("optimized %s -> %s", c.String("source"), c.String("target"))
	return nil
}
