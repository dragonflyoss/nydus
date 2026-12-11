/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package cmd

import (
	"context"
	"fmt"

	"github.com/containerd/log"
	"github.com/spf13/cobra"

	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/config"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/installer"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/systemd"
)

// installCmd represents the install command, the DaemonSet entrypoint. It
// has no flag of its own: the installer section of the config file holds its
// settings.
var installCmd = &cobra.Command{
	Use:               "install",
	Short:             "Install nydus-snapshotter onto the host and keep its config and credentials in sync",
	Args:              cobra.NoArgs,
	DisableAutoGenTag: true,
	SilenceUsage:      true,
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg := config.New()
		if err := cfg.Load(configPath); err != nil {
			return err
		}

		if err := log.SetLevel(cfg.Log.Level); err != nil {
			return fmt.Errorf("set log level: %w", err)
		}

		return runInstall(cmd.Context(), cfg)
	},
}

// runInstall installs the snapshotter onto the host as the config says, then
// keeps the config file cfg was loaded from and the Kubernetes credentials in
// sync until ctx is done.
func runInstall(ctx context.Context, cfg *config.Config) error {
	systemd := systemd.New()
	defer systemd.Close()

	installer, err := installer.New(cfg, systemd)
	if err != nil {
		return err
	}

	return installer.Run(ctx)
}
