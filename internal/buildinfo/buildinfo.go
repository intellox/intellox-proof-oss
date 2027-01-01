// SPDX-License-Identifier: Apache-2.0

// Package buildinfo carries the release version stamped at build time.
package buildinfo

// Version is set with -ldflags "-X .../internal/buildinfo.Version=vX.Y.Z".
var Version = "dev"
