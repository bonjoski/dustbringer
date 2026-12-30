package version

import "github.com/bonjoski/kit/buildinfo"

// Version is the canonical semantic version of dustbringer.
// Overridden at build time via -ldflags "-X github.com/bonjoski/dustbringer/pkg/version.Version=..."
var Version = "0.1.1"

// Commit and Date are optionally overridden via -ldflags at release time.
var (
	Commit = "none"
	Date   = "unknown"
)

// Info resolves structured build metadata using bonjoski/kit/buildinfo.
func Info() buildinfo.Info {
	return buildinfo.Resolve("dustbringer", Version, Commit, Date)
}
