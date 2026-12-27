// Package version tells which build is running.
package version

import "runtime/debug"

// release is set by scripts/release.sh.
var release string

// String is the release, or the commit for other builds.
func String() string {
	if release != "" {
		return release
	}
	if b, ok := debug.ReadBuildInfo(); ok {
		for _, s := range b.Settings {
			if s.Key == "vcs.revision" && len(s.Value) >= 12 {
				return "development build " + s.Value[:12]
			}
		}
	}
	return "development build"
}
