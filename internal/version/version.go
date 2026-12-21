// Package version exposes application name and build metadata injected at compile time.
package version

import (
	"fmt"
	"strings"
)

// AppName is the display name of the application.
const AppName = "Go Web Server"

var (
	// Version is the semantic version of the application, overridden via -ldflags -X.
	Version = "1.3.6"

	// Commit is the short Git commit hash for the build, overridden via -ldflags -X.
	Commit = "none"

	// BuildDate is the UTC RFC3339 build timestamp, overridden via -ldflags -X.
	BuildDate = "unknown"
)

// Display returns the application name and version string, such as "Go Web Server v1.3.6".
func Display() string {
	return fmt.Sprintf("%s v%s", AppName, strings.TrimPrefix(Version, "v"))
}

// Full returns the display string along with commit hash and build timestamp.
func Full() string {
	return fmt.Sprintf("%s (commit: %s, built: %s)", Display(), Commit, BuildDate)
}
