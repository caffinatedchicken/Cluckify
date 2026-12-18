// Package version holds build metadata for CLUCKIFY.
package version

// Version is the application version. Overridden at build time with
// -ldflags "-X github.com/caffinatedchicken/Cluckify/internal/version.Version=..."
var Version = "0.3.0-alpha.18"

// Name is the product name.
const Name = "CLUCKIFY"

// Repo is the public source repository.
const Repo = "https://github.com/caffinatedchicken/Cluckify"
