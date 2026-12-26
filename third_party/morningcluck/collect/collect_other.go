//go:build !windows

package collect

import (
	"errors"

	"github.com/caffinatedchicken/TheMorningCluck/night"
)

// Collector is Windows-only.
type Collector struct{}

// New returns a collector that always fails outside Windows.
func New() *Collector { return &Collector{} }

// Take is not available outside Windows.
func (c *Collector) Take() (night.Snapshot, error) {
	return night.Snapshot{}, errors.New("The Morning Cluck watches Windows only")
}

// Elevated is always false outside Windows.
func Elevated() bool { return false }
