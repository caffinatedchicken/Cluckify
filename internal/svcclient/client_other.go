//go:build !windows

package svcclient

import (
	"errors"

	"github.com/caffinatedchicken/Cluckify/internal/svcproto"
)

type State int

const (
	NotInstalled State = iota
	Stopped
	Running
	Other
)

var ErrNotInstalled = errors.New("the CLUCKIFY service exists on Windows only")

func ServiceState() (State, uint32)            { return NotInstalled, 0 }
func Query(string) (*svcproto.Response, error) { return nil, ErrNotInstalled }

// QueryPath is not available outside Windows.
func QueryPath(string, string) (*svcproto.Response, error) { return nil, ErrNotInstalled }
