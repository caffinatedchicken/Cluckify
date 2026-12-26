module github.com/caffinatedchicken/Cluckify

go 1.24

require (
	github.com/caffinatedchicken/TheMorningCluck v0.0.0
	github.com/tailscale/wf v0.0.0
	go4.org/netipx v0.0.0
	golang.org/x/sys v0.30.0
)

// Vendored, pinned copies – see third_party/README.md. wf, netipx and x/sys are
// imported only by cmd/cluckify-svc and cmd/cluckify-recover; Cluckify.exe uses
// The Morning Cluck for its "Morning paper" page.
replace (
	github.com/caffinatedchicken/TheMorningCluck => ./third_party/morningcluck
	github.com/tailscale/wf => ./third_party/wf
	go4.org/netipx => ./third_party/netipx
	golang.org/x/sys => ./third_party/xsys
)
