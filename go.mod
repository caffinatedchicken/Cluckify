module github.com/caffinatedchicken/Cluckify

go 1.24

require (
	github.com/tailscale/wf v0.0.0
	go4.org/netipx v0.0.0
	golang.org/x/sys v0.30.0
)

// Vendored, pinned copies – see third_party/README.md. Only cmd/cluckify-svc
// and cmd/cluckify-recover import them.
replace (
	github.com/tailscale/wf => ./third_party/wf
	go4.org/netipx => ./third_party/netipx
	golang.org/x/sys => ./third_party/xsys
)
