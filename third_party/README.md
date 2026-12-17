# Vendored third-party code (used only by cluckify-svc and cluckify-recover)

Pinned, unmodified copies (tests, examples and code generators removed). The
portable Cluckify.exe does not link any of this.

| Module | Upstream | Commit | Licence |
|---|---|---|---|
| github.com/tailscale/wf | https://github.com/tailscale/wf | 6fbb0a674ee67f6c9b99eb7ce8a4330bb0145ec9 | BSD-3-Clause (wf/LICENSE) |
| golang.org/x/sys (windows/ only) | https://github.com/golang/sys | 863b3c4ac4975ff758815fa8d01acb6771f37177 (v0.30.0) | BSD-3-Clause + patent grant (xsys/LICENSE, xsys/PATENTS) |
| go4.org/netipx | https://github.com/go4org/netipx | 3075585bcbeb7a9f042662e543b03efe900018be | BSD-3-Clause (netipx/LICENSE) |

**Local addition:** `wf/zz_cluckify_transaction.go` – the `Session.BeginTransaction` / `Commit` / `Abort` wrapper copied unchanged from upstream wf commit a7e78b7e39687777e93de0121f66bf43179e5ac6 (same licence); the pinned commit already has the syscalls.

go.mod files were reduced to what is needed to build offline (tool-only
dependencies of wf removed). To update: replace the directory with a new
upstream checkout, record the new commit here, re-run all tests and the
Windows test checklist.
