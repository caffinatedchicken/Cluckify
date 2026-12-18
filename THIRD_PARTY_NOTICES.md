# Third-party notices

## Code included in CLUCKIFY

**None.** CLUCKIFY 0.1 uses only:

- **The Go standard library and toolchain** – BSD-3-Clause, © The Go Authors. Statically linked into `Cluckify.exe`. https://go.dev/LICENSE
- **Windows system DLLs** (user32, gdi32, comctl32, kernel32, iphlpapi, crypt32, shell32, comdlg32, uxtheme, dwmapi, ntdll). These are part of the operating system and are loaded at run time, not redistributed.

The icon and all other assets were created for this project and are covered by the project's GPLv3 license.

## Projects studied / candidates for future versions

These are **not** included. Licenses were checked on 2026-12-17; re-verify the `LICENSE` file of the exact version before reusing any code.

| Project | Use for CLUCKIFY | License | GPLv3-compatible? |
|---|---|---|---|
| [WinDivert](https://github.com/basil00/WinDivert) | Packet capture/redirection driver (possible transparent proxying) | Dual: LGPLv3 **or** GPLv2 | Yes, under the LGPLv3 option |
| [simplewall](https://github.com/henrypp/simplewall) | Reference WFP firewall design | GPLv3 | Yes |
| [Portmaster](https://github.com/safing/portmaster) | Reference app firewall and network monitor in Go | GPLv3 (older versions AGPLv3) | Yes (check the version) |
| [Sandboxie Classic](https://github.com/sandboxie-plus/Sandboxie) | Sandboxing reference for CLUCKBOX | Classic: GPLv3+; **Plus: custom license** | Classic yes; Plus **no** |
| [Minimal Firewall](https://github.com/deminimis/minimalfirewall) | Windows Firewall front-end reference | AGPLv3 | Yes, with AGPL obligations |

## Data sources (planned, not bundled)

Blocklists and DNS resolvers are **user-selected at run time** and never shipped inside CLUCKIFY. Status checked 2026-12-17; details in [docs/PRIVACY_GATEWAY.md](docs/PRIVACY_GATEWAY.md).

| Source | License / terms | Status |
|---|---|---|
| [HaGeZi DNS Blocklists](https://github.com/hagezi/dns-blocklists) (Multi PRO, TIF) | GPL-3.0 | In the in-app catalog; downloaded only on click, license shown first |
| [StevenBlack hosts](https://github.com/StevenBlack/hosts) | MIT for the author's list; aggregated sources keep their own licenses (e.g. CC BY 3.0) | In the in-app catalog; license note shown first |
| OISD | Unclear / conflicting information | Not suggested |
| Quad9, Cloudflare, AdGuard DNS, Control D (free resolvers) | Provider terms and privacy policies | Presets, off by default |
| Mullvad public DNS | Service discontinued 2 Nov 2026 | Excluded |

## License compatibility summary (for contributors)

CLUCKIFY is GPLv3. You may add dependencies under MIT, BSD-2/3-Clause, Apache-2.0, LGPLv3, GPLv3 or AGPLv3 (the last imposes network-use obligations on the combined work). GPLv2-*only* code is **not** compatible. Every new dependency must be listed here with its verified license.


## Vendored Go modules (used only by cluckify-svc.exe and cluckify-recover.exe)

See third_party/README.md for pinned commits.

- **github.com/tailscale/wf** – BSD-3-Clause, Copyright (c) The Inet.af AUTHORS. Full text: third_party/wf/LICENSE. Local addition `zz_cluckify_transaction.go` copied unchanged from upstream commit a7e78b7 (same licence). Local fix in `malloc.go`: 8-byte alignment of arena allocations (crash fix, see third_party/README.md).
- **golang.org/x/sys** (windows packages) – BSD-3-Clause, Copyright The Go Authors, with the Go additional patent grant. Full text: third_party/xsys/LICENSE and PATENTS.
- **go4.org/netipx** – BSD-3-Clause, Copyright (c) The Inet.af AUTHORS. Full text: third_party/netipx/LICENSE.
