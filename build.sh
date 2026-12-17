#!/usr/bin/env bash
# Builds Cluckify.exe for Windows x64 (works from Linux, macOS or Windows/Git Bash).
# Requires Go 1.24+. The resource step (icon/manifest) needs windres from
# mingw-w64; if it is missing, the committed rsrc_windows_amd64.syso is used.
set -euo pipefail
cd "$(dirname "$0")"
VERSION="${VERSION:-0.1.0}"
if command -v x86_64-w64-mingw32-windres >/dev/null 2>&1; then
  (cd assets && x86_64-w64-mingw32-windres --preprocessor=cpp --preprocessor-arg=-P -O coff -i cluckify.rc -o ../cmd/cluckify/rsrc_windows_amd64.syso)
elif command -v windres >/dev/null 2>&1; then
  (cd assets && windres -O coff -i cluckify.rc -o ../cmd/cluckify/rsrc_windows_amd64.syso)
fi
mkdir -p dist
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath \
  -ldflags "-s -w -H windowsgui -X github.com/caffinatedchicken/Cluckify/internal/version.Version=${VERSION}" \
  -o dist/Cluckify.exe ./cmd/cluckify
echo "Built dist/Cluckify.exe"
# Optional privileged parts (WFP 0.3). Console programs; Cluckify.exe does not
# depend on them and works without them (portable proxy mode).
for tool in cluckify-svc cluckify-recover; do
  GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath \
    -ldflags "-s -w -X github.com/caffinatedchicken/Cluckify/internal/version.Version=${VERSION}" \
    -o "dist/${tool}.exe" "./cmd/${tool}"
  echo "Built dist/${tool}.exe"
done
