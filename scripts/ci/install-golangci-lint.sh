#!/usr/bin/env bash
# scripts/ci/install-golangci-lint.sh — install the pinned golangci-lint release
# binary (linux amd64 / arm64) into a directory, verified against a pinned SHA-256.
#
# Usage: scripts/ci/install-golangci-lint.sh <dir>
#
# The binary must be built with Go >= 1.26 to load this module; the official
# v2.14.0 release is. To upgrade: change VERSION and copy both sums from the
# release's golangci-lint-<version>-checksums.txt.

set -euo pipefail

VERSION="2.14.0"
SHA256_AMD64="ab90aeb7b066f92a33415b638a50fe5344bbb75a0d32ad30cc248d88f81032ab"
SHA256_ARM64="ee7ec5f3453d15ddf106fae5a4d6c71737712348a979d1fe9cd52ec7ea299bae"

die() { echo "install-golangci-lint: $*" >&2; exit 1; }

[ "$#" -eq 1 ] && [ -n "$1" ] || { echo "usage: $0 <dir>" >&2; exit 2; }
DEST="$1"

[ "$(uname -s)" = "Linux" ] || die "only Linux is supported (got $(uname -s))"
case "$(uname -m)" in
	x86_64 | amd64) ARCH="amd64"; SUM="$SHA256_AMD64" ;;
	aarch64 | arm64) ARCH="arm64"; SUM="$SHA256_ARM64" ;;
	*) die "unsupported architecture $(uname -m)" ;;
esac

NAME="golangci-lint-$VERSION-linux-$ARCH"
URL="https://github.com/golangci/golangci-lint/releases/download/v$VERSION/$NAME.tar.gz"

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

curl -fsSL --retry 5 --retry-delay 5 --retry-all-errors -o "$TMP/$NAME.tar.gz" "$URL"
echo "$SUM  $TMP/$NAME.tar.gz" | sha256sum -c - >/dev/null || die "checksum mismatch for $NAME.tar.gz"
tar -xzf "$TMP/$NAME.tar.gz" -C "$TMP" "$NAME/golangci-lint"
mkdir -p "$DEST"
install -m 0755 "$TMP/$NAME/golangci-lint" "$DEST/golangci-lint"
echo "install-golangci-lint: v$VERSION installed in $DEST"
