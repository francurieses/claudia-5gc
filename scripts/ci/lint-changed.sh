#!/usr/bin/env bash
# scripts/ci/lint-changed.sh — golangci-lint on changed lines only, in the three
# Go modules (root, nf/nrf, tools/mgmt-portal), with the repository .golangci.yml.
# Findings that already existed on unchanged lines do not fail the run.
#
# Usage: scripts/ci/lint-changed.sh [<base-rev>]
#
# Without <base-rev> the base comes from the environment set by the CI workflow:
#   EVENT_NAME=pull_request  merge base of HEAD and origin/$BASE_REF
#   otherwise (push, local)  $BEFORE_SHA when it is a commit reachable from HEAD;
#                            else (all zeros, force push, unset) the merge base
#                            with origin/$DEFAULT_BRANCH (default: main);
#                            else HEAD~1
#
# Env: GOLANGCI_LINT  path of the binary (default: golangci-lint from PATH)
#
# Needs golangci-lint v2 built with Go >= 1.26 and full git history. Type-check
# errors fail the run too (golangci-lint does not filter them by changed lines).
# A finding that a change causes on an unchanged line (for example a function
# that becomes unused) is not reported. Files behind the `functional` build tag
# are not linted, as in `make lint`; the build job vets them.
#
# Exit codes: 0 clean, 1 findings or linter error, 2 usage/setup error.

set -euo pipefail

die() { echo "lint-changed: $*" >&2; exit 2; }

[ "$#" -le 1 ] || die "usage: $0 [<base-rev>]"

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$ROOT"

LINT="${GOLANGCI_LINT:-golangci-lint}"
command -v "$LINT" >/dev/null 2>&1 || die "$LINT not found (see scripts/ci/install-golangci-lint.sh)"
ver=$("$LINT" version 2>&1) || die "cannot run $LINT version"
grep -qE 'has version v?2\.' <<<"$ver" || die "golangci-lint v2 required, got: $ver"
gov=$(sed -nE 's/.*built with go([0-9]+)\.([0-9]+).*/\1 \2/p' <<<"$ver")
[ -n "$gov" ] || die "cannot read the Go version golangci-lint was built with: $ver"
read -r major minor <<<"$gov"
if [ "$major" -lt 1 ] || { [ "$major" -eq 1 ] && [ "$minor" -lt 26 ]; }; then
	die "golangci-lint must be built with Go >= 1.26, got: $ver"
fi

# commit_of REV — full id of the commit, or nothing.
commit_of() { git rev-parse --verify --quiet "$1^{commit}" 2>/dev/null || true; }

resolve_base() {
	local head mb="" before="${BEFORE_SHA:-}" def="${DEFAULT_BRANCH:-main}"
	head=$(commit_of HEAD)
	if [ "${EVENT_NAME:-}" = "pull_request" ]; then
		[ -n "${BASE_REF:-}" ] || die "EVENT_NAME=pull_request but BASE_REF is empty"
		git merge-base "origin/$BASE_REF" HEAD || die "no merge base with origin/$BASE_REF (shallow clone?)"
		return
	fi
	if [ -n "$before" ] && [ -n "${before//0/}" ] && [ -n "$(commit_of "$before")" ] &&
		git merge-base --is-ancestor "$before" HEAD; then
		commit_of "$before"
		return
	fi
	mb=$(git merge-base "origin/$def" HEAD 2>/dev/null || true)
	if [ -n "$mb" ] && [ "$mb" != "$head" ]; then
		echo "$mb"
		return
	fi
	commit_of HEAD~1
}

if [ "$#" -eq 1 ]; then
	BASE=$(commit_of "$1")
else
	BASE=$(resolve_base)
	BASE=$(commit_of "$BASE")
fi
[ -n "$BASE" ] || die "cannot resolve the base revision (shallow clone, or unknown revision)"

# The portal embeds internal/assets/static (built by `npm run build`), and does
# not type-check without it. Create a placeholder only when there is no build,
# and remove only what was created here.
STATIC="tools/mgmt-portal/internal/assets/static"
MADE_DIR=""
MADE_FILE=""
cleanup() {
	[ -z "$MADE_FILE" ] || rm -f "$MADE_FILE"
	[ -z "$MADE_DIR" ] || rmdir "$MADE_DIR" 2>/dev/null || true
}
trap cleanup EXIT
if [ -d tools/mgmt-portal ] && [ -z "$(ls -A "$STATIC" 2>/dev/null)" ]; then
	if [ ! -d "$STATIC" ]; then
		mkdir -p "$STATIC"
		MADE_DIR="$ROOT/$STATIC"
	fi
	MADE_FILE="$ROOT/$STATIC/.lint-placeholder"
	: >"$MADE_FILE"
fi

echo "lint-changed: base $BASE ($(git log -1 --format=%s "$BASE"))"

# lint_module DIR PACKAGES...
rc=0
lint_module() {
	local dir="$1" st=0
	shift
	[ -f "$dir/go.mod" ] || { echo "lint-changed: $dir: no go.mod, skipped"; return 0; }
	echo "==> lint $dir"
	(cd "$dir" && GOWORK=off GOOS="${GOOS:-linux}" "$LINT" run \
		--config "$ROOT/.golangci.yml" \
		--new-from-rev "$BASE" \
		--max-issues-per-linter 0 --max-same-issues 0 \
		--timeout 15m \
		"$@") || st=$?
	if [ "$st" -ne 0 ]; then
		echo "lint-changed: $dir: golangci-lint exit $st" >&2
		rc=1
	fi
}

lint_module . ./...
lint_module nf/nrf ./...
# Not ./... here: web/node_modules may contain Go files.
lint_module tools/mgmt-portal ./cmd/... ./internal/...

exit "$rc"
