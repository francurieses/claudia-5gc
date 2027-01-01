#!/usr/bin/env bash
# scripts/ci/openapi-drift.sh — fail on missing-mandatory drift between the
# hand-written SBI types and the 3GPP Rel-19 OpenAPI YAMLs.
#
# Usage: scripts/ci/openapi-drift.sh
#
# The YAMLs are pinned to the upstream commit in scripts/ci/openapi-rel19.commit
# so an upstream change cannot fail an unrelated change. They are downloaded only
# when specs/3gpp-openapi/Rel-19/UPSTREAM-COMMIT does not already match.
# To move the pin: put the new commit in that file and run this script.
#
# The checker walks directories, so ./nf/... also covers nf/nrf (own go.mod).
#
# unresolved-ref and bad-annotation fail too: the checker skips the mandatory
# check of such a type, so a wrong annotation would hide a missing attribute.
#
# Exit codes: 0 clean, 1 finding, other = setup or usage error.

set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$ROOT"

PIN=$(tr -d '[:space:]' <scripts/ci/openapi-rel19.commit)
SPEC="specs/3gpp-openapi/Rel-19"

have=""
[ -f "$SPEC/UPSTREAM-COMMIT" ] && have=$(sed -n 's/^commit=//p' "$SPEC/UPSTREAM-COMMIT")
yaml=$(find "$SPEC" -maxdepth 1 -name '*.yaml' 2>/dev/null | head -n 1 || true)

if [ "$have" = "$PIN" ] && [ -n "$yaml" ]; then
	echo "openapi-drift: $SPEC already at $PIN"
else
	OPENAPI_COMMIT="$PIN" ./scripts/sync-openapi.sh Rel-19
fi

# Build the binary: `go run` reports exit code 2 (usage/config) as 1.
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
GOWORK=off go build -o "$TMP/openapi-drift" ./tools/openapi-drift
"$TMP/openapi-drift" -spec "$SPEC" -fail-on missing-mandatory,unresolved-ref,bad-annotation ./nf/... ./shared/...
