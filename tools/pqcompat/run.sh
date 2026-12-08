#!/bin/bash
# Compatibility harness for additional PCB signatures (part 3 of the
# post-quantum work). Golden files are passed between this checkout ("new")
# and an unmodified export of the base commit ("old"); no topology is needed.
#
#   tools/pqcompat/run.sh [OUT_DIR]
#
# Environment:
#   BASE  base commit of the old side (default: 3b98071, draft-15 code)
#   OLD   directory with an existing old checkout (default: exported from BASE)
#
# The old side is built with the Go version of its own go.mod.
set -euo pipefail

NEW=$(git rev-parse --show-toplevel)
BASE=${BASE:-3b9807194798b4186ec203fa128482dccb3b6469}
OUT=${1:-$(mktemp -d -t pqcompat-out-XXXX)}
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)

if [ -z "${OLD:-}" ]; then
    OLD=$(mktemp -d -t pqcompat-old-XXXX)
    trap 'rm -rf "$OLD"' EXIT
    git -C "$NEW" archive "$BASE" | tar -x -C "$OLD"
fi
OLD_GO=go$(awk '$1 == "go" {print $2; exit}' "$OLD/go.mod")
echo "new: $NEW"
echo "old: $OLD ($BASE, $OLD_GO)"
echo "out: $OUT"

mkdir -p "$OLD/private/pqcompat"
cp "$NEW/tools/pqcompat/old/compat_test.go" "$OLD/private/pqcompat/"
rm -f "$OUT/seg_ab.pb"

echo "== new: generate PKI and segments"
(cd "$NEW" && PQCOMPAT_DIR=$OUT go test -count=1 -tags pqcompat ./private/trust/ \
    -run 'TestPQCompatGenerate$')
echo "== old: decode, verify, extend, DBs, gRPC, connect, registration, lookup; NotifyTRC"
(cd "$OLD" && PQCOMPAT_DIR=$OUT GOTOOLCHAIN=$OLD_GO go test -count=1 -tags pqcompat \
    ./private/pqcompat/ -v -run 'TestOldSide' | grep -E '^(=== RUN|--- |ok|FAIL|PASS)')
echo "== new: extend again and verify; NotifyTRC cases 3/4; sizes"
(cd "$NEW" && PQCOMPAT_DIR=$OUT go test -count=1 -tags pqcompat ./private/trust/ -v \
    -run 'TestPQCompat(Final|NotifyTRC|Sizes)$' | grep -E '^(=== RUN|--- |    ---|ok|FAIL|PASS)')
echo "== results in $OUT"
ls "$OUT"/results_*.json "$OUT"/sizes.json
