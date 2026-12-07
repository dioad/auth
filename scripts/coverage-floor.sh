#!/usr/bin/env bash
# coverage-floor.sh - runs the tests of the given packages and fails if any of
# them covers less than COVERAGE_FLOOR percent (default 70) of its statements.
# A package with test files but no statements, or with no test files, is
# reported but never fails the check.
#
# Usage: scripts/coverage-floor.sh ./http/basic/... ./http/server
set -euo pipefail

readonly floor="${COVERAGE_FLOOR:-70}"

if [[ $# -eq 0 ]]; then
  echo "usage: $0 <package pattern>..." >&2
  exit 2
fi

results="$(go test -cover "$@")"
printf '%s\n' "${results}"

awk -v floor="${floor}" '
  match($0, /coverage: [0-9.]+%/) {
    pct = substr($0, RSTART + 10, RLENGTH - 11) + 0
    if ($1 == "ok" && pct < floor) {
      printf "coverage of %s is %.1f%%, below the %s%% floor\n", $2, pct, floor
      failed = 1
    }
  }
  END { exit failed }
' <<<"${results}"
