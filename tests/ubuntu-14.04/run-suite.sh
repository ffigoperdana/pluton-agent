#!/usr/bin/env bash
# Runs the compiled Agent suite in one of the images of the Dockerfile beside this
# file and prints failures, skipped tests with their reason, and the counts.
# Arguments are options for "node --test", such as --test-shard=1/4.
set -Eeuo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../agent"
. /etc/os-release
printf '%s, %s, Node %s\n' "$PRETTY_NAME" "$(getconf GNU_LIBC_VERSION)" "$(node -v)"
status=0
node --test --test-reporter=tap "$@" dist/*.test.js > /tmp/suite.tap || status=$?
grep -E '^ *not ok|# SKIP' /tmp/suite.tap || true
if [[ "$status" != 0 ]]; then grep -A25 -E '^ *not ok' /tmp/suite.tap | head -n 200; fi
grep -E '^# (tests|pass|fail|cancelled|skipped|todo) ' /tmp/suite.tap
exit "$status"
