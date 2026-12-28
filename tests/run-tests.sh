#!/bin/sh
# Builds the test helper, runs the vault commands against a throwaway folder
# (never the real vault), and checks target panes with stand-in rex and herdr
# programs. Needs swiftc and python3 (both ship with the
# Xcode Command Line Tools). Touch ID and filling into Rex panes aren't covered: they
# need a person and a running Rex.
#
#   sh tests/run-tests.sh
set -eu
cd "$(dirname "$0")/.."
work=$(mktemp -d "${TMPDIR:-/tmp}/rex-vault-tests.XXXXXX")
trap 'rm -rf "$work"' EXIT INT TERM

echo "Building the test helper..."
swiftc -O -D REX_VAULT_TESTING rex-vault.swift -o "$work/rex-vault-test"

export REX_VAULT_DIR="$work/vault" REX_VAULT_DIR_PARENT="$work" REX_VAULT_BIN="$work/rex-vault-test"

# The two test files don't share anything, so run them at the same time.
status=0
python3 -I tests/target_test.py >"$work/target.log" 2>&1 &
target=$!
python3 -I tests/vault_test.py || status=1
wait "$target" || status=1
echo
cat "$work/target.log"
exit "$status"
