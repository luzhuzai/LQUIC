#!/usr/bin/env bash
set -euo pipefail
script="$(cd "$(dirname "$0")" && pwd)/baselines.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
git init -q
git config user.name fixture
git config user.email fixture@example.invalid
commit() {
  git -c commit.gpgSign=false commit --allow-empty -q -m "$1"
  git rev-parse HEAD
}
release=$(commit release)
before=$(commit before)
parent=$(commit parent)
head=$(commit head)
git update-ref refs/remotes/origin/codex/verify-v0.1.0 "$head"

check() {
  local got
  got=$(GITHUB_SHA="$head" BASE="$2" PR_BASE="$3" PUSH_BASE="$4" bash "$script")
  if [[ "$got" != "$1" ]]; then
    printf 'expected %s, got %s\n' "$1" "$got" >&2
    exit 1
  fi
}
# The preview fallback resolves to HEAD on the verification branch.
check "$parent" "" "" 0000000000000000000000000000000000000000
check "$before
$parent" "" "" "$before"
git tag v0.1.0 "$release"
check "$release
$parent" "" "$parent" ""
git tag -a v0.2.0 "$before" -m second
git tag v0.3.0 "$head"
check "$release
$before
$parent" "" "" ""
git tag -a v1.9.0 "$before" -m baseline
git tag v1.10.0 "$head"
check "$before
$release
$parent" "$release" "" ""
if GITHUB_SHA="$head" PUSH_BASE=missing bash "$script" >/dev/null 2>&1; then
  echo "missing push baseline was accepted" >&2
  exit 1
fi
