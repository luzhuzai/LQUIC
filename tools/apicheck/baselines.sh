#!/usr/bin/env bash
# Print distinct commits for the API comparison. An unavailable baseline
# must fail the workflow even if a different comparison would pass.
set -euo pipefail
head=$(git rev-parse --verify --end-of-options "$GITHUB_SHA^{commit}")
seen=" $head "
include() {
  local sha
  sha=$(git rev-parse --verify --end-of-options "$1^{commit}")
  if [[ "$seen" != *" $sha "* ]]; then
    echo "$sha"
    seen+="$sha "
  fi
}

# A tag on the candidate itself cannot serve as its compatibility baseline.
tags=$(git tag --merged "$head" --sort=-version:refname)
release=
while read -r tag; do
  [[ "$tag" =~ ^v1\.[0-9]+\.[0-9]+$ ]] || continue
  sha=$(git rev-parse --verify "refs/tags/$tag^{commit}")
  if [[ "$sha" != "$head" ]]; then
    release="refs/tags/$tag"
    break
  fi
done <<< "$tags"
if [[ -z "$release" ]]; then
  # The preview used a local module path. Prefer the canonical Go baseline.
  if git rev-parse --verify -q refs/tags/v0.1.0 >/dev/null; then
    release=refs/tags/v0.1.0
  else
    release=$(git merge-base "$head" origin/codex/verify-v0.1.0)
  fi
fi

include "$release"
# Until the first stable release, also check the newest published development
# version on the candidate's ancestry. The canonical module began at v0.1.0.
if [[ "$release" != refs/tags/v1.* ]]; then
  while read -r tag; do
    [[ "$tag" =~ ^v0\.[1-9][0-9]*\.[0-9]+$ ]] || continue
    sha=$(git rev-parse --verify "refs/tags/$tag^{commit}")
    if [[ "$sha" != "$head" ]]; then
      include "$sha"
      break
    fi
  done <<< "$tags"
fi
if [[ -n "${BASE:-}" ]]; then include "$BASE"; fi
if [[ -n "${PR_BASE:-}" ]]; then include "$PR_BASE"; fi
# A push can contain several commits. New branches have a zero before SHA.
if [[ -n "${PUSH_BASE:-}" && ! "$PUSH_BASE" =~ ^0+$ ]]; then include "$PUSH_BASE"; fi
include "$head^"
