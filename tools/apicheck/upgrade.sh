#!/usr/bin/env bash
# Reinstall an unchanged consumer against the previous tag, candidate and
# previous tag again. Never use a replace directive or a workspace override.
set -euo pipefail
export GOWORK=off
cd "$(dirname "$0")/../.."
previous=${1:?expected a published baseline tag}
target=${2:?expected a pushed candidate commit}
[[ "$previous" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]
repo=$PWD
target=$(git rev-parse --verify --end-of-options "$target^{commit}")
git rev-parse --verify "refs/tags/$previous^{commit}" >/dev/null
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/demotls"
# Keep the consumer source fixed at the last published version. Only its
# private example helper needs to be moved out of the internal package.
for file in main.go main_test.go; do
  git show "refs/tags/$previous:examples/extensions/$file" |
    sed 's|github.com/luzhuzai/LQUIC/examples/internal/demotls|example.org/upgrade/demotls|g' > "$tmp/$file"
done
git show "refs/tags/$previous:examples/internal/demotls/cert.go" > "$tmp/demotls/cert.go"
cp tools/apicheck/testdata/http3_test.go "$tmp/"
cd "$tmp"
go mod init example.org/upgrade
module=github.com/luzhuzai/LQUIC
for requested in "$previous" "$target" "$previous"; do
  # Allow time for a new GitHub commit to propagate to the module proxy.
  for delay in 0 10 30; do
    sleep "$delay"
    if go mod download -json "$module@$requested" > module.json; then break; fi
  done
  resolved=$(jq -er 'select(.Error == null) | .Version // empty' module.json)
  go get "$module@$resolved"
  go mod tidy
  version=$(go list -m -f '{{if not .Replace}}{{.Version}}{{end}}' "$module")
  [[ "$version" == "$resolved" ]]
  if [[ "$requested" == "$previous" ]]; then
    [[ "$version" == "$previous" ]]
  elif [[ "$version" != *-"${target:0:12}" ]]; then
    [[ $(git -C "$repo" rev-parse --verify "refs/tags/$version^{commit}") == "$target" ]]
  fi
  echo "Testing $module@$version"
  go mod verify
  go test -mod=readonly -count=1 -timeout=45s -v .
done
