#!/bin/sh
# Run from the repository root. Keep one frozen test binary across both
# stages. A failed stage leaves the partial log intact and blocks the next.
set -eu
if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
  echo "usage: sh benchmarks/endurance.sh NEW_DIRECTORY [--smoke]" >&2
  exit 2
fi
out=$1
case "${2-}" in
  '') steady=24h mixed=72h ;;
  --smoke) steady=60s mixed=60s ;;
  *) echo "unknown mode $2" >&2; exit 2 ;;
esac
mkdir "$out"
work=$(mktemp -d)
trap 'rm -f "$work/http3.test"; rmdir "$work"' EXIT
go test -c -o "$work/http3.test" ./http3
{
  date -u
  go version
  go env GOOS GOARCH
  go tool buildid "$work/http3.test"
  printf 'steady=%s mixed=%s\n' "$steady" "$mixed"
} > "$out/environment.txt"
phase() {
  printf '%s starting %s\n' "$(date -u)" "$1"
  LQUIC_H3_ENDURANCE="$2" LQUIC_H3_MIXED="$3" "$work/http3.test" \
    -test.run '^TestHTTP3Endurance$' -test.v -test.timeout "${2}5m" > "$out/$1.log" 2>&1
  grep -q '^--- PASS: TestHTTP3Endurance ' "$out/$1.log"
  printf '%s finished %s\n' "$(date -u)" "$1"
}
phase steady "$steady" 0
phase mixed "$mixed" 1
