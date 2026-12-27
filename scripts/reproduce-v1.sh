#!/usr/bin/env bash
# Run the six v1.0.0 loopback comparisons serially on one Linux host.
set -euo pipefail
trap 'exit 130' INT

usage() {
    echo "Usage: $0 [NEW_OUTPUT_DIRECTORY]"
    echo "Use a clean Linux/amd64 checkout with Go 1.27.5 and Python 3.9+."
    echo "Allow about three hours. Results default to a new directory in /tmp."
}
if [[ ${1:-} == --help ]]; then usage; exit 0; fi
if (( $# > 1 )); then usage >&2; exit 2; fi

root=$(cd "$(dirname "$0")/.." && pwd -P)
if [[ $(uname -sm) != "Linux x86_64" ]]; then usage >&2; exit 2; fi
if (( $# )); then
    out=$(realpath -m -- "$1")
    if [[ $out == "$root" || $out == "$root/"* ]]; then
        echo "Choose a new output directory outside the checkout." >&2
        exit 2
    fi
fi
cd "$root"
revision=$(git rev-parse HEAD)
changes=$(git status --porcelain)
if [[ -n $changes ]]; then
    echo "Use a clean Git checkout for reproducible source and build IDs." >&2
    exit 2
fi
if [[ $(go version) != "go version go1.27.5 linux/amd64" ]]; then usage >&2; exit 2; fi
python3 -B -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else "Python 3.9+ required")'
if (( $# )); then mkdir -- "$out"; else out=$(mktemp -d /tmp/lquic-v1.XXXXXXXXXX); fi
printf 'Commit %s\nResults %s\n' "$revision" "$out"

# Keep going after a failed comparison and retain its logs and samples.
status=0
for scenario in rpc-0 h3-0 raw-0 rpc-9000 h3-480; do
    dir="$out/matrix/paired-$scenario-1"
    mkdir -p "$dir"
    echo "Running $scenario"
    if ! python3 -B benchmarks/compare.py "$dir/results" \
        --cases "${scenario%-*}" --rate "${scenario#*-}" --split --procs 2 \
        --rounds 10 --warm-seconds 10 --seconds 60 --histograms 2>&1 | tee "$dir/report.txt"; then
        status=1
        continue
    fi
    python3 -B benchmarks/check.py "$dir/results" 2>&1 | tee -a "$dir/report.txt" || status=1
done
python3 -B benchmarks/check_matrix.py "$out/matrix" --sha "$revision" --check-source \
    2>&1 | tee "$out/matrix.log" || status=1

# Match the four Go schedulers observed in the published scale run.
echo "Running 10,000 connections"
cd experiments/scale
export GOMAXPROCS=4
if (( $(ulimit -Sn) < 16384 )); then ulimit -Sn 16384; fi
go mod download
go mod verify
python3 -B -m unittest test_verify
go build -mod=readonly -buildvcs=true -o "$out/scale-bin" .
python3 -B paired.py "$out/scale" --binary "$out/scale-bin" --formal \
    --connections 10000 --workers 16 --packet-workers 4 2>&1 | tee "$out/scale-run.log" || status=1
python3 -B verify.py paired "$out/scale" --revision "$revision" --workers 16 --packet-workers 4 \
    2>&1 | tee "$out/scale.log" || status=1
echo "Results $out (exit $status)"
exit "$status"
