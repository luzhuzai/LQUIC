#!/bin/sh
# Local paired verification. Use a new directory for every invocation.
# A complete interval failure should not hide results for independent cases.
set -eu
if [ "$#" -lt 2 ]; then
    echo "usage: sh benchmarks/local_matrix.sh OUT {mix|memory|latency|cpu1|cpu2|cpu3|cpu4}..." >&2
    exit 2
fi
root=$1
shift
mkdir "$root"
status=0
run() {
    path=$root/$1
    shift
    date -u
    echo "$path"
    python3 -B benchmarks/compare.py "$path" --split --histograms --rounds 10 \
        --warm-seconds 10 --seconds 60 "$@"
    python3 -B benchmarks/check.py "$path" || status=1
    date -u
}
for suite do
    case "$suite" in
        mix)
            run mix-down --procs 2 --cases smallraw --rate 5000 --background-mbps 1000 --download
            run mix-up --procs 2 --cases smallraw --rate 5000 --background-mbps 1000
            ;;
        memory)
            run idle --procs 2 --cases rpc --connections 32 --concurrency 64 --idle 16 --slow 2 --slow-ms 5
            run active --procs 2 --cases rpc --connections 32 --concurrency 64
            ;;
        latency)
            # Provisional shared capacity for the M2 development run only.
            for rate in 1360 960 480; do
                run "h3-$rate" --procs 2 --cases h3 --rate "$rate"
            done
            ;;
        cpu[1234])
            for case_name in rpc h3 up down; do
                run "$suite-$case_name" --procs "${suite#cpu}" --cases "$case_name"
            done
            ;;
        *) echo "unknown suite $suite" >&2; exit 2 ;;
    esac
done
exit "$status"
