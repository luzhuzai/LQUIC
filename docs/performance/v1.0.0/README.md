# Reproduce the v1.0.0 measurements

[English results](../../../README.md#performance-against-quic-go) · [中文结果](../../../README.zh-CN.md#与-quic-go-的性能对比) · [Release assets](https://github.com/luzhuzai/LQUIC/releases/tag/v1.0.0)

Run the commands from the repository root in one shell. This guide distinguishes the original samples from new measurements of your machine. The plots use [metrics.json](metrics.json). Each array contains the two absolute medians followed by the median paired LQUIC/quic-go ratio and its lower and upper 95% bounds. The units are listed in the file. A 0.80 latency ratio means 20% lower latency.

## Recalculate the published results

The [comparison run](https://github.com/luzhuzai/LQUIC/actions/runs/52123064825) used revision `13e9644499d7fdecfd70b77e3cc970aaa9745f4f`. The [application run](https://github.com/luzhuzai/LQUIC/actions/runs/52123308697) built the same revision from a separate checkout. v1.0.0 adds the report, replay tools and release automation. The library and the measured benchmark implementations are unchanged. Use a full Git clone for the original source check.

The eight ZIP files on the release are original GitHub Actions artifacts. Use Bash, curl, GNU sha256sum and Python 3.9 or newer. Check the files against the manifest from your checkout before unpacking them. Everything stays under a fresh temporary directory.

```bash
report=docs/performance/v1.0.0
data=$(mktemp -d)
url=https://github.com/luzhuzai/LQUIC/releases/download/v1.0.0
(
  set -eu
  cp "$report/SHA256SUMS" "$data/"
  cd "$data"
  while read -r digest file; do
    curl --fail --location --retry 3 --output "$file" "$url/$file"
  done < SHA256SUMS
  sha256sum --check SHA256SUMS
  for file in paired-{raw,h3,rpc}-*.zip; do
    python3 -m zipfile -e "$file" "matrix/${file%.zip}"
  done
  python3 -m zipfile -e paired-scale-1.zip scale
  for file in samples-*.zip; do
    python3 -m zipfile -e "$file" "${file%.zip}"
  done
)
```

Compute the intervals from the trial logs. Each of the five directories contains a histogram per trial, run settings, a report and the original trial rows. The scale verifier independently checks 20 process runs. The application reader checks exit status and work counts, then recomputes the scheduled percentiles from all job rows in each measurement window.

```bash
revision=13e9644499d7fdecfd70b77e3cc970aaa9745f4f
for dir in "$data"/matrix/*/results; do
  python3 -B benchmarks/compare.py "$dir" --summary
done
python3 -B experiments/scale/verify.py paired "$data/scale" --revision "$revision" --workers 16 --packet-workers 4
python3 -B "$report/applications.py" "$data/samples-goproxy"
python3 -B "$report/applications.py" "$data/samples-go-containerregistry"
python3 -B "$report/render.py" --check
```

To redraw the SVGs, omit `--check` from the last command. To validate source identity, raw histograms and the repository's comparison targets together, run the separate command below. Its exit status covers both sample validity and the target comparisons. Give it the original revision because the source digest also includes Python files.

```bash
python3 -B benchmarks/check_matrix.py "$data/matrix" --sha "$revision" --check-source
```

## Collect new measurements

Use a clean checkout on Ubuntu 24.04 amd64 with Go 1.27.5 and a quiet host. Keep all output outside the checkout. The original jobs ran in parallel on separate machines. The [local script](../../../scripts/reproduce-v1.sh) runs them serially on one host to avoid cross-test interference. Plan for about three hours. The five echo workloads use one connection with 16 workers and separate processes. The scale comparison keeps 10,000 real connections open, uses 16 concurrent 64-byte echoes and checks process recovery after closure. See the [scale protocol](../../../experiments/scale/README.md).

```bash
report=docs/performance/v1.0.0
out=$(mktemp -d)
./scripts/reproduce-v1.sh "$out/echo"
```

For the optional application runs, install OpenSSL and keep Go's module cache available. Each command takes about 13 minutes. The [driver](applications.py) creates a temporary local certificate, downloads two pinned module fixtures (httpsfv v1.1.2 and x/net v0.65.0), and binds only to loopback. Each job verifies a complete Go module download or image pull. The client and server use the same stack in each trial. A [Linux helper](testdata/launch_linux.go) records child CPU and peak RSS. A fresh run retains the build identity, resource observations, per-job CSVs and process logs.

```bash
python3 -B "$report/applications.py" "$out/modules" --run goproxy
python3 -B "$report/applications.py" "$out/images" --run go-containerregistry
```

For the original echo workloads, `rpc` selects 1 KiB HTTP/3, `h3` selects 64 KiB HTTP/3 and `raw` selects a 64 KiB QUIC stream. Rate zero means saturation. The other rates schedule fixed arrivals. Compare a new run internally against its paired control. CPU availability, memory pressure, the kernel and the UDP path vary between machines. Use the [two-host guide](../../../experiments/canary/README.md) to study link capacity and machine utilization.
