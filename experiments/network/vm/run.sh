#!/usr/bin/env bash
# Ubuntu 24.04. Two diskless guests joined only by a private Unix socket.
set -euo pipefail
umask 077
cd "$(dirname "$0")"
probe=$(realpath "$1")
out=$(realpath -m "$2")
kernel=$3
revision=$(git rev-parse HEAD)
mkdir "$out"
tmp=$(mktemp -d)
cleanup() {
    if [[ -n ${receiver:-} ]]; then
        kill "$receiver" 2>/dev/null || true
        wait "$receiver" 2>/dev/null || true
    fi
    rm -rf "$tmp"
}
trap cleanup EXIT

root=$tmp/root
mkdir -p "$root"/{bin,dev,modules,proc,sys,tmp}
cp "$(command -v busybox)" "$root/bin/"
for applet in ip mount insmod sh poweroff; do
    busybox --list | grep -x "$applet" >/dev/null
    ln -s busybox "$root/bin/$applet"
done
install -m 755 init "$root/init"
install -m 755 "$probe" "$root/netprobe"
# Include dependencies in load order, independently of the running host kernel.
modprobe --set-version "$kernel" --show-depends virtio_net > "$tmp/mods"
modprobe --set-version "$kernel" --show-depends virtio_pci >> "$tmp/mods"
idx=0
while read -r mod; do
    idx=$((idx+1))
    target=$(printf '%s/modules/%03d.ko' "$root" "$idx")
    case "$mod" in
        *.zst) zstd -dc "$mod" > "$target" ;;
        *.xz) xz -dc "$mod" > "$target" ;;
        *.ko) cp "$mod" "$target" ;;
        *) exit 1 ;;
    esac
done < <(awk '$1=="insmod" && !seen[$2]++ {print $2}' "$tmp/mods")
openssl req -x509 -nodes -newkey rsa:2048 -days 1 -subj /CN=probe.test \
    -addext subjectAltName=DNS:probe.test -keyout "$root/key" -out "$root/cert" 2>/dev/null
pack() { (cd "$root"; find . -print0 | cpio --quiet -o -0 -H newc) > "$tmp/$1.cpio"; }
pack server
rm "$root/key"
python3 -B smoke.py > "$root/uploads"
pack client
# Some runners recreate /dev/kvm when the first guest starts. A second
# guest must be able to fall back to emulation without broader permissions.
accel=(-machine accel=kvm:tcg -cpu max)
echo "Guests on the same host. Kernel $kernel. ${accel[*]}" | tee "$out/platform.txt"
vm=(qemu-system-x86_64 -no-user-config -nodefaults -display none -no-reboot
    -m 768 -smp 2 "${accel[@]}" -kernel "$RUNNER_TEMP/kernel"
    -append 'console=ttyS0 quiet panic=-1 rdinit=/init net.ifnames=0')
"${vm[@]}" -initrd "$tmp/server.cpio" -serial "file:$out/server.log" \
    -netdev "stream,id=v,server=on,addr.type=unix,addr.path=$tmp/wire" \
    -device virtio-net-pci,netdev=v,mac=52:54:00:00:00:02 &
receiver=$!
for ((i=0; i<180; i++)); do
    kill -0 "$receiver"
    if [[ -f $out/server.log ]] && [[ $(grep -c 'listening on' "$out/server.log" || :) == 2 ]]; then break; fi
    sleep 1
done
[[ $i -lt 180 ]]
timeout 480 "${vm[@]}" -initrd "$tmp/client.cpio" -serial "file:$out/client.log" \
    -netdev "stream,id=v,server=off,addr.type=unix,addr.path=$tmp/wire" \
    -device virtio-net-pci,netdev=v,mac=52:54:00:00:00:01
python3 -B smoke.py --log "$out/client.log" --revision "$revision"
