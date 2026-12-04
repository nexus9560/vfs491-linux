#!/usr/bin/env bash
# Set up the 100% open-source runtime capture + 2-band reconstruction path
# for the Validity VFS491 (USB 138a:003d).
#
#   ./setup-open.sh                   # build open C tools + bootstrap blobs + install service
#   ./setup-open.sh --purge-vendor    # also remove any previously installed vendor binary
#
# How this differs from ./proprietary/setup.sh:
#   * At authentication/capture time, ONLY open-source code compiled from this
#     repository runs (vfs491_ssl + vfs491_reconstruct + bridge.py -> stock
#     libfprint's virtual_image socket).
#   * Because the VFS491 ROM refuses to open its encrypted command tunnel
#     without its two RAM patches, flash keys, and register table, a one-time
#     bootstrap extracts those data files into /usr/libexec/vfs491/ if they are
#     not already there, then deletes the temporary staging copy of HP's tool.
#   * Never calls a package manager; checks prerequisites up front.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=proprietary/vfs491-lib.sh
. "$REPO/proprietary/vfs491-lib.sh"

STAGE="${STAGE:-${TMPDIR:-/tmp}/vfs491-open-bootstrap}"
LIBEXEC="${LIBEXEC:-/usr/libexec/vfs491}"
SP_URL="https://ftp.hp.com/pub/softpaq/sp84501-85000/sp84530.tar"
SP_SHA256="dc9128f965532dd0140d9bcf662ef7a4180ba5fd182c5f8056119c0e967c0364"

PURGE_VENDOR=no
case "${1:-}" in
  "") ;;
  --purge-vendor) PURGE_VENDOR=yes ;;
  -h|--help)
    cat <<'EOF'
usage: ./setup-open.sh [--purge-vendor]

Builds the open-source C capture + 2-band reconstruction tools, ensures the
per-sensor runtime data blobs exist in /usr/libexec/vfs491/, and configures
vfs491-bridge.service to run the open-source driver exclusively.

Options:
  --purge-vendor   remove /usr/libexec/vfs491/validity-sensor-unlocked if it
                   was left behind by an earlier ./proprietary/setup.sh run
EOF
    exit 0 ;;
  *) vfs_die "unknown option: $1 (try --help)" ;;
esac

say() { vfs_say "$@"; }

need() {
  command -v "$1" >/dev/null 2>&1 || vfs_die "missing required tool: $1"
}
need make
need python3
need install

CC_BIN=""
for cand in "${CC:-}" cc gcc clang; do
  [ -n "$cand" ] || continue
  if command -v "$cand" >/dev/null 2>&1; then
    CC_BIN="$cand"
    break
  fi
done
[ -n "$CC_BIN" ] || vfs_die "missing C compiler (cc/gcc/clang). Install build-essential / gcc."

# ---- 1. build open-source C tools ------------------------------------------
say "building open-source C capture & 2-band reconstruction tools"
if ! make -C "$REPO" CC="$CC_BIN"; then
  cat >&2 <<'EOF'

Build failed. Make sure libusb-1.0 and OpenSSL development headers are installed:
  Fedora/RHEL    sudo dnf install gcc make pkgconf-pkg-config libusb1-devel openssl-devel
  Debian/Ubuntu  sudo apt install build-essential pkg-config libusb-1.0-0-dev libssl-dev
  Arch           sudo pacman -S base-devel pkgconf libusb openssl
  openSUSE       sudo zypper install gcc make pkg-config libusb-1_0-devel libopenssl-devel
EOF
  exit 1
fi

# ---- 2. check / bootstrap per-sensor runtime data blobs --------------------
vfs_sudo install -d -m 0755 "$LIBEXEC"

# Reuse a local reference ssl_app.bin if the user already captured one.
if [ ! -f "$LIBEXEC/ssl_app.bin" ] && [ -f "$REPO/captures/ref/ssl_app.bin" ]; then
  say "installing existing captures/ref/ssl_app.bin -> $LIBEXEC/ssl_app.bin"
  vfs_sudo install -m 0644 "$REPO/captures/ref/ssl_app.bin" "$LIBEXEC/ssl_app.bin"
fi

missing_init=no
for f in patch1.bin patch2.bin cert_key.bin cke_key.bin slot0d_plain.bin; do
  if [ ! -s "$LIBEXEC/$f" ]; then
    missing_init=yes
  fi
done

missing_app=no
[ -s "$LIBEXEC/ssl_app.bin" ] || missing_app=yes

if [ "$missing_init" = yes ] || [ "$missing_app" = yes ]; then
  say "one-time sensor data bootstrap needed (init_blobs_missing=$missing_init, ssl_app_missing=$missing_app)"
  need curl
  need sha256sum
  need tar
  need openssl
  [ "$missing_app" = no ] || command -v gdb >/dev/null 2>&1 || \
    vfs_die "gdb is needed once to record ssl_app.bin during initial bootstrap (not needed afterwards)"

  vfs_sensor_sysfs >/dev/null 2>&1 || \
    vfs_die "sensor 138a:003d not detected on USB; plug/enable it before running one-time bootstrap"

  rm -rf "$STAGE"
  mkdir -p "$STAGE/root"
  trap 'rm -rf "$STAGE"' EXIT

  say "downloading sp84530.tar into temporary staging ($STAGE)"
  curl -fL -o "$STAGE/sp84530.tar" "$SP_URL"
  got="$(sha256sum "$STAGE/sp84530.tar" | awk '{print $1}')"
  [ "$got" = "$SP_SHA256" ] || vfs_die "sp84530 SHA-256 mismatch ($got)"

  ( cd "$STAGE" && tar xf sp84530.tar )
  rpm="$(find "$STAGE" -maxdepth 2 -name '*.rpm' -print -quit)"
  [ -n "$rpm" ] || vfs_die "no .rpm found inside sp84530.tar"

  if command -v rpm2cpio >/dev/null 2>&1 && command -v cpio >/dev/null 2>&1; then
    ( cd "$STAGE/root" && rpm2cpio "$rpm" | cpio -idm --quiet )
  elif command -v bsdtar >/dev/null 2>&1; then
    bsdtar -xf "$rpm" -C "$STAGE/root"
  else
    python3 "$REPO/tools/rpm_unpack.py" "$rpm" "$STAGE/root"
  fi

  vendorbin="$STAGE/root/usr/sbin/validity-sensor"
  [ -f "$vendorbin" ] || vfs_die "expected $vendorbin after unpacking"

  python3 - "$vendorbin" "$STAGE/validity-sensor-bootstrap" <<'PY'
import struct, sys
d = bytearray(open(sys.argv[1], "rb").read())
off = 0x44122D - 0x400000
d[off : off + 5] = b"\xe9" + struct.pack("<i", 0x4412B4 - (0x44122D + 5))
d[0x463DCE - 0x400000 : 0x463DCE - 0x400000 + 16] = bytes.fromhex("817a105fea00007707c7421060ea0000")
d[0x456F28 - 0x400000 : 0x456F28 - 0x400000 + 5] = b"\xe9" + struct.pack("<i", 0x4575CA - (0x456F28 + 5))
dyn_off, strtab_off = 0x26F698, 0x41C7B8 - 0x400000
for i in range(31):
    eo = dyn_off + i * 16
    tag, val = struct.unpack_from("<QQ", d, eo)
    if tag == 1 and val != 0:
        s = bytes(d[strtab_off + val : strtab_off + val + 64]).split(b"\0", 1)[0]
        if s in (b"libcrypto.so.0.9.8", b"libssl.so.0.9.8"):
            struct.pack_into("<QQ", d, eo, 1, 0)
open(sys.argv[2], "wb").write(bytes(d))
PY
  chmod +x "$STAGE/validity-sensor-bootstrap"

  if vfs_have_systemd; then
    vfs_sudo systemctl stop vfs491-bridge.service 2>/dev/null || true
  fi

  if [ "$missing_init" = yes ]; then
    say "extracting RAM patches and decrypting sensor SPI-flash keys"
    "$CC_BIN" -shared -fPIC -O2 -Wall -Wextra \
      -o "$STAGE/usblog.so" "$REPO/capture/usblog.c" -ldl
    mkdir -p "$STAGE/empty" "$STAGE/extracted"
    "$REPO/proprietary/vfs491-recover" --reset --if-present || true
    ( cd "$STAGE/empty" && \
      vfs_sudo env LD_PRELOAD="$STAGE/usblog.so" VFSLOG="$STAGE/init.log" \
        "$STAGE/validity-sensor-bootstrap" getstartinfo -doinit ) || true
    python3 "$REPO/capture/extract_hp_artifacts.py" "$STAGE/init.log" \
      --outdir "$STAGE/extracted" --sensor-bin "$vendorbin"
    for f in patch1.bin patch2.bin cert_key.bin cke_key.bin; do
      [ -s "$STAGE/extracted/$f" ] || vfs_die "bootstrap did not produce $f (is libusb-compat-0.1 installed?)"
      vfs_sudo install -m 0644 "$STAGE/extracted/$f" "$LIBEXEC/$f"
    done
    [ -s "$STAGE/extracted/slot0d_plain.bin" ] || vfs_die "bootstrap did not produce slot0d_plain.bin"
    vfs_sudo install -m 0600 "$STAGE/extracted/slot0d_plain.bin" "$LIBEXEC/slot0d_plain.bin"
  fi

  if [ "$missing_app" = yes ]; then
    say "recording one-time capture register template (ssl_app.bin)"
    echo "  When '*** SENSOR ARMED -> SWIPE NOW ***' appears, swipe once (or let it finish)."
    mkdir -p "$STAGE/cap"
    vfs_sudo env VFS491_TOOL="$STAGE/validity-sensor-bootstrap" \
      VFS491_RECOVER="$REPO/proprietary/vfs491-recover" \
      "$REPO/proprietary/dump-capture-cmd" "$STAGE/cap" || true
    [ -s "$STAGE/cap/ssl_app.bin" ] || vfs_die "bootstrap did not produce ssl_app.bin"
    vfs_sudo install -m 0644 "$STAGE/cap/ssl_app.bin" "$LIBEXEC/ssl_app.bin"
  fi

  "$REPO/proprietary/vfs491-recover" --reset --if-present || true
  rm -rf "$STAGE"
  trap - EXIT
  say "one-time bootstrap complete; temporary vendor binary removed"
else
  say "reusing existing runtime blobs in $LIBEXEC (no download or bootstrap needed)"
fi

# ---- 3. install open-source binaries, bridge, and udev rule ----------------
say "installing open-source binaries and bridge to $LIBEXEC"
vfs_sudo install -m 0755 "$REPO/build/vfs491_ssl" "$LIBEXEC/vfs491_ssl"
vfs_sudo install -m 0755 "$REPO/build/vfs491_reconstruct" "$LIBEXEC/vfs491_reconstruct"
vfs_sudo install -m 0755 "$REPO/proprietary/bridge.py" "$LIBEXEC/bridge.py"
vfs_sudo install -m 0755 "$REPO/proprietary/vfs491-recover" "$LIBEXEC/vfs491-recover"
vfs_sudo install -m 0644 "$REPO/proprietary/vfs491-lib.sh" "$LIBEXEC/vfs491-lib.sh"

if [ "$PURGE_VENDOR" = yes ]; then
  say "removing previously installed vendor binary and shim (--purge-vendor)"
  vfs_sudo rm -f "$LIBEXEC/validity-sensor-unlocked" "$LIBEXEC/libvfs491_shim.so" \
                 "$LIBEXEC/harvest.py" "$LIBEXEC/capture.py" "$LIBEXEC/vfs491-capture"
fi

say "installing the udev rule (keeps the sensor out of USB autosuspend)"
vfs_sudo install -d -m 0755 /etc/udev/rules.d
vfs_sudo install -m 0644 "$REPO/proprietary/60-vfs491.rules" /etc/udev/rules.d/60-vfs491.rules
command -v udevadm >/dev/null 2>&1 && {
  vfs_sudo udevadm control --reload || true
  vfs_sudo udevadm trigger --subsystem-match=usb --action=change || true
}

say "installing vfs491-open-capture wrapper"
vfs_sudo install -m 0755 /dev/stdin "$LIBEXEC/vfs491-open-capture" <<SH
#!/usr/bin/env bash
# One swipe -> 200x300 PGM using 100% open C capture + 2-band reconstruction.
set -euo pipefail
out="\${1:?usage: vfs491-open-capture OUT.pgm}"
exec ${LIBEXEC}/vfs491_ssl \\
  ${LIBEXEC}/patch1.bin ${LIBEXEC}/patch2.bin \\
  --pubkey ${LIBEXEC}/cert_key.bin \\
  --cke-key ${LIBEXEC}/cke_key.bin \\
  --cv-key ${LIBEXEC}/slot0d_plain.bin \\
  --ssl-app ${LIBEXEC}/ssl_app.bin \\
  --pgm-out "\$out"
SH

# ---- 4. systemd units ------------------------------------------------------
if ! vfs_have_systemd; then
  vfs_warn "systemd not detected; skipping unit installation"
  exit 0
fi

PYTHON="$(command -v python3 || vfs_die 'python3 not found')"

if ! grep -rqs 'FP_VIRTUAL_IMAGE' /usr/lib*/libfprint-2.so* /usr/lib/*/libfprint-2.so* 2>/dev/null; then
  vfs_warn "this libfprint does not appear to include the virtual_image driver (>= 1.94.100)"
fi

say "installing systemd units (open-source driver mode)"
vfs_sudo install -d -m 0755 /etc/systemd/system/fprintd.service.d
vfs_sudo install -m 0644 /dev/stdin /etc/systemd/system/fprintd.service.d/virtual-image.conf <<'CONF'
[Service]
Environment=FP_VIRTUAL_IMAGE=/run/fprint/virtimg_sock
Environment=G_MESSAGES_DEBUG=libfprint-print
RuntimeDirectory=fprint
CONF

vfs_sudo install -m 0644 /dev/stdin /etc/systemd/system/vfs491-bridge.service <<UNIT
[Unit]
Description=VFS491 fingerprint capture bridge (open-source C driver -> virtual_image)
After=basic.target
Before=multi-user.target

[Service]
Type=simple
Environment=FP_VIRTUAL_IMAGE=/run/fprint/virtimg_sock
Environment=FP_VFS491_DIR=${LIBEXEC}
Environment=VFS491_OPEN_BIN=${LIBEXEC}/vfs491_ssl
Environment=VFS491_SSL_APP=${LIBEXEC}/ssl_app.bin
Environment=VFS491_RECOVER=${LIBEXEC}/vfs491-recover
ExecStartPre=${LIBEXEC}/vfs491-recover --reset --if-present
ExecStart=${PYTHON} ${LIBEXEC}/bridge.py
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
UNIT

if greeter="$(vfs_greeter_unit)"; then
  say "ordering ${greeter} after vfs491-bridge"
  vfs_sudo install -d -m 0755 "/etc/systemd/system/${greeter}.d"
  vfs_sudo install -m 0644 /dev/stdin "/etc/systemd/system/${greeter}.d/vfs491.conf" <<'DROP'
[Unit]
After=vfs491-bridge.service
Wants=vfs491-bridge.service
DROP
fi

say "reloading systemd"
vfs_sudo systemctl daemon-reload

cat <<EOF

Done (open-source capture + 2-band reconstruction configured). Next:
  1. sudo systemctl enable --now vfs491-bridge.service
  2. sudo systemctl restart fprintd
  3. Test one standalone open capture (as root):
       sudo $LIBEXEC/vfs491-open-capture /tmp/fp.pgm
  4. Enroll and verify:
       fprintd-enroll "$(vfs_auth_user)"
       fprintd-verify "$(vfs_auth_user)"
  5. Wire PAM authentication (password first, fingerprint fallback):
       ./proprietary/enable-auth.sh
EOF
