"""One swipe on the VFS491 -> PGM (200x300, match quality).

Drives HP's validity-sensor in-process via libvfs491_shim.so (LD_PRELOAD, no
gdb required), falling back to gdb + harvest.py only if the C shim was not
built.

Usage (root): vfs491-capture OUT.pgm      env: VFS_TIMEOUT (s, default 75)
Exit: 0 = image written, 10 = no usable swipe.

Adapted from saifulmd0/vfs495-linux and mbtech-nl/nixos-validity-VFS491 (MIT).
"""
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.environ.get("VFS491_TOOL")        # gate-patched validity-sensor
SHIM = os.environ.get("VFS491_SHIM") or os.path.join(HERE, "libvfs491_shim.so")
HARVEST = os.environ.get("VFS491_HARVEST") or os.path.join(HERE, "harvest.py")


def _kill_stray():
    if shutil.which("pkill"):
        try:
            subprocess.run(["pkill", "-9", "-f", "validity-sensor-unlocked"],
                           stderr=subprocess.DEVNULL)
        except OSError:
            pass


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: vfs491-capture OUT.pgm")
    if not TOOL:
        sys.exit("vfs491-capture: VFS491_TOOL is not set "
                 "(see /usr/libexec/vfs491/vfs491-capture)")

    use_shim = os.path.isfile(SHIM)
    if not use_shim:
        if not os.path.isfile(HARVEST):
            sys.exit(f"vfs491-capture: neither {SHIM} nor {HARVEST} found")
        if not shutil.which("gdb"):
            sys.exit("vfs491-capture: libvfs491_shim.so not built and gdb not found.\n"
                     "Re-run ./proprietary/setup.sh with a C compiler (cc/gcc/clang),\n"
                     "or install gdb.")

    fd, asm = tempfile.mkstemp(suffix=".bin")
    os.close(fd)
    armed = os.environ.get("VFS_ARMED")
    if armed:
        try:
            os.unlink(armed)
        except OSError:
            pass

    timeout_s = int(os.environ.get("VFS_TIMEOUT", "75"))
    env = {**os.environ, "VFS_ASM_OUT": asm}

    if use_shim:
        prev_preload = env.get("LD_PRELOAD", "")
        env["LD_PRELOAD"] = f"{SHIM}:{prev_preload}" if prev_preload else SHIM
        cmd = [TOOL]
    else:
        cmd = ["gdb", "-q", "-nx", "-batch",
               "-ex", "set debuginfod enabled off",
               "-x", HARVEST, "--args", TOOL]

    t0 = time.monotonic()
    try:
        subprocess.run(cmd, env=env, timeout=timeout_s,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        _kill_stray()

    try:
        with open(asm, "rb") as fh:
            d = fh.read()
    finally:
        try:
            os.unlink(asm)
        except OSError:
            pass

    if len(d) < 16:
        print(f"no finger captured (after {time.monotonic()-t0:.1f}s)", file=sys.stderr)
        return 10
    w, h = struct.unpack("<II", d[:8])
    with open(sys.argv[1], "wb") as f:
        f.write(f"P5\n{w} {h}\n255\n".encode() + d[8:8 + w * h])
    print(f"captured {w}x{h} -> {sys.argv[1]} (after {time.monotonic()-t0:.1f}s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
