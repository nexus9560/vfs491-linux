#!/usr/bin/env python3
"""Self-test for proprietary/bridge.py, capture.py, and vfs491_shim.c.

No hardware, no root, no fprintd, no vendor binary needed.

Tests two subsystems:
  A. virtual_image stream delivery (persistent socket reuse, no premature EOF,
     reconnect after stale peer / fprintd restart).
  B. zero-gdb LD_PRELOAD shim (vfs491_shim.c) + PersistentWorker against an
     open-source mock sensor binary with the exact x86_64 function prologues:
       1. W^X trampoline installation + __libc_start_main interception;
       2. sensor initialized ONCE across multiple swipes (warm session);
       3. ARMED notification + 200x300 pixel harvest across back-to-back swipes;
       4. clean concurrent ABORT (VCSFW 0x04 path) mid-capture, followed by a
          healthy capture on the *same* warm worker without SIGKILL/respawn;
       5. one-shot capture.py mode without gdb.

    python3 proprietary/selftest.py
"""

from __future__ import annotations

import os
import platform
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import types

HERE = os.path.dirname(os.path.abspath(__file__))
BRIDGE = os.path.join(HERE, "bridge.py")
CAPTURE_PY = os.path.join(HERE, "capture.py")
SHIM_C = os.path.join(HERE, "vfs491_shim.c")


MOCK_SENSOR_C = r"""
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

void *g_hSensor = NULL;
uint32_t gMode = 0x80300000U;
uint32_t gDoInit = 0;
uint32_t gScriptCommand = 0;

static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
static int init_calls = 0;
static int destroy_calls = 0;
static int fp_calls = 0;
static int abort_calls = 0;
static int img_destroy_calls = 0;
static int abort_flag = 0;

static void write_stats(void)
{
    const char *p = getenv("MOCK_STATS_FILE");
    if (!p || !*p)
        return;
    FILE *f = fopen(p, "w");
    if (!f)
        return;
    fprintf(f, "init=%d destroy=%d fp=%d abort=%d img_destroy=%d mode=0x%x\n",
            init_calls, destroy_calls, fp_calls, abort_calls,
            img_destroy_calls, gMode);
    fclose(f);
}

/* Exact 18-byte prologue matching validity-sensor 4.5-136.0. */
uint32_t scsSensorSendGetFingerState_V4(void *a0, void *a1);
__asm__(
    ".globl scsSensorSendGetFingerState_V4\n"
    ".type scsSensorSendGetFingerState_V4, @function\n"
    "scsSensorSendGetFingerState_V4:\n"
    "  .byte 0x48,0x89,0x6c,0x24,0xf0\n"
    "  .byte 0x4c,0x89,0x64,0x24,0xf8\n"
    "  .byte 0x48,0x89,0xf5\n"
    "  .byte 0x48,0x89,0x5c,0x24,0xe8\n"
    "  mov -0x18(%rsp), %rbx\n"
    "  mov -0x10(%rsp), %rbp\n"
    "  mov -0x08(%rsp), %r12\n"
    "  xor %eax, %eax\n"
    "  ret\n"
);

/* Exact 20-byte prologue matching validity-sensor 4.5-136.0. */
int IRqualityDetermination(void *ctx);
__asm__(
    ".globl IRqualityDetermination\n"
    ".type IRqualityDetermination, @function\n"
    "IRqualityDetermination:\n"
    "  .byte 0x55\n"
    "  .byte 0x53\n"
    "  .byte 0x48,0x89,0xfb\n"
    "  .byte 0x48,0x83,0xec,0x08\n"
    "  .byte 0x48,0x8b,0x4f,0x28\n"
    "  .byte 0x0f,0xb7,0x87,0x4c,0x02,0x00,0x00\n"
    "  add $0x8, %rsp\n"
    "  pop %rbx\n"
    "  pop %rbp\n"
    "  xor %eax, %eax\n"
    "  ret\n"
);

void *GetSensor(uint32_t mode)
{
    (void)mode;
    pthread_mutex_lock(&mu);
    init_calls++;
    write_stats();
    pthread_mutex_unlock(&mu);
    return (void *)(uintptr_t)0xdeadbeefULL;
}

int DestroySensor(void)
{
    pthread_mutex_lock(&mu);
    destroy_calls++;
    write_stats();
    pthread_mutex_unlock(&mu);
    return 0;
}

uint32_t vcsSafeImageHandleDestroy(void *h)
{
    if (h) {
        pthread_mutex_lock(&mu);
        img_destroy_calls++;
        write_stats();
        pthread_mutex_unlock(&mu);
    }
    return 0;
}

uint32_t vcsSensorAbortFingerprint(void *h)
{
    (void)h;
    pthread_mutex_lock(&mu);
    abort_calls++;
    abort_flag = 1;
    write_stats();
    pthread_cond_broadcast(&cv);
    pthread_mutex_unlock(&mu);
    return 0;
}

uint32_t vcsTestSensorGetFingerprint(void *h_sensor, void **pp_img,
                                     const void *cfg_file, void *param,
                                     uint32_t cal_type, uint32_t timeout_ms)
{
    (void)h_sensor;
    (void)param;
    if ((uintptr_t)cfg_file != 0xffffffffULL || cal_type != 1U || timeout_ms < 1000U)
        return 0x0dU;

    pthread_mutex_lock(&mu);
    int call_no = ++fp_calls;
    abort_flag = 0;
    write_stats();
    pthread_mutex_unlock(&mu);

    /* Fire the armed hook (first 0x17 GetFingerState poll). */
    scsSensorSendGetFingerState_V4(NULL, NULL);

    /* Call #2 in daemon test blocks until vcsSensorAbortFingerprint() wakes it. */
    const char *abort_on = getenv("MOCK_WAIT_ON_CALL");
    if (abort_on && atoi(abort_on) == call_no) {
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_sec += 5;
        pthread_mutex_lock(&mu);
        while (!abort_flag) {
            if (pthread_cond_timedwait(&cv, &mu, &ts) != 0)
                break;
        }
        int was_aborted = abort_flag;
        pthread_mutex_unlock(&mu);
        if (was_aborted) {
            *pp_img = NULL;
            return 0x22U; /* VCS_STATUS_CANCELLED */
        }
    }

    /* Build mock IR context + 200x300 image at [ctx+0xa8], dims at -0x44/-0x48. */
    uint32_t w = 200, h = 300;
    uint8_t *img_obj = (uint8_t *)calloc(1, 0x4c + (size_t)w * h);
    memcpy(img_obj + 0x04, &h, 4); /* img - 0x48 */
    memcpy(img_obj + 0x08, &w, 4); /* img - 0x44 */
    uint8_t *px = img_obj + 0x4c;
    memset(px, 0x20 + call_no, (size_t)w * h);

    uint8_t ctx[0x400];
    uint8_t dummy_sub[0x40];
    memset(ctx, 0, sizeof(ctx));
    memset(dummy_sub, 0, sizeof(dummy_sub));
    void *sub_ptr = dummy_sub;
    memcpy(ctx + 0x28, &sub_ptr, sizeof(sub_ptr));
    memcpy(ctx + 0xa8, &px, sizeof(px));

    IRqualityDetermination(ctx);
    free(img_obj);

    *pp_img = (void *)(uintptr_t)0x12345678ULL;
    return 0;
}

int main(void)
{
    /* Should never execute when LD_PRELOAD=libvfs491_shim.so intercepts start. */
    fprintf(stderr, "ERROR: original main() executed!\n");
    return 99;
}
"""


class FakeListener:
    """Mimics libfprint's virtual_image listener."""

    def __init__(self, path):
        self.path = path
        self.images = []
        self.eof_seen = False
        self.connections = 0
        self._srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._srv.bind(path)
        self._srv.listen(4)
        self._srv.settimeout(10)
        self._stop = False
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        while not self._stop:
            try:
                conn, _ = self._srv.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            self.connections += 1
            threading.Thread(target=self._session, args=(conn,),
                             daemon=True).start()

    def _session(self, conn):
        try:
            while True:
                hdr = b""
                while len(hdr) < 8:
                    chunk = conn.recv(8 - len(hdr))
                    if not chunk:
                        self.eof_seen = True
                        return
                    hdr += chunk
                w, h = struct.unpack("<ii", hdr)
                want = w * h
                data = b""
                while len(data) < want:
                    chunk = conn.recv(min(65536, want - len(data)))
                    if not chunk:
                        self.eof_seen = True
                        return
                    data += chunk
                self.images.append((w, h, data))
        except OSError:
            return
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def stop(self):
        self._stop = True
        try:
            self._srv.close()
        except OSError:
            pass


def load_bridge(sock_path):
    """Import bridge.py with the D-Bus bits stubbed out."""
    class Fake:
        def __getattr__(self, n):
            return Fake()

        def __call__(self, *a, **k):
            return Fake()

    dbus = types.ModuleType("dbus")
    mainloop = types.ModuleType("dbus.mainloop")
    glib = types.ModuleType("dbus.mainloop.glib")
    gi = types.ModuleType("gi")
    gi.__path__ = []
    repository = types.ModuleType("gi.repository")
    repository.GLib = Fake()
    gi.repository = repository
    sys.modules.update({"dbus": dbus, "dbus.mainloop": mainloop,
                        "dbus.mainloop.glib": glib, "gi": gi,
                        "gi.repository": repository})

    os.environ["FP_VIRTUAL_IMAGE"] = sock_path
    os.environ["VFS491_CAPTURE"] = CAPTURE_PY

    with open(BRIDGE, "r", encoding="utf-8") as fh:
        src = fh.read()
    ns = {"__name__": "bridge_under_test", "__file__": BRIDGE}
    exec(compile(src, BRIDGE, "exec"), ns)
    return ns


def parse_stats(path):
    out = {}
    if not os.path.exists(path):
        return out
    with open(path, "r", encoding="utf-8") as fh:
        for tok in fh.read().split():
            if "=" in tok:
                k, v = tok.split("=", 1)
                out[k] = int(v, 0)
    return out


def main():
    failures = []

    def check(name, ok, detail=""):
        print("%-4s %s%s" % ("PASS" if ok else "FAIL", name,
                             "" if ok else "  <- " + str(detail)))
        if not ok:
            failures.append(name)

    tmp = tempfile.mkdtemp(prefix="vfs491-selftest-")
    try:
        sock_path = os.path.join(tmp, "virtimg_sock")
        ns = load_bridge(sock_path)
        deliver = ns["deliver"]

        # --- 1. two images in a row -----------------------------------------
        listener = FakeListener(sock_path)
        deliver(200, 300, b"\x01" * (200 * 300))
        deliver(200, 300, b"\x02" * (200 * 300))
        time.sleep(0.3)

        check("two images arrive as two images", len(listener.images) == 2,
              "got %d" % len(listener.images))
        check("image 1 pixels intact",
              bool(listener.images) and listener.images[0][2][:1] == b"\x01")
        check("image 2 pixels intact",
              len(listener.images) > 1 and listener.images[1][2][:1] == b"\x02")
        check("dimensions are 200x300",
              all(i[0] == 200 and i[1] == 300 for i in listener.images))
        check("no premature EOF (no 'Got empty data')", not listener.eof_seen,
              "listener saw EOF")
        check("connection is reused, not reopened", listener.connections == 1,
              "connections=%d" % listener.connections)

        # --- 2. a stale connection is replaced ------------------------------
        ns["_drop_conn"]()
        check("connection was dropped", ns["_conn"] is None)

        deliver(200, 300, b"\x03" * (200 * 300))
        time.sleep(0.3)
        check("delivery after reconnect reaches the listener",
              len(listener.images) == 3, "got %d" % len(listener.images))
        check("reconnect used a new connection", listener.connections == 2,
              "connections=%d" % listener.connections)

        # --- 3. a dead peer is detected, not written to ---------------------
        ns["_drop_conn"]()
        ns["SOCK"] = os.path.join(tmp, "nobody_home")
        ok = True
        try:
            deliver(200, 300, b"\x04" * 10)
        except OSError:
            ok = False
        check("delivery to a dead socket raises OSError", not ok)

        # --- 4. the old behaviour really did cause the warning --------------
        sock_path2 = os.path.join(tmp, "virtimg_sock2")
        listener3 = FakeListener(sock_path2)
        for payload in (b"\x05" * (200 * 300), b"\x06" * (200 * 300)):
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.connect(sock_path2)
            s.sendall(struct.pack("<ii", 200, 300) + payload)
            s.close()
        time.sleep(0.4)
        check("old connect/send/close behaviour DID cause the EOF",
              listener3.eof_seen, "expected the old code to trip this")
        listener3.stop()

        # --- 5. a fprintd restart drops the connection ----------------------
        ns["SOCK"] = sock_path
        ns["_drop_conn"]()
        deliver(200, 300, b"\x07" * (200 * 300))
        time.sleep(0.2)
        check("connection is established again", ns["_conn"] is not None)
        ns["on_name_owner_changed"](ns["BUS_NAME"], ":1.42", "")
        check("fprintd restart drops the stale connection", ns["_conn"] is None)

        listener.stop()

        # --- 6. zero-gdb LD_PRELOAD shim + PersistentWorker -----------------
        cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
        if platform.machine() == "x86_64" and cc:
            shim_so = os.path.join(tmp, "libvfs491_shim.so")
            mock_c = os.path.join(tmp, "mock_sensor.c")
            mock_bin = os.path.join(tmp, "mock_sensor")
            stats_file = os.path.join(tmp, "stats.txt")
            run_dir = os.path.join(tmp, "run")

            with open(mock_c, "w", encoding="utf-8") as fh:
                fh.write(MOCK_SENSOR_C)

            r1 = subprocess.run(
                [cc, "-O2", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC",
                 "-o", shim_so, SHIM_C, "-ldl", "-lpthread"],
                capture_output=True, text=True,
            )
            check("vfs491_shim.c compiles cleanly (-Werror)", r1.returncode == 0,
                  r1.stderr)

            r2 = subprocess.run(
                [cc, "-O2", "-rdynamic", "-o", mock_bin, mock_c, "-lpthread"],
                capture_output=True, text=True,
            )
            check("mock sensor binary compiles cleanly", r2.returncode == 0,
                  r2.stderr)

            os.environ["MOCK_STATS_FILE"] = stats_file
            os.environ["MOCK_WAIT_ON_CALL"] = "2"

            PW = ns["PersistentWorker"]
            worker = PW(mock_bin, shim_so, run_dir=run_dir)
            started = worker.start(init_timeout_s=5)
            check("PersistentWorker starts and warms sensor", started)

            # Capture #1: normal warm swipe
            armed_hits = []
            st1, img1 = worker.capture(1, timeout_s=5,
                                       on_armed=lambda: armed_hits.append(1))
            check("warm capture #1 returns IMAGE", st1 == "IMAGE", st1)
            check("warm capture #1 fired ARMED hook", armed_hits == [1], armed_hits)
            check("warm capture #1 pixels match (200x300, 0x21)",
                  img1 is not None and img1[0] == 200 and img1[1] == 300 and
                  img1[2] == b"\x21" * (200 * 300))

            # Capture #2: blocks in mock until concurrent ABORT arrives
            res2 = []

            def run_c2():
                res2.append(worker.capture(2, timeout_s=10,
                                           on_armed=lambda: armed_hits.append(2)))

            t2 = threading.Thread(target=run_c2)
            t2.start()
            # Wait until call #2 has armed, then send clean ABORT 2
            deadline = time.monotonic() + 3.0
            while 2 not in armed_hits and time.monotonic() < deadline:
                time.sleep(0.02)
            worker.abort(2)
            t2.join(timeout=3.0)
            check("concurrent ABORT cancels in-flight capture cleanly",
                  len(res2) == 1 and res2[0][0] == "ABORTED", res2)
            check("worker process stayed alive across ABORT (no SIGKILL)",
                  worker.alive())

            # Capture #3: immediately succeeds on the SAME warm worker!
            st3, img3 = worker.capture(3, timeout_s=5,
                                       on_armed=lambda: armed_hits.append(3))
            check("warm capture #3 succeeds right after ABORT",
                  st3 == "IMAGE" and img3 is not None and
                  img3[2][:1] == b"\x23", st3)

            worker.stop()
            st = parse_stats(stats_file)
            # 1 startup pre-warm + 2 post-IMAGE background refreshes (ABORT keeps
            # the handle warm without cycling).
            check("session pre-warmed at boot and refreshed in background post-swipe",
                  st.get("init") == 3 and st.get("destroy") == 3, st)
            check("vcsSensorAbortFingerprint() called on ABORT",
                  st.get("abort") == 1, st)
            check("vcsSafeImageHandleDestroy() freed every returned handle",
                  st.get("img_destroy") == 2, st)
            check("-doinit cleared bit 31 of gMode (0x00300000)",
                  st.get("mode") == 0x00300000, st)

            # One-shot capture.py test (zero gdb)
            os.environ.pop("MOCK_WAIT_ON_CALL", None)
            out_pgm = os.path.join(tmp, "oneshot.pgm")
            armed_file = os.path.join(tmp, "oneshot.armed")
            env_os = dict(os.environ)
            env_os["VFS491_TOOL"] = mock_bin
            env_os["VFS491_SHIM"] = shim_so
            env_os["VFS_ARMED"] = armed_file
            r3 = subprocess.run([sys.executable, CAPTURE_PY, out_pgm],
                                env=env_os, capture_output=True, text=True)
            check("capture.py one-shot succeeds via shim without gdb",
                  r3.returncode == 0 and os.path.isfile(out_pgm) and
                  os.path.isfile(armed_file), r3.stderr)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    print()
    if failures:
        print("%d check(s) failed: %s" % (len(failures), ", ".join(failures)))
        return 1
    print("all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
