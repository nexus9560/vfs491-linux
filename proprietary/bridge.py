#!/usr/bin/env python3
"""VFS491 bridge (event-driven): stays idle until fprintd's device reports
finger-needed=true, then captures ONE swipe on the real sensor and delivers the
image to libfprint's virtual_image socket.

Preferred engine (libvfs491_shim.so present):
  Starts ONE persistent validity-sensor-unlocked worker at boot via LD_PRELOAD,
  so patch upload, SSLv3 handshake, and initial baseline calibration happen once
  in the background rather than adding ~2.5 s to every prompt. When fprintd
  stops needing a finger (e.g. password entered first, timeout, or cancel), the
  worker calls vcsSensorAbortFingerprint() (VCSFW 0x04) cleanly instead of
  SIGKILLing the USB client and halting the bulk endpoints.

Fallback engine (if libvfs491_shim.so was not compiled):
  Runs capture.py per swipe, as before.

Environment:
  FP_VIRTUAL_IMAGE  socket libfprint listens on (default /run/fprint/virtimg_sock)
  VFS491_TOOL       path to validity-sensor-unlocked
  VFS491_SHIM       path to libvfs491_shim.so (optional; auto-detected next to bridge)
  VFS491_CAPTURE    path to capture.py (fallback)
  VFS_TIMEOUT       per-swipe timeout in seconds (default 70)

Adapted from saifulmd0/vfs495-linux and mbtech-nl/nixos-validity-VFS491 (MIT).
"""
import os
import shutil
import signal
import socket
import struct
import subprocess
import sys
import threading
import time

# Check our dependencies with a clear message. This runs as a systemd service
# with Restart=always, so a bare ImportError would crash-loop forever with a
# traceback buried in the journal; say exactly what is missing instead.
_missing = []
for _mod, _pkg in (("dbus", "python3-dbus"),
                   ("gi", "python3-gobject")):
    try:
        __import__(_mod)
    except ImportError:
        _missing.append((_mod, _pkg))
if _missing:
    sys.stderr.write(
        "vfs491-bridge: missing Python module(s): "
        + ", ".join(m for m, _ in _missing) + "\n"
        + "Install them, e.g.:\n"
        + "  Fedora/RHEL  sudo dnf install python3-dbus python3-gobject\n"
        + "  Debian       sudo apt install python3-dbus python3-gi\n"
        + "  Arch         sudo pacman -S python-dbus python-gobject\n"
        + "  openSUSE     sudo zypper install python3-dbus-python python3-gobject\n"
    )
    sys.exit(1)

import dbus
import dbus.mainloop.glib
from gi.repository import GLib

HERE = os.path.dirname(os.path.abspath(__file__))
SOCK = os.environ.get("FP_VIRTUAL_IMAGE", "/run/fprint/virtimg_sock")
SOCK_TIMEOUT = 30                           # seconds for a connect/send to the listener
CAPTURE = os.environ.get("VFS491_CAPTURE")
TOOL = os.environ.get("VFS491_TOOL") or os.path.join(HERE, "validity-sensor-unlocked")
SHIM = os.environ.get("VFS491_SHIM") or os.path.join(HERE, "libvfs491_shim.so")
OPEN_BIN = os.environ.get("VFS491_OPEN_BIN", "")
SSL_APP = os.environ.get("VFS491_SSL_APP", "")
BLOB_DIR = os.environ.get("FP_VFS491_DIR") or HERE
USE_OPEN = bool(OPEN_BIN and os.path.isfile(OPEN_BIN) and
                SSL_APP and os.path.isfile(SSL_APP))
if not USE_OPEN and not CAPTURE and not (os.path.isfile(TOOL) and os.path.isfile(SHIM)):
    sys.stderr.write("vfs491-bridge: configure VFS491_OPEN_BIN+VFS491_SSL_APP, "
                     "(VFS491_TOOL+VFS491_SHIM), or VFS491_CAPTURE\n")
    sys.exit(1)

MIN_ROWS = int(os.environ.get("VFS491_MIN_ROWS", "80"))
# A real swipe assembles to 200x300. Anything shorter is a truncated swipe:
# in practice such an image scores near zero against every enrolled print
# (measured: a full 300-row swipe scored 175/40, a 287-row one 10/40), so it
# is usually a swipe that was cut short rather than a different finger.
# Override with VFS491_MIN_ROWS if your sensor or swipe style differs.
RUN = "/run/vfs491-fprint"                   # tmpfs, root only; last.pgm = most recent capture (debugging)
BUS_NAME, DEV_IFACE = "net.reactivated.Fprint", "net.reactivated.Fprint.Device"
PROPS = "org.freedesktop.DBus.Properties"
lock = threading.Lock()
state = {"proc": None, "capturing": False, "wanted": False, "gen": 0}


def log(m):
    print("[vfs491-bridge] " + m, file=sys.stderr, flush=True)


def read_pgm(p):
    with open(p, "rb") as f:
        assert f.readline().strip() == b"P5"
        w, h = map(int, f.readline().split())
        f.readline()
        return w, h, f.read(w * h)


def write_pgm(p, w, h, data):
    with open(p, "wb") as f:
        f.write(f"P5\n{w} {h}\n255\n".encode() + data)


_conn = None                                # persistent link to fprintd's virtual_image listener
_conn_lock = threading.RLock()             # only one capture runs at a time, but be explicit


def _conn_alive(s):
    """Is the peer still there?

    The bridge never receives anything, so a non-blocking peek that raises
    EAGAIN means "alive, nothing to read"; a zero-length read means the peer
    closed its end and the socket has to be replaced.
    """
    try:
        s.settimeout(0)
        try:
            data = s.recv(1, socket.MSG_PEEK)
        except (BlockingIOError, InterruptedError):
            return True
        return bool(data)                   # False => peer closed
    except OSError:
        return False
    finally:
        try:
            s.settimeout(SOCK_TIMEOUT)
        except OSError:
            pass


def _drop_conn():
    """Discard the listener connection (fprintd restarted, or it went away)."""
    global _conn
    with _conn_lock:
        if _conn is not None:
            try:
                _conn.close()
            except OSError:
                pass
            _conn = None


def _connect():
    """Return a live connection to the listener, opening one if needed."""
    global _conn
    with _conn_lock:
        if _conn is not None:
            if _conn_alive(_conn):
                return _conn
            _drop_conn()
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(SOCK_TIMEOUT)
        s.connect(SOCK)
        _conn = s
        return s


def deliver(w, h, data):
    """Hand one image to fprintd's virtual_image listener.

    The connection is deliberately kept open between images. libfprint's
    virtual_image driver reads an 8-byte header, then width*height bytes,
    then loops back for the next image *on the same stream* -- see
    libfprint/drivers/virtual-image.c (recv_image/recv_image_hdr_recv_cb).
    Closing the socket after every image makes that next header read hit EOF,
    which libfprint reports as

        Error receiving header for image data: Got empty data
    """
    payload = struct.pack("<ii", w, h) + data
    with _conn_lock:
        try:
            _connect().sendall(payload)
        except OSError as e:
            # A stale connection (fprintd restarted, listener went away): drop
            # it and try once more with a fresh one.
            log(f"delivery failed ({e}); reconnecting and retrying once")
            _drop_conn()
            try:
                _connect().sendall(payload)
            except OSError as e2:
                log(f"delivery failed: {e2}")
                raise


def recover_sensor():
    """Re-enumerate the sensor (USB 138a:003d) to clear a wedged/suspended state."""
    script = os.environ.get("VFS491_RECOVER")
    if not script:
        script = os.path.join(HERE, "vfs491-recover")
    if not os.path.exists(script):
        log(f"recovery script not found at {script}; cannot re-enumerate")
        return False
    try:
        r = subprocess.run([script, "--reset"], timeout=60)
    except subprocess.TimeoutExpired:
        log("recovery timed out")
        return False
    except OSError as e:
        log(f"recovery failed to run: {e}")
        return False
    return r.returncode == 0


class PersistentWorker:
    """Long-lived validity-sensor-unlocked child driven in-process by libvfs491_shim.so.

    Keeps the sensor initialized and the SSLv3 session warm across captures, and
    aborts cancelled captures cleanly via VCSFW 0x04 instead of SIGKILL.
    """

    def __init__(self, tool_path, shim_path, run_dir=RUN):
        self.tool_path = tool_path
        self.shim_path = shim_path
        self.run_dir = run_dir
        self._proc = None
        self._sock = None
        self._rx_buf = bytearray()
        self._send_lock = threading.Lock()
        self._op_lock = threading.Lock()

    def available(self):
        return (bool(self.tool_path) and os.path.isfile(self.tool_path) and
                bool(self.shim_path) and os.path.isfile(self.shim_path))

    def alive(self):
        return self._proc is not None and self._proc.poll() is None and self._sock is not None

    def _recv_exact(self, n, timeout_s):
        self._sock.settimeout(timeout_s)
        while len(self._rx_buf) < n:
            chunk = self._sock.recv(max(4096, n - len(self._rx_buf)))
            if not chunk:
                raise EOFError("worker control socket closed")
            self._rx_buf.extend(chunk)
        out = bytes(self._rx_buf[:n])
        del self._rx_buf[:n]
        return out

    def _recv_line(self, timeout_s):
        self._sock.settimeout(timeout_s)
        while True:
            nl = self._rx_buf.find(b"\n")
            if nl >= 0:
                line = bytes(self._rx_buf[:nl]).decode("ascii", "replace")
                del self._rx_buf[:nl + 1]
                return line
            chunk = self._sock.recv(4096)
            if not chunk:
                raise EOFError("worker control socket closed")
            self._rx_buf.extend(chunk)

    def _send_cmd(self, text):
        with self._send_lock:
            if self._sock is not None:
                self._sock.sendall(text.encode("ascii"))

    def start(self, init_timeout_s=25):
        with self._op_lock:
            if self.alive():
                return True
            self._stop_unlocked()
            if not self.available():
                return False

            os.makedirs(self.run_dir, mode=0o700, exist_ok=True)
            parent_sock, child_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
            log_path = os.path.join(self.run_dir, "worker.log")
            try:
                lf = open(log_path, "ab")
            except OSError:
                lf = subprocess.DEVNULL

            env = dict(os.environ)
            prev_preload = env.get("LD_PRELOAD", "")
            env["LD_PRELOAD"] = f"{self.shim_path}:{prev_preload}" if prev_preload else self.shim_path
            env["VFS491_CTRL_FD"] = str(child_sock.fileno())

            try:
                proc = subprocess.Popen(
                    [self.tool_path],
                    env=env,
                    stdin=subprocess.DEVNULL,
                    stdout=lf,
                    stderr=lf,
                    pass_fds=(child_sock.fileno(),),
                    start_new_session=True,
                )
            except OSError as e:
                log(f"failed to start persistent worker: {e}")
                parent_sock.close()
                child_sock.close()
                if lf != subprocess.DEVNULL:
                    lf.close()
                return False

            child_sock.close()
            if lf != subprocess.DEVNULL:
                lf.close()

            self._proc = proc
            self._sock = parent_sock
            self._rx_buf.clear()

            try:
                line = self._recv_line(init_timeout_s)
                if line.startswith("READY 1"):
                    log("persistent worker ready (sensor initialized, SSLv3 session warm)")
                elif line.startswith("READY 0"):
                    log("persistent worker started (sensor will initialize on demand)")
                else:
                    log(f"unexpected worker greeting: {line!r}")
                    self._stop_unlocked()
                    return False
                return True
            except (OSError, EOFError) as e:
                log(f"worker failed during startup: {e}")
                self._stop_unlocked()
                return False

    def _stop_unlocked(self):
        sock, proc = self._sock, self._proc
        self._sock = None
        self._proc = None
        self._rx_buf.clear()
        if sock is not None:
            try:
                with self._send_lock:
                    sock.sendall(b"QUIT\n")
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass
        if proc is not None:
            if proc.poll() is None:
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(proc.pid, signal.SIGTERM)
                        proc.wait(timeout=2)
                    except (OSError, subprocess.TimeoutExpired):
                        try:
                            os.killpg(proc.pid, signal.SIGKILL)
                        except OSError:
                            pass
                        try:
                            proc.wait(timeout=1)
                        except subprocess.TimeoutExpired:
                            pass

    def stop(self):
        with self._op_lock:
            self._stop_unlocked()

    def abort(self, req_id):
        """Abort an in-flight capture cleanly via VCSFW 0x04 (safe from any thread)."""
        try:
            self._send_cmd(f"ABORT {int(req_id)}\n")
        except OSError:
            pass

    def capture(self, req_id, timeout_s=70, on_armed=None):
        """Run one capture on the warm worker.

        Returns (status, img_tuple_or_None) where status is one of:
          "IMAGE"    -> (w, h, bytes)
          "ABORTED"  -> cancelled cleanly via ABORT
          "NONE"     -> armed OK, timed out or unusable swipe (sensor still healthy)
          "FAULT"    -> sensor handle dead / worker crashed (caller may re-enumerate)
        """
        if not self.start():
            return ("FAULT", None)

        timeout_ms = max(1000, int(timeout_s * 1000))
        with self._op_lock:
            if not self.alive():
                return ("FAULT", None)
            try:
                self._send_cmd(f"CAPTURE {int(req_id)} {timeout_ms}\n")
                deadline = time.monotonic() + timeout_s + 15
                while True:
                    rem = max(1.0, deadline - time.monotonic())
                    line = self._recv_line(rem)
                    parts = line.split()
                    if not parts:
                        continue
                    kind = parts[0]
                    msg_id = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else -1

                    if kind == "ARMED":
                        if msg_id == req_id and on_armed is not None:
                            on_armed()
                        continue

                    if kind == "IMAGE" and len(parts) >= 4:
                        w, h = int(parts[2]), int(parts[3])
                        px = self._recv_exact(w * h, 10.0)
                        if msg_id != req_id:
                            continue            # stale reply from an earlier gen; keep reading
                        return ("IMAGE", (w, h, px))

                    if kind in ("ABORTED", "NONE", "FAULT"):
                        if msg_id != req_id:
                            continue
                        return (kind, None)
            except (OSError, EOFError, ValueError) as e:
                log(f"worker communication error: {e}")
                self._stop_unlocked()
                return ("FAULT", None)


_worker = PersistentWorker(TOOL, SHIM, RUN)


# --- Legacy subprocess fallback (only used if libvfs491_shim.so is absent) ---
def run_capture_subprocess(out):
    """One capture attempt via capture.py subprocess. Returns True if written."""
    armed = RUN + "/armed"
    try:
        os.unlink(armed)
    except OSError:
        pass
    cap_log = RUN + "/capture.log"
    try:
        lf = open(cap_log, "wb")
    except OSError:
        lf = subprocess.DEVNULL
    p = subprocess.Popen([sys.executable, CAPTURE, out],
                         env={**os.environ, "VFS_TIMEOUT": "70", "VFS_ARMED": armed},
                         stdout=lf, stderr=lf,
                         start_new_session=True)
    if lf != subprocess.DEVNULL:
        lf.close()
    with lock:
        state["proc"] = p

    def watch():
        while p.poll() is None:
            if os.path.exists(armed):
                log("sensor armed -> SWIPE NOW (slowly, full length)")
                return
            time.sleep(0.05)

    threading.Thread(target=watch, daemon=True).start()
    rc = p.wait()
    with lock:
        state["proc"] = None
    return rc == 0


def run_open_capture(out, timeout_s):
    """100% open host capture + 2-band C reconstruction via vfs491_ssl."""
    cmd = [
        OPEN_BIN,
        os.path.join(BLOB_DIR, "patch1.bin"),
        os.path.join(BLOB_DIR, "patch2.bin"),
        "--pubkey", os.path.join(BLOB_DIR, "cert_key.bin"),
        "--cke-key", os.path.join(BLOB_DIR, "cke_key.bin"),
        "--cv-key", os.path.join(BLOB_DIR, "slot0d_plain.bin"),
        "--ssl-app", SSL_APP,
        "--swipe-wait", "0",
        "--stream-seconds", "0",
        "--pgm-out", out,
    ]
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         text=True, start_new_session=True)
    with lock:
        state["proc"] = p
    cap_log = RUN + "/open-capture.log"
    try:
        with open(cap_log, "w", encoding="utf-8") as lf:
            for ln in p.stdout:
                lf.write(ln)
                if "GO - swipe now" in ln or "polling GetFingerState" in ln:
                    log("sensor armed (open driver) -> SWIPE NOW (slowly, full length)")
        rc = p.wait(timeout=max(5, timeout_s))
    except subprocess.TimeoutExpired:
        try:
            os.killpg(p.pid, signal.SIGTERM)
        except OSError:
            pass
        rc = -1
    finally:
        with lock:
            state["proc"] = None
    return rc == 0 and os.path.isfile(out)


def cancel_active_capture(gen):
    """Cancel capture `gen`: clean 0x04 abort on warm worker, SIGTERM on subprocess."""
    if not USE_OPEN and _worker.available():
        _worker.abort(gen)
        return
    with lock:
        p = state["proc"]
    if p and p.poll() is None:
        try:
            os.killpg(p.pid, signal.SIGTERM)
        except OSError:
            pass
        if not USE_OPEN and shutil.which("pkill"):
            try:
                subprocess.run(["pkill", "-9", "-f", "validity-sensor-unlocked"],
                               stderr=subprocess.DEVNULL)
            except OSError:
                pass


def _capture_once(gen, timeout_s):
    """Attempt a single capture using open C engine, warm shim worker, or fallback.

    Returns (status, img) with status in {"IMAGE", "ABORTED", "NONE", "FAULT"}.
    """
    if USE_OPEN:
        out = RUN + "/cap.pgm"
        try:
            ok = run_open_capture(out, timeout_s)
            if state["gen"] != gen or not state["wanted"]:
                return ("ABORTED", None)
            if not ok:
                return ("FAULT", None)
            return ("IMAGE", read_pgm(out))
        except Exception as e:      # noqa: BLE001
            log(f"could not read open-driver image: {e}")
            return ("NONE", None)
        finally:
            try:
                os.unlink(out)
            except OSError:
                pass

    if _worker.available():
        return _worker.capture(
            gen,
            timeout_s=timeout_s,
            on_armed=lambda: log("sensor armed -> SWIPE NOW (slowly, full length)"),
        )

    out = RUN + "/cap.pgm"
    try:
        ok = run_capture_subprocess(out)
        if state["gen"] != gen or not state["wanted"]:
            return ("ABORTED", None)
        if not ok:
            return ("FAULT", None)
        return ("IMAGE", read_pgm(out))
    except Exception as e:          # noqa: BLE001
        log(f"could not read captured image: {e}")
        return ("NONE", None)
    finally:
        try:
            os.unlink(out)
        except OSError:
            pass


def capture_and_deliver(gen):
    os.makedirs(RUN, mode=0o700, exist_ok=True)
    last = RUN + "/last.pgm"
    timeout_s = int(os.environ.get("VFS_TIMEOUT", "70"))
    t0 = time.monotonic()
    try:
        status, img = _capture_once(gen, timeout_s)
        if status == "ABORTED" or state["gen"] != gen or not state["wanted"]:
            log("capture cancelled (fprintd no longer waiting)")
            return

        if status == "FAULT":
            log("sensor fault; re-enumerating the sensor and trying once more")
            _worker.stop()
            if not recover_sensor():
                log("recovery failed; swipe again when prompted")
                return
            status, img = _capture_once(gen, timeout_s)
            if status == "ABORTED" or state["gen"] != gen or not state["wanted"]:
                log("capture cancelled (fprintd no longer waiting)")
                return

        if status != "IMAGE" or img is None:
            log("no usable finger scan (swipe again when prompted)")
            return

        if img[1] < MIN_ROWS:
            log(f"sensor returned a tiny scan ({img[0]}x{img[1]}): re-enumerating and retrying once")
            _worker.stop()
            if recover_sensor():
                status, img = _capture_once(gen, timeout_s)
                if status == "ABORTED" or state["gen"] != gen or not state["wanted"]:
                    log("capture cancelled (fprintd no longer waiting)")
                    return
                if status != "IMAGE" or img is None or img[1] < MIN_ROWS:
                    log("still no usable scan: swipe slowly, full length, and try again")
                    return
            else:
                log("recovery failed; swipe again when prompted")
                return

        try:
            write_pgm(last, *img)
        except OSError:
            pass

        try:
            deliver(*img)
            log(f"delivered scan {img[0]}x{img[1]} after {time.monotonic()-t0:.1f}s")
        except OSError as e:
            log(f"deliver failed: {e}")
    finally:
        state["capturing"] = False


def on_needed(reason):
    state["wanted"] = True
    if state["capturing"]:
        return
    state["capturing"] = True
    state["gen"] += 1
    log(f"finger needed ({reason}) -> capturing")
    threading.Thread(target=capture_and_deliver, args=(state["gen"],), daemon=True).start()


def on_not_needed():
    if not state["wanted"]:
        return
    state["wanted"] = False
    if state["capturing"]:
        cur_gen = state["gen"]
        state["gen"] += 1
        cancel_active_capture(cur_gen)


def on_props_changed(iface, changed, invalidated, path=None):
    if iface != DEV_IFACE or "finger-needed" not in changed:
        return
    if bool(changed["finger-needed"]):
        on_needed("finger-needed")
    else:
        on_not_needed()


def on_verify_selected(*args, path=None):
    on_needed("verify started")


def on_name_owner_changed(name, old_owner, new_owner, path=None):
    """fprintd (re)started: the listener socket is gone, so is our connection."""
    if name != BUS_NAME:
        return
    if old_owner and not new_owner:
        log("fprintd went away; dropping the listener connection")
    elif new_owner and not old_owner:
        log("fprintd came back; the next image will open a fresh connection")
    _drop_conn()


def main():
    dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
    bus = dbus.SystemBus()
    bus.add_signal_receiver(on_props_changed, signal_name="PropertiesChanged",
                            dbus_interface=PROPS, bus_name=BUS_NAME, path_keyword="path")
    bus.add_signal_receiver(on_verify_selected, signal_name="VerifyFingerSelected",
                            dbus_interface=DEV_IFACE, bus_name=BUS_NAME, path_keyword="path")
    bus.add_signal_receiver(on_name_owner_changed, signal_name="NameOwnerChanged",
                            dbus_interface="org.freedesktop.DBus", path_keyword="path")

    # Pre-warm the persistent worker in a background thread so boot ordering
    # is never blocked while the sensor initializes its SSLv3 session.
    if _worker.available():
        threading.Thread(target=_worker.start, daemon=True).start()

    def check_initial():                                # a scan already pending at startup?
        try:
            mgr = dbus.Interface(bus.get_object(BUS_NAME, "/net/reactivated/Fprint/Manager"),
                                 "net.reactivated.Fprint.Manager")
            for dev in mgr.GetDevices():
                p = dbus.Interface(bus.get_object(BUS_NAME, dev), PROPS)
                if bool(p.Get(DEV_IFACE, "finger-needed")):
                    on_needed("pending at startup")
        except dbus.DBusException:
            pass
        return False

    loop = GLib.MainLoop()

    def _shutdown(*_args):
        _worker.stop()
        loop.quit()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    GLib.timeout_add(1500, check_initial)
    log("idle; waiting for fprintd to need a finger")
    try:
        loop.run()
    finally:
        _worker.stop()


if __name__ == "__main__":
    main()
