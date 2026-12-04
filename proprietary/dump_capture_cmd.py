# gdb python: run HP's validity-sensor for one swipe and dump the live VCSFW
# capture command plus the EP 0x82 byte stream, so the replay/decrypt path can
# be validated offline without guessing the 2331-byte register blob.
#
# Breakpoints (VAs are from validity-sensor 4.5-136.0, sp84530):
#   0x50739f  just before scsSend() inside scsSensorSendGetFingerprint_V4:
#             rdi = ctx, rsi = command buffer, edx = command length
#   0x4fd640  scsSensorDecryptFingerprint entry: rsi = ciphertext chunk,
#             edx = length (the EP 0x82 data before AES-CBC decryption)
#   0x4fd705  just after palCryptoDecrypt: r12 = plaintext chunk,
#             [rsp+0x1c] = length
#
# The capture command carries that capture's random AES key/IV, so the
# ciphertext and plaintext dumps are only meaningful next to the command from
# the same run.
#
# Env:
#   VFS_CMD_OUT   raw capture command bytes (required)
#   VFS_EP82_OUT  concatenated ciphertext chunks from EP 0x82 (optional)
#   VFS_PT82_OUT  concatenated plaintext chunks after in-place decrypt (optional)
#   VFS_SSL_OUT   every plaintext SSL app-data write, as <u32 len><payload>
#                 (optional; this includes the scsSend commands themselves,
#                 so extra records are the ones scsSend never exposes)
#   VFS_LOG_OUT   timestamped text timeline of sends, SSL writes and state
#                 breakpoints (optional)
#
# This only observes; it does not change the vendor's behaviour.
import gdb
import os
import struct
import time

CMD_OUT = os.environ.get("VFS_CMD_OUT")
CT_OUT = os.environ.get("VFS_EP82_OUT")
PT_OUT = os.environ.get("VFS_PT82_OUT")
SSL_OUT = os.environ.get("VFS_SSL_OUT")
LOG_OUT = os.environ.get("VFS_LOG_OUT")
T0 = time.monotonic()

if not CMD_OUT:
    raise SystemExit("dump_capture_cmd.py: VFS_CMD_OUT is not set")


def _mark(msg):
    if LOG_OUT:
        try:
            with open(LOG_OUT, "a") as fh:
                fh.write("%9.3f  %s\n" % (time.monotonic() - T0, msg))
        except OSError:
            pass

# The capture command is ~2331 bytes; every control command is far smaller.
# The FIRST command of that size is the one that arms the sensor and starts the
# swipe stream. Save *that* one -- later commands after the swipe can be larger
# (config/report blobs) and must not overwrite it.
state = {"armed": False, "capture": 0, "seq": 0, "pending": None}


def _has_secparams(d):
    """True if d carries the 110-byte capture security-params blob:
       06 00 6a 00 | key[32] | iv[32] | ... | 00 03 00 00 | 1|2|4 | 01
    This is a much stronger signal for the GetFingerprint command than size."""
    n = len(d)
    for i in range(0, n - 0x6E + 1):
        if (d[i:i + 4] == b"\x06\x00\x6a\x00" and
                d[i + 0x68:i + 0x6C] == b"\x00\x03\x00\x00" and
                d[i + 0x6C] in (1, 2, 4)):
            return True
    return False


def _append(path, data):
    if not path or not data:
        return
    with open(path, "ab") as fh:
        fh.write(data)


def _reset(path):
    if path:
        try:
            open(path, "wb").close()
        except OSError:
            pass


_reset(CT_OUT)
_reset(PT_OUT)
_reset(CMD_OUT)
if SSL_OUT:
    _reset(SSL_OUT)
if LOG_OUT:
    _reset(LOG_OUT)
_mark("dumper start")

# A previous run may have produced more commands than this one; stale
# cmdNNN_*.bin files would then be replayed out of order.  Clear them up front.
_outdir = os.path.dirname(CMD_OUT) or "."
try:
    for _name in os.listdir(_outdir):
        if _name.startswith("cmd") and _name.endswith(".bin"):
            os.unlink(os.path.join(_outdir, _name))
except OSError:
    pass


class AtSend(gdb.Breakpoint):
    def stop(self):
        frame = gdb.selected_frame()
        inf = gdb.selected_inferior()
        try:
            buf = int(frame.read_register("rsi"))
            ln = int(frame.read_register("edx")) & 0xFFFFFFFF
            if ln <= 0 or ln > 0x10000:
                return False
            data = bytes(inf.read_memory(buf, ln))
        except gdb.MemoryError as e:
            print("CMD_SKIP", e)
            return False

        state["seq"] += 1
        _mark("SEND %d len=%d%s" % (state["seq"], ln,
              " rekey" if _has_secparams(data) else ""))
        # Keep every command for analysis, labelled by order and length.
        outdir = os.path.dirname(CMD_OUT) or "."
        try:
            with open("%s/cmd%03d_len%d.bin" % (outdir, state["seq"], ln),
                      "wb") as fh:
                fh.write(data)
        except OSError:
            pass

        if not state["armed"] and _has_secparams(data):
            # This is the GetFingerprint command: it carries the fresh key/IV
            # for the EP 0x82 stream that follows and arms the sensor.
            state["armed"] = True
            state["capture"] = ln
            with open(CMD_OUT, "wb") as fh:
                fh.write(data)
            _reset(CT_OUT)
            _reset(PT_OUT)
            state["pending"] = None
            print("CMD_DUMP capture", ln)
            _mark("CAPTURE_CMD len=%d" % ln)
        else:
            print("CMD_SEE", state["seq"], ln,
                  "(rekey)" if _has_secparams(data) else "")
        return False


class AtCryptIn(gdb.Breakpoint):
    def stop(self):
        if not state["armed"] or not CT_OUT:
            return False
        frame = gdb.selected_frame()
        inf = gdb.selected_inferior()
        try:
            buf = int(frame.read_register("rsi"))
            ln = int(frame.read_register("edx")) & 0xFFFFFFFF
            if ln <= 0 or ln > 0x100000:
                return False
            # Stash until the post-decrypt hook confirms success, so ct and pt
            # stay paired and the same length (early-return calls are dropped).
            state["pending"] = bytes(inf.read_memory(buf, ln))
        except gdb.MemoryError as e:
            print("CT_SKIP", e)
        return False


class AtCryptOut(gdb.Breakpoint):
    def stop(self):
        if not state["armed"] or not PT_OUT:
            return False
        frame = gdb.selected_frame()
        inf = gdb.selected_inferior()
        try:
            buf = int(frame.read_register("r12"))
            sp = int(frame.read_register("rsp"))
            ln = int.from_bytes(inf.read_memory(sp + 0x1C, 4), "little")
            if ln <= 0 or ln > 0x100000:
                return False
            pt = bytes(inf.read_memory(buf, ln))
        except gdb.MemoryError as e:
            print("PT_SKIP", e)
            return False
        ct = state["pending"]
        state["pending"] = None
        if ct is not None and len(ct) == ln:
            _append(CT_OUT, ct)
            _append(PT_OUT, pt)
        else:
            print("PAIR_SKIP ct=%s pt=%d" % (
                "none" if ct is None else len(ct), ln))
        return False


class AtSSL(gdb.Breakpoint):
    """scsSSLAppDataWrite(ctx, buf, len): the plaintext application payload
    before record packing.  scsSend also goes through here, so subtracting the
    known commands leaves the extra setup traffic."""
    def stop(self):
        if not SSL_OUT:
            return False
        try:
            frame = gdb.selected_frame()
            inf = gdb.selected_inferior()
            buf = int(frame.read_register("rsi"))
            ln = int(frame.read_register("edx")) & 0xFFFFFFFF
            if ln <= 0 or ln > 0x4000:
                return False
            data = bytes(inf.read_memory(buf, ln))
        except gdb.MemoryError as e:
            _mark("SSL_SKIP %s" % e)
            return False
        try:
            with open(SSL_OUT, "ab") as fh:
                fh.write(struct.pack("<I", ln))
                fh.write(data)
        except OSError:
            pass
        _mark("SSL len=%d head=%s" % (ln, data[:8].hex()))
        return False


class AtReady(gdb.Breakpoint):
    """vcsSensorLEDReadyForSwipe: the vendor's own 'swipe now' signal."""
    def stop(self):
        _mark("READY_FOR_SWIPE")
        return False


class AtArmed(gdb.Breakpoint):
    """scsSensorPostFingerprintBufferEx: bulk read posted."""
    def stop(self):
        _mark("POST_FP_BUFFER")
        return False


class AtPollArmed(gdb.Breakpoint):
    """First scsSensorSendGetFingerState_V4 (0x17): sensor truly armed for swipe."""
    def __init__(self, spec, **kw):
        super().__init__(spec, **kw)
        self._notified = False

    def stop(self):
        if not self._notified:
            self._notified = True
            _mark("SENSOR_ARMED_FOR_SWIPE")
            print("\n*** SENSOR ARMED -> SWIPE NOW (slowly, full length) ***",
                  flush=True)
        return False


AtSend("*0x50739f", internal=True)
AtCryptIn("*0x4fd640", internal=True)
AtCryptOut("*0x4fd705", internal=True)
AtSSL("*0x514d10", internal=True)
AtReady("*0x454880", internal=True)
AtArmed("*0x4ecd20", internal=True)
AtPollArmed("*0x5088f0", internal=True)

# Same entry point harvest.py drives: init, then wait for one swipe.
gdb.execute("run getprintwait -doinit")
print("CMD_CAPTURE_BYTES", state["capture"])
gdb.execute("quit")
