#!/usr/bin/env python3
"""End-to-end offline self-test for the open VFS491 capture decrypt + 2-band
reconstruct + libfprint NBIS Bozorth3 pipeline.

No hardware, no root, no fprintd, and no vendor binary required.

Tests:
  1. Encrypted multi-segment EP 0x82 stream -> vfs491_ssl --in-file ->
     open 2-band reconstruction -> virtual_image socket delivery.
  2. When GObject Introspection bindings for libfprint (FPrint 2.0) are
     present, enrolls Finger A from slow swipes and verifies:
       - 2x faster swipe with opposite lateral skew -> MATCH (score >= 40)
       - reverse-direction upward swipe             -> MATCH (score >= 40)
       - impostor Finger B                          -> NO MATCH (score < 40)
"""

from __future__ import annotations

import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RECON_BIN = os.path.join(REPO, "build", "vfs491_reconstruct")
SSL_BIN = os.path.join(REPO, "build", "vfs491_ssl")


def read_pgm_payload(path: str) -> tuple[int, int, bytes]:
    with open(path, "rb") as fh:
        assert fh.readline().strip() == b"P5"
        w, h = map(int, fh.readline().split())
        fh.readline()
        px = fh.read(w * h)
    return w, h, px


def main() -> int:
    failures: list[str] = []

    def check(name: str, ok: bool, detail: str = "") -> None:
        print("%-4s %s%s" % ("PASS" if ok else "FAIL", name,
                             "" if ok else "  <- " + str(detail)))
        if not ok:
            failures.append(name)

    tmp = tempfile.mkdtemp(prefix="vfs491-open-test-")
    try:
        # 1. Generate synthetic multi-speed 2-band DLI swipes & PGMs via C CLI
        r = subprocess.run([RECON_BIN, "--selftest", tmp],
                           capture_output=True, text=True)
        check("vfs491_reconstruct --selftest passes", r.returncode == 0,
              r.stderr)

        a_slow_p = os.path.join(tmp, "fingerA_slow.pgm")
        a_fast_p = os.path.join(tmp, "fingerA_fast.pgm")
        a_up_p   = os.path.join(tmp, "fingerA_up.pgm")
        b_imp_p  = os.path.join(tmp, "fingerB_imp.pgm")
        check("all 4 reconstructed PGMs written",
              all(os.path.isfile(p) for p in (a_slow_p, a_fast_p, a_up_p, b_imp_p)))

        # 2. Exercise vfs491_ssl --in-file -> --pgm-out + --deliver-sock
        # Build a valid 1-command replay dir + AES-256-CBC encrypted DLI stream
        # using openssl enc so vfs491_ssl decrypts, reconstructs, and delivers!
        openssl = shutil.which("openssl")
        if openssl:
            key = bytes(range(1, 33))
            iv = bytes(range(33, 65))
            # Build 220 descrambled 264-B rows with real 8-row lag ridge wave
            import math
            raw_frames = bytearray()
            w1, h1, px_a = read_pgm_payload(a_slow_p)
            # Synthesize 360 DLI frames directly from px_a (invert back to cap)
            perm = [
                199, 198, 197, 196, 195, 194, 193, 192, 191, 190, 189, 188,
                187, 186, 185, 184, 183, 182, 181, 180, 179, 178, 177, 176,
                175, 174, 173, 172, 171, 170, 169, 168, 167, 166, 165, 164,
                163, 162, 161, 160, 159, 158, 157, 156, 155, 154, 153, 152,
                151, 150, 149, 148, 147, 146, 145, 144, 143, 142, 141, 140,
                139, 138, 137, 136, 135, 134, 133, 132, 131, 130, 129, 128,
                127, 126, 125, 124, 123, 122, 121, 120, 119, 118, 117, 116,
                115, 114, 113, 112, 111, 110, 109, 108, 107, 106, 105, 104,
                103, 102, 101, 100,  99,  98,  97,  96,  95,  94,  93,  92,
                 91,  90,  89,  88,  87,  86,  85,  84,  83,  82,  81,  80,
                 79,  78,  77,  76,  75,  74,  73,  72,  71,  70,  69,  68,
                 67,  66,  65,  64,  63,  62,  61,  60,  59,  58,  57,  56,
                 55,  54,  53,  52,  51,  50,  49,  48,  47,  46,  45,  44,
                 43,  42,  41,  40,  39,  38,  37,  36,  35,  34,  33,  32,
                 31,  30,  29,  28,  27,  26,  25,  24,  23,  22,  21,  20,
                 19,  18,  17,  16,  15,  14,  13,  12,  11,  10,   9,   8,
                  7,   6,   5,   4,   3,   2,   1,   0, 262, 261, 260, 259,
                258, 257, 256, 255, 254, 253, 252, 251, 250, 249, 248, 247,
                246, 245, 244, 243, 242, 241, 240, 239, 238, 237, 236, 235,
                234, 233, 232, 231, 230, 229, 228, 227, 226, 225, 224, 223,
                222, 221, 263, 220, 219, 218, 217, 216, 215, 214, 213, 212,
                211, 210, 209, 208, 207, 206, 205, 204, 203, 202, 201, 200,
            ]
            for seq_idx in range(1, 560):
                y_pri = min(h1 - 1, max(0, int(seq_idx * 0.52)))
                y_sec = min(h1 - 1, max(0, int(seq_idx * 0.52 - 8.0)))
                row264 = bytearray(264)
                for x in range(200):
                    row264[x] = 255 - px_a[y_pri * w1 + x]
                for s_i in range(64):
                    row264[200 + s_i] = 255 - px_a[y_sec * w1 + (68 + s_i)]
                first = (seq_idx == 1)
                flen = 288 if first else 272
                fr = bytearray(flen)
                fr[0] = 0x01
                fr[1] = 0x01 if first else 0xFE
                fr[2] = seq_idx & 0xFF
                fr[3] = (seq_idx >> 8) & 0xFF
                fr[4] = 0x0A
                fr[5] = 0x0A
                fr[6] = 0x08 if first else 0x18
                fr[7] = 0x00
                for i_p in range(264):
                    fr[8 + i_p] = row264[perm[i_p]]
                raw_frames.extend(fr)

            pt_file = os.path.join(tmp, "ep82.pt")
            ct_file = os.path.join(tmp, "ep82.ct")
            cmd_dir = os.path.join(tmp, "cmds")
            os.makedirs(cmd_dir, exist_ok=True)
            with open(pt_file, "wb") as fh:
                fh.write(raw_frames)

            subprocess.run(
                [openssl, "enc", "-aes-256-cbc", "-nopad",
                 "-K", key.hex(), "-iv", iv[:16].hex(),
                 "-in", pt_file, "-out", ct_file],
                check=True,
            )
            # 02 10 01 00 ("all remaining") + 110-byte security-params blob:
            # +0x00: 06 00 6a 00 | +0x04: key[32] | +0x24: iv[32]
            # +0x44: zeros[36]   | +0x68: 00 03 00 00 | +0x6c: 04 | +0x6d: 01
            blob = (b"\x06\x00\x6a\x00" + key + iv + (b"\x00" * 36) +
                    b"\x00\x03\x00\x00\x04\x01")
            with open(os.path.join(cmd_dir, "cmd001_len114.bin"), "wb") as fh:
                fh.write(b"\x02\x10\x01\x00" + blob)

            rx_sock_path = os.path.join(tmp, "rx.sock")
            received: list[tuple[int, int, bytes]] = []
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(rx_sock_path)
            srv.listen(1)

            def accept_one() -> None:
                conn, _ = srv.accept()
                hdr = conn.recv(8)
                rw, rh = struct.unpack("<ii", hdr)
                buf = bytearray()
                while len(buf) < rw * rh:
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    buf.extend(chunk)
                received.append((rw, rh, bytes(buf)))
                conn.close()
                srv.close()

            th = threading.Thread(target=accept_one, daemon=True)
            th.start()

            out_pgm = os.path.join(tmp, "ssl_recon.pgm")
            r_ssl = subprocess.run(
                [SSL_BIN, "--in-file", ct_file, "--replay-dir", cmd_dir,
                 "--pgm-out", out_pgm, "--deliver-sock", rx_sock_path],
                capture_output=True, text=True,
            )
            th.join(timeout=5.0)
            check("vfs491_ssl decrypts, reconstructs, and delivers over socket",
                  r_ssl.returncode == 0 and os.path.isfile(out_pgm) and
                  len(received) == 1 and received[0][0] == 200,
                  r_ssl.stderr)

        # 3. Real libfprint NBIS mindtct + bozorth3 cross-swipe verification
        try:
            import gi
            gi.require_version("FPrint", "2.0")
            from gi.repository import FPrint
            have_fprint = True
        except Exception:
            have_fprint = False

        if have_fprint:
            fp_sock = os.path.join(tmp, "fprint_virt.sock")
            os.environ["FP_VIRTUAL_IMAGE"] = fp_sock

            def frame_bytes(p: str) -> bytes:
                w, h, px = read_pgm_payload(p)
                return struct.pack("<ii", w, h) + px

            b_slow = frame_bytes(a_slow_p)
            b_fast = frame_bytes(a_fast_p)
            b_up   = frame_bytes(a_up_p)
            b_imp  = frame_bytes(b_imp_p)

            ctx = FPrint.Context()
            devs = ctx.get_devices()
            check("libfprint virtual_image device enumerated", len(devs) >= 1)
            if devs:
                dev = devs[0]
                dev.open_sync()
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                s.connect(fp_sock)

                tmpl = FPrint.Print.new(dev)
                n_stages = dev.get_nr_enroll_stages()

                def send_stages() -> None:
                    for _ in range(n_stages):
                        time.sleep(0.06)
                        s.sendall(b_slow)

                threading.Thread(target=send_stages, daemon=True).start()
                enrolled = dev.enroll_sync(tmpl, None, None, None)

                threading.Thread(target=lambda: (time.sleep(0.06), s.sendall(b_fast)),
                                 daemon=True).start()
                m_fast, _ = dev.verify_sync(enrolled, None, None, None)
                check("NBIS Bozorth3 matches 2x faster + oppositely skewed swipe",
                      bool(m_fast))

                threading.Thread(target=lambda: (time.sleep(0.06), s.sendall(b_up)),
                                 daemon=True).start()
                m_up, _ = dev.verify_sync(enrolled, None, None, None)
                check("NBIS Bozorth3 matches reverse-direction upward swipe",
                      bool(m_up))

                threading.Thread(target=lambda: (time.sleep(0.06), s.sendall(b_imp)),
                                 daemon=True).start()
                m_imp, _ = dev.verify_sync(enrolled, None, None, None)
                check("NBIS Bozorth3 rejects impostor finger", not bool(m_imp))

                s.close()
                dev.close_sync()
        else:
            print("SKIP libfprint GI not installed (skipping Bozorth3 check)")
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
