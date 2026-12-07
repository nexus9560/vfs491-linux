# Working path: HP capture + open bridge

This is the path that **works on hardware** (Fedora 44, HP EliteBook 8770w,
`138a:003d`). `fprintd-enroll` completes and `fprintd-verify` returns
`verify-match` (observed scores **175/40** and **55/40**; match threshold is 40).

## Why not a purely open driver

The native driver in `../driver/vfs491.c` proves the protocol end of the problem
(open SSLv3 session, patch upload, arm, read). But an audit of a full,
undecoded swipe stream from the sensor's EP `0x82` showed the pixels have
optical-signal statistics yet **no fingerprint ridge structure** — while the
vendor's reconstructed image (this path) does. The sibling-sensor research
(`reference/vfs495-linux`, `reference/nixos-validity-VFS491`) confirms the
reason: the swipe data is **AES-encrypted end to end** and the image is produced
by HP's proprietary motion-compensated reconstruction (`IR*`). Both live only in
HP's binary, so the community-proven split is used here too:

(The encryption half is now solved: the key/IV ride in the `0x02` capture
command's security-params blob, `tools/vfs491_ssl.c --cmd-file ... --decrypt`
can replay HP's command and decrypt the stream, and
`proprietary/dump-capture-cmd` records a reference pair from one vendor swipe.
The remaining open piece is replacing HP's `IR*` reconstruction. See
`../docs/ssl-notes.md`.)

```
sudo/fprintd ── libfprint virtual_image (stock distro, FP_VIRTUAL_IMAGE socket)
             ◀── vfs491-bridge.service (root): waits for finger-needed
                    ├── Default (Option 1, warm zero-gdb worker):
                    │     PersistentWorker + libvfs491_shim.so (LD_PRELOAD)
                    │       └── validity-sensor-unlocked initialized ONCE at boot
                    │           → warm SSLv3 session (~0.15 s arming, no gdb)
                    │           → clean VCSFW 0x04 abort on password/cancel
                    └── Open mode (Option 2, VFS491_OPEN_BIN + VFS491_SSL_APP):
                          build/vfs491_ssl + tools/vfs491_reconstruct.c
                            → open SSLv3 + concurrent EP81/82 + 2-band IR -> PGM
             → NBIS minutiae + bozorth3 match
```

Only **SSL + capture** are delegated to the vendor tool; the driver
scaffolding, the bridge, and the matching (libfprint's normal NBIS matcher) are
ours / upstream.

## Requirements

Nothing here is distro-specific. The install path needs:

| Need | Why | Notes |
|---|---|---|
| Python 3 | the bridge and capture scripts | ≥3.6 |
| a C compiler (`cc`/`gcc`/`clang`) | builds `libvfs491_shim.so` (zero-`gdb` persistent worker) | falls back to `gdb` + `harvest.py` if absent |
| systemd | the bridge runs as a service | optional; you can run it by hand |
| one RPM unpacker | to open HP's SoftPaq | `rpm2cpio`+`cpio`, `bsdtar`, `7z`, **or just Python 3** |
| `python3-dbus`, `python3-gobject` | the bridge listens on fprintd's D-Bus signal | required for auth |
| `fprintd` + a libfprint with `virtual_image` | matching is done by stock libfprint | `setup.sh` warns if absent |

Package names, if `setup.sh` or the bridge says something is missing:

| Tool | Fedora/RHEL | Debian/Ubuntu | Arch | openSUSE |
|---|---|---|---|---|
| gdb | `gdb` | `gdb` | `gdb` | `gdb` |
| dbus bindings | `python3-dbus` | `python3-dbus` | `python-dbus` | `python3-dbus-python` |
| gobject bindings | `python3-gobject` | `python3-gi` | `python-gobject` | `python3-gobject` |
| RPM unpacking | `rpm` + `cpio` | `rpm2cpio` + `cpio` | `libarchive` | `rpm` + `cpio` |
| PAM module | `fprintd-pam` | `libpam-fprintd` | `fprintd` | `fprintd-pam` |

None of these are installed automatically; the scripts tell you what is missing
and stop, rather than calling a package manager behind your back.

## Install

```bash
./proprietary/setup.sh          # fetch sp84530, gate-patch, install units (needs root)
sudo systemctl enable --now vfs491-bridge.service
sudo systemctl restart fprintd
```

`setup.sh` verifies the SoftPaq SHA-256, unpacks the RPM with whichever tool you
have, gate-patches the tool's `main()` guard, installs `validity-sensor-unlocked`
+ these scripts into `/usr/libexec/vfs491/`, and installs:

* `/etc/systemd/system/fprintd.service.d/virtual-image.conf` — sets
  `FP_VIRTUAL_IMAGE` so stock libfprint uses its `virtual_image` driver.
* `/etc/systemd/system/vfs491-bridge.service` — the event-driven bridge.

HP's tool is proprietary and is **downloaded from HP at setup time, never
committed**.

## Using it for authentication

`./enable-auth.sh` builds `pam_vfs491.so` (from `pam_vfs491.c`) and wires it
alongside `pam_fprintd.so` so prompts accept **either** your password **or**
your fingerprint at the same time:

* **`sudo`, `su`, `login`:** shows the password prompt and arms the sensor
  concurrently — type your password + Enter, or swipe immediately without
  pressing Enter first.
* **Polkit GUI admin prompts (`polkit-1`):** opens the password dialog and arms
  the sensor concurrently — type your password + OK, or swipe to auto-approve
  and close the dialog.
* **Lock screens (`kde` + `kde-fingerprint`, `gdm`):** uses the desktop's native
  parallel password + fingerprint stacks.
* **Display managers (`plasmalogin`, `sddm`):** type your password + Enter, or
  press Enter on a blank password field to swipe.

How it wires depends on the distro, and it reports what it did:

| Distro | Mechanism |
|---|---|
| Fedora / RHEL | `authselect enable-feature with-fingerprint`, then reorders the profile template so `pam_fprintd` follows `pam_unix`; `authselect apply-changes` regenerates the PAM files (tracked, reversible) |
| Debian / Arch / other | edits the PAM service files directly, placing `pam_fprintd` after `pam_unix`, keeping `*.vfs491-bak` backups |

PAM files that are *symlinks* into a shared target (Fedora's authselect-managed
`system-auth` and friends) are never edited through the link. The script edits
the profile template under `/etc/authselect/` and applies it instead, since
editing the generated target would change a file other services share without a
matching backup. Vendor-owned profiles in `/usr/share/authselect/` are
read-only; the script says how to create a writable copy if you are using one.

| Target | PAM service(s) |
|---|---|
| `sudo`, `su`, `login` | `sudo`, `su`, `login` (and `system-auth` on Fedora) |
| greeter / lock screen | `kde`, `kde-fingerprint`, `gdm-fingerprint`, `gdm-password`, `sddm`, `lightdm`, `lxdm`, `greetd`, `ly`, `kscreensaver`, `kcheckpass` |
| polkit (GUI prompts) | `polkit-1` (created if your distro has no such file) |

```bash
./enable-auth.sh            # wire fingerprint into PAM
./enable-auth.sh --status   # show what is wired
./enable-auth.sh --undo     # reverse it
```

If `pam_fprintd.so` is missing, the script tells you the package name for your
distro (`fprintd-pam` on Fedora/`libpam-fprintd` on Debian, `fprintd` on Arch).
It does not install packages for you.

Test easiest first (`sudo true`, then `pkexec true`, then the lock screen).
For cold-boot login, both `setup.sh` and `enable-auth.sh` detect your actual
display manager and order it after `vfs491-bridge` via a drop-in, so this is
not tied to any one desktop.

## Use

```bash
# one-off capture test (root); swipe when it says the sensor is armed (~2 s)
sudo /usr/libexec/vfs491/vfs491-capture /tmp/fp.pgm

sudo fprintd-enroll "${SUDO_USER:-$USER}"
sudo fprintd-verify "${SUDO_USER:-$USER}"
journalctl -u fprintd | grep score      # e.g. "score 175/40"; >=40 is a match
```

## Timing and responsiveness

Measured on this machine (one capture, from tool start to image):

| Phase | Cost | Notes |
|---|---|---|
| gdb start + load the 2.8 MB tool | ~0.7 s | unavoidable with gdb |
| **sensor init** (patch upload + SSL + calibration, ~25 USB writes) | **~1.4 s** | HP's code; the dominant cost |
| armed → waiting for the finger | — | the sensor is listening from ~2.0 s |
| capture + reconstruct | **~0.14 s** | the sensor itself is fast |

So a capture is ~4–5 s wall-clock, but **~2.1 s is fixed overhead** and the rest is
the swipe itself. The **armed signal** (`scsSensorPostFingerprintBufferEx` at `0x4ecd20`,
entered once init, baseline sampling, and `GetFingerprint` setup finish) fires at ~2.0 s
and is what the bridge uses to print `SWIPE NOW`, instead of guessing — swipe at that
point and the first try lands.

Init is redone on every capture (the sensor does not cache it), so a repeated
capture is not faster. The path is deliberately **one attempt per prompt**: a blind
retry doubles the wait and hammers the sensor's USB open/close path, which is what
pushes it into the "Open Sensor failed" wedge.

## Recovering a wedged sensor

This is handled automatically now, but the manual path is still there.

**What causes it.** The kernel's default USB autosuspend delay is 2 seconds,
and the VFS491's endpoints do not survive a suspend/resume cycle. A capture
that spans one comes back truncated — a 200×86 or 200×58 strip instead of a
200×300 print — and repeated suspend/resume cycles eventually leave the device
wedged so it stops opening at all (`Sensor isn't detected`). A cold boot is the
worst case, because the sensor sits idle and suspended from the moment it
enumerates until you touch it.

**What we do about it**, in three layers:

1. `60-vfs491.rules` (installed to `/etc/udev/rules.d/`) sets
   `power/control=on` for `138a:003d`, so the sensor is never autosuspended.
2. The bridge unit runs `vfs491-recover --if-present` as an `ExecStartPre`, so
   every boot starts with the sensor re-enumerated and awake.
3. The bridge itself self-heals mid-session: if a capture fails or comes back
   truncated, it re-enumerates the sensor and retries **once**. (A blind retry
   is not allowed — that is what drives the device into the wedge in the first
   place. A retry that follows a re-enumeration resets the device instead of
   grinding it.)

**Manual recovery**, if you ever need it:

```bash
sudo /usr/libexec/vfs491/vfs491-recover            # wake it; reset only if unhealthy
sudo /usr/libexec/vfs491/vfs491-recover --reset    # always re-enumerate
./enable-auth.sh --reenumerate                     # same thing, convenience alias
```

The script finds the sensor by its USB IDs, so there is no port path to adjust.
The sysfs node (`3-1.1`, `1-1.4`, ...) is specific to your USB topology and
differs between machines, docks and reboots, which is why we match on
`138a:003d` instead of hard-coding it.

> Note: `sudo` here asks for a password first. Press Enter without a password to
> skip to the fingerprint prompt if you want to swipe instead of type. Use
> `sudo -n` if you want it to fail fast without prompting.

## Cold-boot ordering

The bridge is ordered `After=basic.target` / `Before=multi-user.target`, and
`setup.sh` installs a drop-in making your display manager
(`gdm`, `sddm`, `lightdm`, `plasmalogin`, ...) wait for
`vfs491-bridge.service`. Without that, the greeter can ask for a finger before
the bridge is listening and the first login attempt times out.

## Files

| File | Purpose |
|---|---|
| `harvest.py` | gdb script: breakpoint at `IRqualityDetermination` (`0x4689b0`), copies the assembled image out; touches `$VFS_ARMED` when `scsSensorPostFingerprintBufferEx` (`0x4ecd20`) is entered |
| `dump_capture_cmd.py` | gdb script: dumps a live `0x02` capture command plus the EP `0x82` ciphertext and plaintext from one vendor swipe (research) |
| `dump-capture-cmd` | wrapper: `sudo proprietary/dump-capture-cmd OUTDIR` |
| `capture.py` | one swipe → PGM, via gdb + `harvest.py` |
| `bridge.py` | event-driven: one capture per `finger-needed`, delivers to the `virtual_image` socket; logs `SWIPE NOW` on the armed signal; re-enumerates and retries once on a failed or truncated capture |
| `vfs491-recover` | puts the sensor in a known-good state: finds it by USB ID, re-enumerates it, and keeps it out of autosuspend |
| `60-vfs491.rules` | udev rule: `power/control=on` for `138a:003d`, so the sensor is never autosuspended mid-capture |
| `vfs491-lib.sh` | shared helpers: sensor discovery by USB ID, PAM dir/greeter detection, auth-user resolution |
| `setup.sh` | fetch + verify + unpack + gate-patch + install units |
| `selftest.py` | hardware-free self-test for the image-delivery half of `bridge.py` |

Adapted from [saifulmd0/vfs495-linux](https://github.com/saifulmd0/vfs495-linux)
and [mbtech-nl/nixos-validity-VFS491](https://github.com/mbtech-nl/nixos-validity-VFS491)
(both MIT).

## Research: the open capture path

Goal: replace the per-swipe vendor process with `driver/vfs491.c`. Two things
were missing: the image AES key, and HP's reconstruction. The key is now
understood (carried in the capture command), so the next step is to prove the
open replay end-to-end.

```bash
# 1. free the sensor, then dump one vendor swipe (root)
sudo systemctl stop vfs491-bridge.service
sudo proprietary/dump-capture-cmd /tmp/vfs491-capture
#    -> capture_cmd.bin  exact GetFingerprint command (with this swipe's key/IV)
#    -> cmdNNN_lenNNN.bin every command in send order (for analysis)
#    -> ep82.ct          EP 0x82 ciphertext
#    -> ep82.pt          HP's in-place-decrypted plaintext (reference)

# 2. re-enumerate: the vendor run leaves the bulk endpoints halted, and the
#    open client will otherwise see GET_VERSION empty + LIBUSB_ERROR_PIPE
sudo /usr/libexec/vfs491/vfs491-recover --reset

# 3a. LIVE CAPTURE (quick): replay just cmd001 + the final "all remaining"
#     request.  The tool prompts "*** SWIPE NOW ***" --swipe-wait seconds
#     (default 2) just before the final live read, then reads for up to 10 s.
#     --capture-delay is the pause after the first capture command.
sudo ./build/vfs491_ssl /path/patch1.bin /path/patch2.bin \
     --pubkey /path/cert_key.bin --cke-key /path/cke_key.bin \
     --cv-key /path/slot0d_plain.bin \
     --replay-dir /tmp/vfs491-capture --replay-pair \
     --swipe-wait 6 --capture-delay 0 --stream-seconds 3 \
     --image-out /tmp/vfs491-capture/open.pt

# 3b. replay every captured capture command (cmd001/009/010/011) and decrypt
#     each request's segment with its own key/IV.  unlock skips the patch
#     upload when GET_VERSION says the patches are already resident.
sudo ./build/vfs491_ssl /path/patch1.bin /path/patch2.bin \
     --pubkey /path/cert_key.bin --cke-key /path/cke_key.bin \
     --cv-key /path/slot0d_plain.bin \
     --replay-dir /tmp/vfs491-capture \
     --stream-seconds 3 \
     --image-out /tmp/vfs491-capture/open.pt

# 3c. faithful state machine: also send the vendor's control commands
#     (cmd002-cmd008), draining and reporting EP 0x82 after each and
#     surviving a STALL, with inter-command pacing.
sudo ./build/vfs491_ssl /path/patch1.bin /path/patch2.bin \
     --pubkey /path/cert_key.bin --cke-key /path/cke_key.bin \
     --cv-key /path/slot0d_plain.bin \
     --replay-dir /tmp/vfs491-capture --replay-all --cmd-gap 120 \
     --swipe-wait 3 --capture-delay 0 --stream-seconds 3 \
     --image-out /tmp/vfs491-capture/open.pt

# 3d. most faithful: replay the vendor's complete ordered AppData stream
#     (ssl_app.bin).  Includes cmd002-008 and the 0x12 scan-config record;
#     the 0x06/0x1a/0x1f patch records are replayed too (the vendor re-uploads
#     them in-session; use --ssl-skip-patch only as a diagnostic).  File 0x17
#     polls are replaced by the live poll loop; trailing 0x04 records replay
#     after the swipe.
sudo ./build/vfs491_ssl /path/patch1.bin /path/patch2.bin \
     --pubkey /path/cert_key.bin --cke-key /path/cke_key.bin \
     --cv-key /path/slot0d_plain.bin \
     --ssl-app /tmp/vfs491-capture/ssl_app.bin \
     --swipe-wait 2 --stream-seconds 3 --poll-debug \
     --image-out /tmp/vfs491-capture/open.pt

# 4. compare: the plaintext must match HP's reference byte-for-byte
wc -c /tmp/vfs491-capture/ep82.pt /tmp/vfs491-capture/open.pt
cmp /tmp/vfs491-capture/ep82.pt /tmp/vfs491-capture/open.pt

# offline equivalent (no sensor, same per-segment decryption):
./build/vfs491_ssl --in-file /tmp/vfs491-capture/ep82.ct \
     --replay-dir /tmp/vfs491-capture --image-out /tmp/open.pt
cmp /tmp/vfs491-capture/ep82.pt /tmp/open.pt
```

The swipe is fetched in chunks and **each chunk request re-keys the stream**.
`--replay-dir` sends the commands in order; after every command carrying the
110-byte security-params blob it reads that command's EP `0x82` segment and
CBC-decrypts it with that command's own key/IV.  By default only those capture
commands are sent (`cmd001`, `cmd009`, `cmd010`, `cmd011`).  The vendor's control
commands (`cmd002`-`cmd008`) carry no keyed segment but are part of the sensor's
capture state machine, so `--replay-all` restores the faithful sequence (draining
and reporting EP `0x82` after each non-blob command, clearing a halt and
continuing), and `--cmd-gap MS` paces them.  `--replay-pair` (cmd001 + final "all
remaining") is a 2-command fallback.

The vendor arms/configures the sensor with the earlier commands and issues the
final `02 10 01 00` "all remaining" request as the live streaming read (row
counters show `cmd009`/`cmd010` each return a self-contained 20-line block,
while `cmd011` carries the multi-thousand-line swipe).  The replay therefore
prints `SWIPE NOW` and waits `--swipe-wait` seconds (default 2) *just before that
final read*.  `--capture-delay` (default 0) pauses after the first capture
command, and `--cmd-gap MS` paces the commands.  The final read is then
**polled**: the vendor sends a one-byte `GetFingerState` (`0x17`) every ~52 ms
while a separate reader drains EP `0x82`, and that is what keeps the sensor
streaming.  The open client sends the command with only a short EP `0x81` wait
(because `scsSend` is asynchronous) and interleaves a sealed `0x17` poll with
short EP `0x82` drains, then decrypts the whole accumulated stream once.
`--stream-seconds N` bounds the poll window; `0` (default) stops 0.6 s after the
stream goes quiet (hard cap 4 s).  `--poll-ms MS` changes the cadence (default
50, vendor ~52).

`--ssl-app FILE` replays the vendor's complete ordered post-handshake AppData
stream instead of the `cmd*.bin` subset.  The dumper saves it as 4-byte
little-endian length + plaintext payload pairs; every record is sealed and sent
in order.  This restores the 57-byte `0x12` scan-config record, the `0x1a`
unloads and the `0x06 02` patch/DB uploads that surround the capture commands.
The file's own `0x17` polls are skipped in favour of `poll_capture()`, and the
swipe prompt fires just before the `0x12` record so only ~0.4 s separates `GO`
from the live capture.  `--ssl-start N` / `--ssl-end N` pick a record range.
The patch/DB/SPI records are **replayed**, because the vendor re-uploads them
inside the session; the 405-byte DB record before `cmd001` is required for its
segment.  `--ssl-skip-patch` skips them as a deliberate diagnostic, and
`--ssl-commands-only` keeps just the `0x02` commands plus `0x12`.
`--ssl-skip-list N` / `--ssl-skip-list A-B,C` skips individual records or
ranges; `--ssl-debug` prints every decrypted command reply and `--reply-ms N`
sets the reply timeout (default 250 ms).  Replies are asynchronous: only a
capture record blocks for its ACK (the sensor releases EP `0x82` after it),
while upload/control replies are pumped during the inter-command gap; an
in-session `0x1f` SPI read is drained on EP `0x82` before EP `0x81` is read.
`--sync-ack` restores the old block-for-every-ACK behaviour.  EP `0x81` is
always read in large chunks and reassembled on TLS record boundaries (a short
header-only bulk read would make the controller discard the rest of the
packet).  `--ssl-frag N` splits a large AppData
write into TLS records of at most N bytes (a probe; the vendor sends one record
per write, up to 0x4000 bytes).
`--poll-debug` prints the first decrypted `0x17` replies to help identify the
finger-state byte.

In the measured run the segments were
288 B (`cmd001`, one line), 5,712 B (`cmd009`, 21 lines), 5,712 B (`cmd010`, 21
lines) and 1,722,576 B (`cmd011`, all remaining) — byte-for-byte identical to
HP's `ep82.pt`.  `--cmd-file … --decrypt` still handles just the
first segment. The dumper only starts recording EP `0x82` at the first command
that carries the blob, and pairs each ciphertext chunk with its plaintext, so
the reference files are the same length.  Hardware-free check of that machinery:
`./build/vfs491_ssl --capselftest` (also run by `make test`).

The replay command is intentionally a dump of HP's own bytes for now; making it
reconstructible from the `0x1f` flash reads alone is the remaining protocol
work, as is replacing `IR*`. The vendor path above stays the supported one until
both are done.

## How images reach fprintd

libfprint's `virtual_image` driver is not documented outside its source, and
it dictates the shape of the bridge's delivery:

* `libfprint/drivers/virtual-image.c`, `recv_image()` — reads an 8-byte
  header: two little-endian `int32`, width then height.
* `recv_image_hdr_recv_cb()` — reads `width * height` bytes of pixels, then
  calls `recv_image()` **again**, expecting the next image on the *same*
  stream.
* `libfprint/drivers/virtual-device-listener.c`, `on_stream_read_cb()` — a
  header read that hits EOF is reported as `G_IO_ERROR_INVALID_DATA`,
  "Got empty data".

So the bridge keeps one connection open and streams every image over it. A
bridge that connects, sends one image and closes the socket still works, but
makes libfprint log this on every single swipe:

```
Error receiving header for image data: Got empty data
```

It is harmless, but it looks like a fault, and it buries errors that do
matter. `proprietary/selftest.py` pins the behaviour both ways — it asserts
the current code causes no EOF, and that the old connect/send/close pattern
does:

```bash
python3 proprietary/selftest.py     # no hardware, no root, no fprintd
```

## Swipe length matters more than you would expect

Correlating every captured image with the score fprintd gave it:

| image height | best score | verdict |
|---|---|---|
| 300 | 175/40 | match |
| 287 | 10/40 | no match |
| 258 | 6/40 | no match |
| 227 | 8/40 | no match |
| 131 | 4/40 | no match |
| 94 / 86 | 0/40 | no match |

A *full-length* swipe is 200×300. Anything shorter is a swipe that was cut
short — usually by the sensor being autosuspended mid-capture — and such an
image scores near zero no matter which finger it is. That is the reason the
udev rule above matters so much, and why the bridge retries a truncated
capture rather than handing it to fprintd as-is.

`bridge.py` treats images shorter than `VFS491_MIN_ROWS` (default 80) as
unusable. Raise it if your sensor produces shorter images for a perfectly
good swipe.

## Swiping tips (from the reference project's results)

* The sensor only listens ~2–3 s after the tool starts (patch upload + SSL +
  calibration). Swipe **after** the delay, **slowly and evenly**, the whole
  length of the sensor. Rushed swipes are the most common cause of failure.
* How well a finger scans varies a lot between fingers. The reference measured
  one index finger at median bozorth3 21 and another at 87; if one finger
  verifies poorly, enroll a different one.
* Occasional tiny scan (`200x33`) means the wake-on-finger didn't re-arm; the
  bridge retries once. If it persists, power the machine **off** fully (a
  reboot is not enough).
