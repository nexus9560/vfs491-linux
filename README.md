# vfs491-linux (`fingerprint-sensor`)

Linux fingerprint authentication for the **Validity VFS491** swipe sensor (USB **`138a:003d`**, found in the HP EliteBook 8770w, 8570w, 8470p, and sibling models).

Written to be **distro- and desktop-neutral**: nothing in the setup scripts assumes a specific Linux distribution, package manager, username, display manager, or USB port path. Both backends feed finished `200×300` images into **stock `libfprint`'s built-in `virtual_image` driver** (`/run/fprint/virtimg_sock`), so your distribution's `libfprint` and `fprintd` packages stay completely unmodified and survive system updates cleanly.

> **Attribution:** This project was directed by **Nex** (`nexus9560`). The majority of the implementation, reverse engineering, refactoring, debugging, and hardening was performed by an AI agent, with direction and hardware testing by Nex. See [`Agent.md`](Agent.md) for details.

---

## Choose One Backend (You Do Not Need Both)

This repository provides **two independent ways** to drive the sensor. Pick **whichever matches your preference** — both plug into the exact same `fprintd` and PAM setup afterwards, and you can switch between them at any time.

| | **Option A: Open-Source C Driver** (`./setup-open.sh`) | **Option B: Proprietary Capture + Open Shim** (`./proprietary/setup.sh`) |
|---|---|---|
| **Code running during auth** | **100% open-source** (`vfs491_ssl` + `vfs491_reconstruct` + `bridge.py`). **Zero vendor x86 code runs at capture/auth time.** | One persistent background process running HP's `validity-sensor` controlled in-process via `LD_PRELOAD` (`libvfs491_shim.so`, **no `gdb`**). |
| **SSLv3 & USB transport** | Open C implementation (`OpenSSL` + `libusb-1.0`, concurrent EP `0x81`/`0x82` reader threads, fresh CSPRNG AES-256 keys per capture). | Vendor `scsSSL*` stack kept warm in memory; refreshed in the background after each swipe; clean VCSFW `0x04` abort on cancel. |
| **Image reconstruction** | Open C 2-band `(dx, dy)` Normalized Cross-Correlation (`cols 0..199` primary + `cols 200..263` 8-row-offset navigation array) + capacitive ridge inversion. | Vendor `IR*` motion-compensated pipeline, harvested directly from process memory at `IRqualityDetermination`. |
| **Vendor files on disk** | **Data blobs only** in `/usr/libexec/vfs491/` (`patch1.bin`, `patch2.bin`, flash keys, `ssl_app.bin`), extracted once during setup; vendor binary is deleted afterwards. | Gate-patched `validity-sensor-unlocked` binary + open `libvfs491_shim.so` in `/usr/libexec/vfs491/` (downloaded from HP at setup time, never committed). |
| **Build requirements** | `gcc`/`clang`, `make`, `libusb-1.0` headers, `OpenSSL` headers (plus `gdb` & `libusb-compat-0.1` once if bootstrapping blobs from scratch). | Minimal: `python3`, `curl`, `cc` (optional; falls back to `gdb` if no compiler), `libusb-compat-0.1`. No `-devel` headers needed. |
| **Best for** | Auditing every line of host code that touches USB and your fingerprint images. | Fastest turnkey daily-driver setup with battle-tested vendor `IR*` reconstruction (~3.1 s per verify). |

> **Nothing proprietary is in this repository.** HP's SoftPaq (`sp84530`, SHA-256 pinned) is fetched directly from HP during setup.

---

## Pre-Check: Confirm Your Sensor

Make sure the fingerprint device is enabled in BIOS (`F10` → *Built-In Device Options* → *Fingerprint Device*) and visible on USB:

```bash
lsusb -d 138a:003d
# -> Bus ... Device ...: ID 138a:003d Validity Sensors, Inc. VFS491
```

---

## Option A Setup: Open-Source C Driver (`./setup-open.sh`)

Skip straight to [Option B Setup](#option-b-setup-proprietary-capture--open-in-process-shim) if you prefer the turnkey vendor-binary shim instead.

### How Option A Works

```text
sudo / lock / login ──▶ PAM (pam_fprintd) ──▶ stock fprintd + libfprint (virtual_image)
                                                    ▲
                                                    │  <w, h, 200×300 grayscale>
                                            vfs491-bridge.service
                                                    │
                                      vfs491_ssl + vfs491_reconstruct (100% open C)
                                       ├─ RAM patch upload + mutual-auth SSLv3 (0x11)
                                       ├─ concurrent EP 0x81 / EP 0x82 USB threads
                                       ├─ per-segment CSPRNG AES-256-CBC decrypt
                                       └─ 2-band (200px pri + 64px nav) motion stitch
```

> **Why a one-time bootstrap runs on first install:** The VFS491 ROM refuses to open its SSLv3 command tunnel (`status 0x0426`) until two sensor-RAM firmware patches (`patch1.bin`, `patch2.bin`) are uploaded, and mutually authenticates the host against RSA keys stored in the sensor's SPI flash (`cert_key.bin`, `cke_key.bin`, `slot0d_plain.bin`). If those data files and `ssl_app.bin` are not yet in `/usr/libexec/vfs491/`, `./setup-open.sh` downloads HP's SoftPaq into a temporary `/tmp` directory, extracts the per-sensor data blobs once, and **deletes the vendor binary immediately afterwards**.

### 1. Install Prerequisites (Option A)

| Distro | Packages |
|---|---|
| **Fedora / RHEL** | `sudo dnf install gcc make pkgconf-pkg-config libusb1-devel openssl-devel pam-devel dbus-devel python3-dbus python3-gobject fprintd fprintd-pam libusb-compat-0.1 gdb` |
| **Debian / Ubuntu** | `sudo apt install build-essential pkg-config libusb-1.0-0-dev libssl-dev libpam0g-dev libdbus-1-dev python3-dbus python3-gi fprintd libpam-fprintd libusb-0.1-4 gdb` |
| **Arch Linux** | `sudo pacman -S base-devel pkgconf libusb openssl pam dbus python-dbus python-gobject fprintd libusb-compat gdb` |
| **openSUSE** | `sudo zypper install gcc make pkg-config libusb-1_0-devel libopenssl-devel pam-devel dbus-1-devel python3-dbus-python python3-gobject fprintd fprintd-pam libusb-0_1-4 gdb` |

*(Note: `gdb` and `libusb-compat-0.1` are only used once during initial blob extraction if `/usr/libexec/vfs491/*.bin` do not exist yet; neither is used afterwards.)*

### 2. Build & Install (Option A)

```bash
./setup-open.sh
sudo systemctl enable --now vfs491-bridge.service
sudo systemctl restart fprintd
```

Optional standalone capture check before enrolling (stop the bridge briefly so USB `138a:003d` is free, keep your finger off the sensor during the ~1 s baseline calibration, then swipe when `GO - swipe now` prints):

```bash
sudo systemctl stop vfs491-bridge.service
sudo /usr/libexec/vfs491/vfs491-open-capture /tmp/fp.pgm
sudo systemctl start vfs491-bridge.service
```

Then proceed to **[Enroll, Verify & Enable PAM Authentication](#enroll-verify--enable-pam-authentication-both-options)**.

---

## Option B Setup: Proprietary Capture + Open In-Process Shim (`./proprietary/setup.sh`)

Skip this section if you already installed Option A above.

### How Option B Works

```text
sudo / lock / login ──▶ PAM (pam_fprintd) ──▶ stock fprintd + libfprint (virtual_image)
                                                    ▲
                                                    │  <w, h, 200×300 grayscale>
                                            vfs491-bridge.service
                                                    │  Unix socketpair (ARMED / IMAGE / ABORT)
                                      PersistentWorker: libvfs491_shim.so (LD_PRELOAD, no gdb)
                                       └─ drives HP validity-sensor 4.5-136 in-process:
                                          • pre-warmed at service start & refreshed post-swipe
                                          • SWIPE NOW fires on true 0x17 finger-wait poll
                                          • clean VCSFW 0x04 abort when password entered first
```

Details on timing, recovery layers, and fallback modes live in [`proprietary/README.md`](proprietary/README.md).

### 1. Install Prerequisites (Option B)

| Distro | Packages |
|---|---|
| **Fedora / RHEL** | `sudo dnf install gcc pkgconf-pkg-config pam-devel dbus-devel curl python3-dbus python3-gobject fprintd fprintd-pam libusb-compat-0.1` |
| **Debian / Ubuntu** | `sudo apt install gcc pkg-config libpam0g-dev libdbus-1-dev curl python3-dbus python3-gi fprintd libpam-fprintd libusb-0.1-4` |
| **Arch Linux** | `sudo pacman -S gcc pkgconf pam dbus curl python-dbus python-gobject fprintd libusb-compat` |
| **openSUSE** | `sudo zypper install gcc pkg-config pam-devel dbus-1-devel curl python3-dbus-python python3-gobject fprintd fprintd-pam libusb-0_1-4` |

*(If no C compiler is installed, `setup.sh` automatically falls back to driving the binary via `gdb` + `harvest.py`.)*

### 2. Install & Start (Option B)

```bash
./proprietary/setup.sh
sudo systemctl enable --now vfs491-bridge.service
sudo systemctl restart fprintd
```

Optional standalone one-swipe capture check:

```bash
sudo systemctl stop vfs491-bridge.service
sudo /usr/libexec/vfs491/vfs491-capture /tmp/fp.pgm
sudo systemctl start vfs491-bridge.service
```

Then proceed to **[Enroll, Verify & Enable PAM Authentication](#enroll-verify--enable-pam-authentication-both-options)**.

---

## Enroll, Verify & Enable PAM Authentication (Both Options)

Everything from this point on is **identical** whether you chose Option A or Option B.

### 1. Enroll and Verify Your Finger

Open a second terminal to watch the bridge announce the exact moment the sensor is armed (`SWIPE NOW`), so you never swipe while empty-sensor baseline calibration is running:

```bash
# Terminal 1 — watch for "sensor armed -> SWIPE NOW"
journalctl -u vfs491-bridge -f
```

```bash
# Terminal 2 — enroll (5 stages) and verify
# Always pass the target username explicitly if running under sudo!
fprintd-enroll "$USER"
fprintd-verify "$USER"

# Inspect NBIS Bozorth3 match scores (>= 40 is a match):
journalctl -u fprintd | grep score
```

**Swiping tips for reliable matches:**
- **Wait for `SWIPE NOW`** (~1 s after each prompt), then swipe **slowly and evenly** across the full height of the sensor.
- **Vary lateral placement slightly across the 5 enrollment swipes** (centered, slightly left, slightly right). The sensor reads a 10 mm strip of a ~16 mm finger; `fprintd` stores all 5 stages and matches if *any* stage scores `>= 40`.

### 2. Wire into PAM (`sudo`, Polkit, Lock Screen, Login)

```bash
./proprietary/enable-auth.sh              # enable simultaneous password-OR-fingerprint auth
./proprietary/enable-auth.sh --status     # inspect PAM modules, service, and auth mode
./proprietary/enable-auth.sh --undo       # cleanly reverse PAM changes and restore backups
```

- **Simultaneous password OR fingerprint (`proprietary/pam_vfs491.c` → `pam_vfs491.so`):** Standard Linux PAM evaluates modules one at a time (either blocking the password box for 30 s while waiting for a swipe, or blocking on keyboard input while the sensor sits off). `enable-auth.sh` compiles and installs `pam_vfs491.so`, which arms `fprintd` **at the exact same moment** the password prompt opens:
  - **Terminal prompts (`sudo`, `su`, `login`):** Type your password and press `Enter`, **or** swipe your finger immediately without pressing `Enter` first.
  - **GUI admin dialogs (`polkit-1` — KDE, GNOME, XFCE, `pkexec`, `run0`):** Type your password and click OK, **or** swipe your finger while the dialog is open to dismiss it and authenticate automatically.
  - **Lock screens (`kde` + `kde-fingerprint`, `gdm`):** Uses the desktop's native parallel password + fingerprint stacks simultaneously.
  - **Login greeters (`plasmalogin`, `sddm`):** Type your password + `Enter` for instant password login, or press `Enter` on an empty password box to swipe.
- **Distro-safe:** Uses `authselect` profile templates on Fedora/RHEL (never editing through generated symlinks) and direct `*.vfs491-bak`-backed edits on Debian, Arch, and other distros. Automatically orders your detected display manager (`gdm`, `sddm`, `lightdm`, `plasmalogin`, …) after `vfs491-bridge.service` for cold-boot login.

---

## Switching Backends or Uninstalling

- **Switch from Option B → Option A (and delete the vendor binary):**
  ```bash
  ./setup-open.sh --purge-vendor
  sudo systemctl restart vfs491-bridge.service fprintd
  ```
- **Switch from Option A → Option B:**
  ```bash
  ./proprietary/setup.sh
  sudo systemctl restart vfs491-bridge.service fprintd
  ```
- **Recover a wedged sensor without rebooting** (handled automatically by the bridge's udev rule + self-heal, but available manually):
  ```bash
  ./proprietary/enable-auth.sh --reenumerate
  ```
- **Full uninstall (both options + PAM undo):**
  ```bash
  sudo bash cleanup-proprietary.sh
  ```

---

## Offline Self-Tests & Standalone Tools

Run the complete hardware-free test suite (no sensor, no `root`, and no vendor binary required):

```bash
make
make test
```

`make test` exercises:
1. `capture/selftest.py` — `usbmon` parser and scanline frame extractor (14 checks).
2. `proprietary/selftest.py` — `virtual_image` persistent stream framing, W^X trampoline relocation, warm session lifecycle, and concurrent `0x04` `ABORT` against an open mock sensor ELF (27 checks).
3. `build/vfs491_ssl --capselftest` — security-params key/IV parser, 16-bit segment sizing, and AES-CBC decryption.
4. `build/vfs491_reconstruct --selftest` + `tools/reconstruct_selftest.py` — simulates variable-speed, laterally skewed, and reverse-direction swipes across the VFS491's 2-band (`200 + 64` px, `8.0`-row die gap) silicon geometry and verifies cross-swipe matching through stock `libfprint`'s NBIS `mindtct` + `bozorth3` matcher (**scores 140/40 and 162/40** on same finger across 2× speed/skew changes; **7/40** on impostor).

Read-only USB hardware probes (no patches uploaded unless requested):

```bash
make run                  # vfs491_probe: USB descriptors + GET_VERSION (0x01)
make run-session          # vfs491_session: GET_VERSION + GET_START_INFO (0x19) + 0x11 gate check
```

---

## Technical Summary & Repository Layout

Why this had to be built from scratch: upstream `libfprint` has no driver for `138a:003d` (MR 626 covers newer `138a:009x` / `06cb:*` sensors with a different protocol), `python-validity` does not support Falcon ROM `4.60`, and earlier community forks wrapped HP's legacy SLED 11 `vcsFPService` daemon.

Key reverse-engineering findings documented in [`docs/`](docs/):
- **RAM patch gate & mutual-auth SSLv3 ([`docs/ssl-notes.md`](docs/ssl-notes.md)):** Command `0x11` returns `0x0426` until two RAM patches (`0x06`) are uploaded. The VFS491 requires a mutually authenticated SSLv3 client flight (`Certificate` carrying flash DataID `0x0c` + `ClientKeyExchange` encrypted to DataID `0x0a` + raw PKCS#1 `CertificateVerify` signed with GSKGlobal-decrypted DataID `0x0d`), solving the `0x2f` alert that blocked earlier VFS495 work.
- **2-band silicon geometry ([`tools/vfs491_reconstruct.h`](tools/vfs491_reconstruct.h)):** Each 272-byte DLI frame carries **200 primary pixels (`cols 0..199`)** at 508 DPI plus **64 navigation pixels (`cols 200..263`)** centered on primary columns `68..131` and offset vertically by **8.0 rows** on the `VFS4xx_12A` die (`flex_id = 0x13`). Cross-correlating the two bands measures true physical `(dx, dy)` displacement regardless of finger speed, and inverting capacitive ridge polarity (`ridges dark`) produces standard NBIS prints.

```text
setup-open.sh                  Option A installer: 100% open runtime driver + 2-band reconstructor
proprietary/
  setup.sh                     Option B installer: gate-patched vendor tool + zero-gdb C shim
  vfs491_shim.c                LD_PRELOAD C controller (warm session, 0x17 armed hook, 0x04 abort)
  bridge.py                    D-Bus finger-needed listener -> virtual_image socket (supports Option A & B)
  pam_vfs491.c                 PAM module accepting password OR fingerprint simultaneously
  pam_selftest.py              hardware-free PTY + Polkit + D-Bus test suite for pam_vfs491.so
  enable-auth.sh               cross-distro PAM configurator (password OR fingerprint)
  vfs491-recover               USB re-enumeration & autosuspend recovery by VID:PID (138a:003d)
  60-vfs491.rules              udev rule keeping 138a:003d out of USB autosuspend
  selftest.py                  hardware-free test suite for socket delivery & C shim
tools/
  vfs491_ssl.c                 open SSLv3 client + concurrent EP81/EP82 capture & AES-CBC decrypt
  vfs491_reconstruct.{c,h}     open DLI scanline decoder + 2-band (dx, dy) motion reconstructor
  vfs491_reconstruct_cli.c     standalone reconstructor CLI & synthetic swipe simulator
  reconstruct_selftest.py      end-to-end offline NBIS Bozorth3 verification test
  vfs491_probe.c               read-only GET_VERSION USB probe
  vfs491_session.c             pre-SSL command & 0x11 gate probe
  rpm_unpack.py                pure-Python stdlib RPM unpacker (containerless LZMA1)
  hp_extract.py                static Falcon patch-table extractor
capture/
  usblog.c / hp_init_capture.sh / extract_hp_artifacts.py   one-time init trace & key extractor
  usbmon_capture.sh / usbmon_parse.py / selftest.py         usbmon capture & parser tools
docs/
  protocol.md                  VCSFW command framing, endpoints, and safety notes
  ssl-notes.md                 SSLv3 handshake, storage-slot map, and capture state machine
  hp-artifacts.md              reference package inventory & hashes
  capture.md                   USB capture guide
driver/vfs491.c, build-libfprint.sh, libfprint-1.94.100-vfs491.patch
                               legacy experimental in-tree libfprint driver patch (superseded by
                               the distro-safe FP_VIRTUAL_IMAGE bridge architecture above)
cleanup-proprietary.sh         complete uninstaller for services, udev rules, and PAM wiring
```

---

## Safety Rules

- **Never send permanent flash/OTP/ownership commands:** `provision`, `write_otp`, `spiflashwrite`, `setowner`, `resetowner`, `makeprod`, `serialize`, `set_prod_opts`. Everything used here writes only to volatile sensor RAM (cleared on power-off).
- **Never commit vendor blobs, captures, or fingerprint images:** RAM patches, flash keys, `ssl_app.bin`, USB logs, and `.pgm`/`.raw` scans stay local and gitignored.

---

## License

Dual-licensed for compatibility — see [`LICENSE`](LICENSE):

- **MIT** — all tools, open reconstructor and SSL client, C shim, bridge, setup/PAM scripts, and documentation (everything outside `driver/` and the `libfprint` patch). Portions are adapted from [`saifulmd0/vfs495-linux`](https://github.com/saifulmd0/vfs495-linux) and [`mbtech-nl/nixos-validity-VFS491`](https://github.com/mbtech-nl/nixos-validity-VFS491) under MIT.
- **LGPL-2.1-or-later** — `driver/vfs491.c`, `driver/vfs491_descramble.inc`, and `libfprint-1.94.100-vfs491.patch`.

HP's Validity software (`sp84530`) is proprietary, is **not** distributed in this repository, and is covered by neither license.
