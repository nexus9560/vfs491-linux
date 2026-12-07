#!/usr/bin/env bash
# Wire the VFS491 fingerprint reader into authentication so login and admin
# prompts accept EITHER a password OR a fingerprint swipe at the same time.
#
#   ./enable-auth.sh              # enable password-OR-fingerprint for sudo/polkit/login/lock
#   ./enable-auth.sh --status     # show what is currently wired
#   ./enable-auth.sh --undo       # remove the fingerprint wiring and restore backups
#   ./enable-auth.sh --reenumerate  # USB re-enumerate a wedged sensor
#
# How simultaneous password-OR-fingerprint works:
#   * Builds and installs `pam_vfs491.so` (from proprietary/pam_vfs491.c), which
#     arms fprintd *at the exact same time* the password prompt or Polkit GUI
#     dialog opens:
#       - In terminal prompts (`sudo`, `su`, `login`): type your password + Enter
#         OR swipe your finger immediately without pressing Enter first.
#       - In GUI admin dialogs (`polkit-1` / KDE / GNOME): type your password and
#         click OK, OR swipe your finger to dismiss the dialog and authenticate.
#       - On KDE/GNOME lock screens (`kde` + `kde-fingerprint`, `gdm-*`): uses
#         the desktop's native parallel password + fingerprint stacks.
#       - On display managers (`plasmalogin`, `sddm`): type your password + Enter
#         for instant login, or press Enter on an empty field to swipe.
#   * If C build headers (`pam` / `dbus-1`) are absent, falls back cleanly to
#     sequential `pam_unix.so` -> `pam_fprintd.so`.
#
# Works across distributions:
#   * Fedora/RHEL: uses `authselect` templates (never edits generated symlinks).
#   * Debian/Arch/everything else: edits regular PAM service files directly,
#     keeping a .vfs491-bak copy of each file it touches.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=proprietary/vfs491-lib.sh
. "$REPO/proprietary/vfs491-lib.sh"

PAMDIR=/etc/pam.d
MARK="# vfs491-fingerprint"
EITHER_LINE="auth        sufficient    pam_vfs491.so"
FP_LINE="auth        sufficient    pam_fprintd.so"

# PAM service files wired on non-authselect distros:
SERVICES="sudo su login polkit-1 kde kde-fingerprint gdm-fingerprint gdm-password sddm lightdm lxdm greetd ly kscreensaver kcheckpass"

pam_either_module() {
  local secdir
  secdir="$(vfs_pam_secdir)" || return 1
  printf '%s\n' "$secdir/pam_vfs491.so"
}

# ---------------------------------------------------------------------------
# --status
# ---------------------------------------------------------------------------
if [ "${1:-}" = "--status" ]; then
  vfs_say "PAM modules"
  if mod="$(vfs_pam_module)" && [ -e "$mod" ]; then
    echo "  pam_fprintd.so : present ($mod)"
  else
    echo "  pam_fprintd.so : MISSING (install fprintd-pam / libpam-fprintd / fprintd)"
  fi
  if emod="$(pam_either_module)" && [ -e "$emod" ]; then
    echo "  pam_vfs491.so  : present ($emod) [simultaneous password OR fingerprint]"
  else
    echo "  pam_vfs491.so  : not installed (run ./proprietary/enable-auth.sh to build)"
  fi
  echo
  vfs_say "fprintd service"
  systemctl is-enabled fprintd >/dev/null 2>&1 && echo "  enabled" || echo "  not enabled"
  systemctl is-active  fprintd >/dev/null 2>&1 && echo "  running" || echo "  not running"
  echo
  vfs_say "wired PAM services"
  if command -v authselect >/dev/null 2>&1 && authselect current >/dev/null 2>&1; then
    echo "  authselect profile: $(authselect current 2>/dev/null | head -1)"
    grep -rlE 'pam_vfs491|pam_fprintd' /etc/authselect/ 2>/dev/null | sed 's/^/  /' || echo "  (feature not enabled)"
  fi
  found=0
  for s in $SERVICES; do
    f="$PAMDIR/$s"
    [ -f "$f" ] || continue
    if grep -qE 'pam_vfs491|pam_fprintd' "$f" 2>/dev/null; then
      echo "  $f"; found=1
    fi
  done
  [ "$found" = 1 ] || echo "  (no direct pam_vfs491/pam_fprintd in $PAMDIR)"
  echo
  vfs_say "auth mode"
  for f in "$PAMDIR/system-auth" "$PAMDIR/password-auth" "$PAMDIR/sudo" "$PAMDIR/polkit-1"; do
    [ -f "$f" ] || continue
    if grep -q 'pam_vfs491\.so' "$f" 2>/dev/null; then
      echo "  $f: simultaneous password OR fingerprint (pam_vfs491.so)"
    elif grep -q 'pam_fprintd\.so' "$f" 2>/dev/null; then
      fp="$(grep -n 'pam_fprintd\.so' "$f" 2>/dev/null | head -1 | cut -d: -f1)"
      unix_line="$(grep -n '^[[:space:]]*auth.*pam_unix\.so' "$f" 2>/dev/null | tail -1 | cut -d: -f1)"
      if [ -n "$unix_line" ] && [ "$fp" -gt "$unix_line" ]; then
        echo "  $f: sequential password -> fingerprint fallback (pam_fprintd.so)"
      else
        echo "  $f: fingerprint-first (pam_fprintd.so before pam_unix.so)"
      fi
    fi
  done
  exit 0
fi

# ---------------------------------------------------------------------------
# helper: is pam_fprintd present?
# ---------------------------------------------------------------------------
ensure_pam_module() {
  local mod
  if mod="$(vfs_pam_module)" && [ -e "$mod" ]; then
    return 0
  fi
  vfs_err "pam_fprintd.so not found in $(vfs_pam_secdir 2>/dev/null || echo 'any PAM dir')"
  cat >&2 <<'EOF'

Install the PAM module first:
  Fedora/RHEL   sudo dnf install fprintd-pam
  Debian/Ubuntu sudo apt install libpam-fprintd
  Arch          sudo pacman -S fprintd   (ships pam_fprintd.so)
  openSUSE      sudo zypper install fprintd-pam

Then re-run this script.
EOF
  exit 1
}

# ---------------------------------------------------------------------------
# helper: compile & install pam_vfs491.so (simultaneous password OR finger)
# ---------------------------------------------------------------------------
build_install_pam_either() {
  local secdir cc_bin tmp_so dst_so
  secdir="$(vfs_pam_secdir)" || return 1
  dst_so="$secdir/pam_vfs491.so"

  cc_bin=""
  for cand in "${CC:-}" cc gcc clang; do
    [ -n "$cand" ] || continue
    if command -v "$cand" >/dev/null 2>&1; then
      cc_bin="$cand"
      break
    fi
  done
  if [ -z "$cc_bin" ] || ! command -v pkg-config >/dev/null 2>&1; then
    vfs_warn "cc or pkg-config missing; cannot build pam_vfs491.so"
    return 1
  fi
  if ! pkg-config --exists dbus-1 2>/dev/null || [ ! -f /usr/include/security/pam_modules.h ]; then
    vfs_warn "pam-devel or dbus-devel headers missing; cannot build pam_vfs491.so"
    vfs_warn "  For simultaneous password-OR-fingerprint prompts, install:"
    vfs_warn "    Fedora/RHEL    sudo dnf install gcc pkgconf-pkg-config pam-devel dbus-devel"
    vfs_warn "    Debian/Ubuntu  sudo apt install gcc pkg-config libpam0g-dev libdbus-1-dev"
    vfs_warn "    Arch           sudo pacman -S gcc pkgconf pam dbus"
    vfs_warn "    openSUSE       sudo zypper install gcc pkg-config pam-devel dbus-1-devel"
    return 1
  fi

  tmp_so="$(mktemp "${TMPDIR:-/tmp}/pam_vfs491.XXXXXX.so")"
  # shellcheck disable=SC2046
  if ! "$cc_bin" -O2 -Wall -Wextra -shared -fPIC \
         $(pkg-config --cflags dbus-1) \
         -o "$tmp_so" "$REPO/proprietary/pam_vfs491.c" \
         $(pkg-config --libs dbus-1) -lpam -lpthread; then
    rm -f "$tmp_so"
    vfs_warn "compiling pam_vfs491.so failed; falling back to pam_fprintd.so"
    return 1
  fi

  vfs_say "installing $dst_so (simultaneous password-OR-fingerprint PAM module)"
  vfs_sudo install -m 0755 "$tmp_so" "$dst_so"
  rm -f "$tmp_so"
  if command -v restorecon >/dev/null 2>&1; then
    vfs_sudo restorecon "$dst_so" 2>/dev/null || true
  fi
  return 0
}

# ---------------------------------------------------------------------------
# helpers: rewrite authselect templates & generic PAM files
# ---------------------------------------------------------------------------
wire_authselect_system_auth() {
  local tmpl="$1" have_either="$2"
  [ -f "$tmpl" ] || return 0
  vfs_sudo python3 - "$tmpl" "$have_either" <<'PY'
import re, sys

path, have_either = sys.argv[1], (sys.argv[2] == "yes")
with open(path, "r", encoding="utf-8") as fh:
    src = fh.read().splitlines()

fp_re = re.compile(r'(^|\s)(pam_fprintd|pam_vfs491)\.so(\s|$)')
auth_re = re.compile(r'^\s*auth\b')
unix_re = re.compile(r'(^|\s)pam_unix\.so(\s|$)')

rest = [ln for ln in src if not fp_re.search(ln)]

if have_either:
    # Simultaneous password OR fingerprint: place pam_vfs491.so right BEFORE
    # pam_unix.so (so a fingerprint swipe short-circuits immediately, while a
    # typed password sets PAM_AUTHTOK and hands straight off to pam_unix.so
    # without a 30 s hang on mistyped passwords).
    line = 'auth        sufficient                                   pam_vfs491.so                                          {include if "with-fingerprint"}'
    insert_at = next((i for i, ln in enumerate(rest)
                      if auth_re.match(ln) and unix_re.search(ln)), None)
else:
    line = 'auth        sufficient                                   pam_fprintd.so                                         {include if "with-fingerprint"}'
    insert_at = None
    for i, ln in enumerate(rest):
        if auth_re.match(ln) and unix_re.search(ln):
            insert_at = i + 1

if insert_at is None:
    insert_at = 0

out = rest[:insert_at] + [line] + rest[insert_at:]
data = "\n".join(out) + "\n"
if data != "\n".join(src) + "\n":
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(data)
PY
}

wire_authselect_password_auth() {
  local tmpl="$1"
  [ -f "$tmpl" ] || return 0
  # Display managers (plasmalogin, sddm) use password-auth and collect the form
  # before invoking PAM: type password + Enter -> pam_unix succeeds at once;
  # press Enter with blank password -> pam_fprintd arms the sensor. Skip kde
  # (kscreenlocker already spawns kde-fingerprint in parallel) and sshd.
  vfs_sudo python3 - "$tmpl" <<'PY'
import re, sys

path = sys.argv[1]
with open(path, "r", encoding="utf-8") as fh:
    src = fh.read().splitlines()

drop_re = re.compile(r'(pam_fprintd\.so|pam_vfs491\.so|service in kde:gdm-password:sshd)')
auth_re = re.compile(r'^\s*auth\b')
unix_re = re.compile(r'(^|\s)pam_unix\.so(\s|$)')

rest = [ln for ln in src if not drop_re.search(ln)]
insert_at = None
for i, ln in enumerate(rest):
    if auth_re.match(ln) and unix_re.search(ln):
        insert_at = i + 1
if insert_at is None:
    sys.exit(0)

add = [
    'auth        [success=1 default=ignore]                   pam_succeed_if.so service in kde:gdm-password:sshd quiet {include if "with-fingerprint"}',
    'auth        sufficient                                   pam_fprintd.so                                         {include if "with-fingerprint"}',
]
out = rest[:insert_at] + add + rest[insert_at:]
data = "\n".join(out) + "\n"
if data != "\n".join(src) + "\n":
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(data)
PY
}

wire_generic_pam_file() {
  local f="$1" service="$2" have_either="$3"
  [ -f "$f" ] || return 0
  vfs_sudo python3 - "$f" "$service" "$have_either" "$EITHER_LINE" "$FP_LINE" "$MARK" <<'PY'
import re, sys

path, svc, have_either_s, either_line, fp_line, mark = sys.argv[1:7]
have_either = (have_either_s == "yes")

with open(path, "r", encoding="utf-8") as fh:
    src = fh.read().splitlines()

our_re = re.compile(r'(pam_vfs491\.so|' + re.escape(mark) + r')')
fprintd_re = re.compile(r'(^|\s)pam_fprintd\.so(\s|$)')
auth_re = re.compile(r'^\s*auth\b')
unix_re = re.compile(r'(^|\s)pam_unix\.so(\s|$)')

# Leave dedicated *-fingerprint stacks untouched if they already invoke pam_fprintd.
if svc in ("kde-fingerprint", "gdm-fingerprint") and any(fprintd_re.search(l) for l in src):
    sys.exit(0)
# Never add fingerprint inside `kde` or `gdm-password` when a companion
# *-fingerprint stack exists (those desktops run both stacks concurrently).
if svc in ("kde", "gdm-password"):
    sys.exit(0)

rest = [ln for ln in src if not our_re.search(ln)]

if have_either and svc in ("sudo", "su", "login", "polkit-1", "kscreensaver", "kcheckpass"):
    # Place pam_vfs491.so before pam_unix.so (or before the first auth/include
    # rule so PAM_AUTHTOK flows into included common-auth/system-auth).
    line = f"{either_line}    {mark}"
    insert_at = next((i for i, ln in enumerate(rest)
                      if auth_re.match(ln) and unix_re.search(ln)), None)
    if insert_at is None:
        insert_at = next((i for i, ln in enumerate(rest) if auth_re.match(ln)), 0)
else:
    if any(fprintd_re.search(l) for l in rest):
        sys.exit(0)
    line = f"{fp_line}    {mark}"
    insert_at = None
    for i, ln in enumerate(rest):
        if auth_re.match(ln) and unix_re.search(ln):
            insert_at = i + 1
    if insert_at is None:
        for i, ln in enumerate(rest):
            if auth_re.match(ln):
                insert_at = i + 1
    if insert_at is None:
        insert_at = 0

out = rest[:insert_at] + [line] + rest[insert_at:]
data = "\n".join(out) + "\n"
if data != "\n".join(src) + "\n":
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(data)
PY
}

# ---------------------------------------------------------------------------
# --undo
# ---------------------------------------------------------------------------
if [ "${1:-}" = "--undo" ]; then
  if command -v authselect >/dev/null 2>&1 && authselect current >/dev/null 2>&1; then
    profile="$(authselect current 2>/dev/null | awk -F': ' '/Profile ID/{print $2}')"
    if [ -f /etc/authselect/.vfs491-prev-profile ]; then
      prev="$(cat /etc/authselect/.vfs491-prev-profile)"
      vfs_say "restoring previous authselect profile ($prev)"
      # shellcheck disable=SC2086
      vfs_sudo authselect select $prev --force || true
      vfs_sudo rm -f /etc/authselect/.vfs491-prev-profile
    else
      for tf in system-auth password-auth; do
        bak="/etc/authselect/.vfs491-bak-${tf}"
        tmpl="/etc/authselect/$profile/$tf"
        if [ -f "$bak" ] && [ -f "$tmpl" ]; then
          vfs_sudo cp "$bak" "$tmpl"
          vfs_sudo rm -f "$bak"
          echo "  restored $tmpl"
        fi
      done
      vfs_say "disabling the authselect with-fingerprint feature"
      vfs_sudo authselect disable-feature with-fingerprint || true
      vfs_sudo authselect apply-changes || true
    fi
  fi

  vfs_say "restoring PAM files from backups"
  for s in $SERVICES; do
    f="$PAMDIR/$s"
    if [ -f "$f.vfs491-bak" ]; then
      vfs_sudo cp -L --remove-destination "$f.vfs491-bak" "$f"
      vfs_sudo rm -f "$f.vfs491-bak"
      echo "  restored $f"
    elif grep -q "$MARK" "$f" 2>/dev/null; then
      vfs_say "removing our line from $f (no backup found)"
      vfs_sudo sed -i "/$MARK/d" "$f"
    fi
  done

  if emod="$(pam_either_module 2>/dev/null)" && [ -f "$emod" ]; then
    vfs_say "removing $emod"
    vfs_sudo rm -f "$emod"
  fi

  if vfs_have_systemd; then
    for g in gdm sddm lightdm plasmalogin lxdm greetd ly xdm; do
      if [ -f "/etc/systemd/system/${g}.service.d/vfs491.conf" ]; then
        vfs_say "removing ${g} ordering drop-in"
        vfs_sudo rm -f "/etc/systemd/system/${g}.service.d/vfs491.conf"
        vfs_sudo rmdir --ignore-fail-on-non-empty "/etc/systemd/system/${g}.service.d" 2>/dev/null || true
      fi
    done
    vfs_sudo systemctl daemon-reload 2>/dev/null || true
  fi

  if [ -f "$PAMDIR/.polkit-1.vfs491-created" ]; then
    vfs_say "removing $PAMDIR/polkit-1 (this script created it)"
    vfs_sudo rm -f "$PAMDIR/polkit-1" "$PAMDIR/.polkit-1.vfs491-created"
  fi
  vfs_say "done"
  exit 0
fi

# ---------------------------------------------------------------------------
# --reenumerate : clear a wedged sensor without a reboot
# ---------------------------------------------------------------------------
if [ "${1:-}" = "--reenumerate" ]; then
  vfs_reenumerate
  exit 0
fi

case "${1:-}" in
  ""|--status|--undo|--reenumerate) : ;;
  -h|--help)
    cat <<EOF
usage: enable-auth.sh [--status | --undo | --reenumerate]

  (no flag)       wire simultaneous password-OR-fingerprint into PAM
  --status        show the PAM modules, fprintd and wiring state
  --undo          reverse the wiring and restore PAM backups
  --reenumerate   USB re-enumerate the sensor (recover a wedged reader)

README: ../README.md
EOF
    exit 0 ;;
  *) vfs_die "unknown option: $1 (try --help)" ;;
esac

# ---------------------------------------------------------------------------
# enable
# ---------------------------------------------------------------------------
vfs_say "checking the PAM module"
ensure_pam_module

HAVE_EITHER=no
if build_install_pam_either; then
  HAVE_EITHER=yes
fi

vfs_say "checking the fprintd service"
if ! systemctl is-enabled fprintd >/dev/null 2>&1; then
  vfs_warn "fprintd is not enabled; enabling it"
  vfs_sudo systemctl enable --now fprintd || true
fi

# --- Fedora/RHEL path: authselect is tracked and reversible -------------------
use_authselect=no
if command -v authselect >/dev/null 2>&1 && authselect current >/dev/null 2>&1; then
  profile="$(authselect current 2>/dev/null | awk -F': ' '/Profile ID/{print $2}')"
  if authselect list-features "$profile" 2>/dev/null | grep -q with-fingerprint; then
    # If the active profile is a read-only vendor profile (no /etc/authselect/$profile),
    # clone it into custom/vfs491 so we can wire pam_vfs491.so + password-auth cleanly.
    if [ ! -d "/etc/authselect/$profile" ]; then
      feats="$(authselect current 2>/dev/null | awk '/^- /{print $2}' | tr '\n' ' ')"
      vfs_say "cloning vendor profile '$profile' -> custom/vfs491 so templates can be customized"
      printf '%s %s\n' "$profile" "$feats" | vfs_sudo tee /etc/authselect/.vfs491-prev-profile >/dev/null
      vfs_sudo authselect create-profile vfs491 --base-on "$profile" --symlink-meta --symlink-nsswitch --symlink-dconf 2>/dev/null || \
        vfs_sudo authselect create-profile vfs491 --base-on "$profile"
      # shellcheck disable=SC2086
      vfs_sudo authselect select custom/vfs491 $feats with-fingerprint --force
      profile="custom/vfs491"
    elif ! authselect is-feature-enabled with-fingerprint >/dev/null 2>&1; then
      vfs_say "authselect detected: enabling with-fingerprint"
      vfs_sudo authselect enable-feature with-fingerprint
    else
      vfs_say "authselect detected: with-fingerprint already enabled"
    fi

    for tf in system-auth password-auth; do
      tmpl="/etc/authselect/$profile/$tf"
      bak="/etc/authselect/.vfs491-bak-${tf}"
      if [ -f "$tmpl" ] && [ ! -f "$bak" ]; then
        vfs_sudo cp "$tmpl" "$bak"
      fi
    done

    if [ -f "/etc/authselect/$profile/system-auth" ]; then
      vfs_say "wiring simultaneous password-OR-fingerprint in /etc/authselect/$profile/system-auth"
      wire_authselect_system_auth "/etc/authselect/$profile/system-auth" "$HAVE_EITHER"
    fi
    if [ -f "/etc/authselect/$profile/password-auth" ]; then
      vfs_say "wiring greeter fingerprint support in /etc/authselect/$profile/password-auth"
      wire_authselect_password_auth "/etc/authselect/$profile/password-auth"
    fi

    vfs_sudo authselect apply-changes
    use_authselect=yes
  else
    vfs_warn "profile '$profile' has no 'with-fingerprint' feature; using direct PAM edits"
  fi
fi

# --- generic path: edit PAM service files directly ---------------------------
if [ "$use_authselect" = no ]; then
  vfs_say "wiring PAM service files directly (backups kept as *.vfs491-bak)"

  if [ ! -f "$PAMDIR/polkit-1" ] && [ ! -f "/usr/lib/pam.d/polkit-1" ]; then
    vfs_say "creating $PAMDIR/polkit-1 (was absent)"
    vfs_sudo install -m 0644 /dev/stdin "$PAMDIR/polkit-1" <<'POLKIT'
#%PAM-1.0
auth       include      system-auth
account    include      system-auth
password   include      system-auth
session    include      system-auth
POLKIT
    vfs_sudo install -m 0644 /dev/null "$PAMDIR/.polkit-1.vfs491-created"
  fi

  touched=0
  for s in $SERVICES; do
    f="$PAMDIR/$s"
    [ -f "$f" ] || continue
    if [ -L "$f" ]; then
      real="$(vfs_sudo readlink -f "$f" 2>/dev/null || true)"
      vfs_warn "$f is a symlink${real:+ -> $real}; not editing through it"
      continue
    fi
    [ -f "$f.vfs491-bak" ] || vfs_sudo cp "$f" "$f.vfs491-bak"
    before="$(vfs_sudo sha256sum "$f" 2>/dev/null | awk '{print $1}')"
    wire_generic_pam_file "$f" "$s" "$HAVE_EITHER"
    after="$(vfs_sudo sha256sum "$f" 2>/dev/null | awk '{print $1}')"
    if [ "$before" = "$after" ]; then
      echo "  unchanged: $f"
    else
      echo "  wired: $f"
      touched=$((touched + 1))
    fi
  done
  [ "$touched" -gt 0 ] && vfs_say "wired $touched PAM service file(s)"
fi

# --- cold-boot ordering: make the greeter wait for the bridge ----------------
if vfs_have_systemd; then
  if greeter="$(vfs_greeter_unit)"; then
    vfs_say "ordering ${greeter} after vfs491-bridge"
    vfs_sudo install -d -m 0755 "/etc/systemd/system/${greeter}.d"
    vfs_sudo install -m 0644 /dev/stdin "/etc/systemd/system/${greeter}.d/vfs491.conf" <<'DROP'
[Unit]
After=vfs491-bridge.service
Wants=vfs491-bridge.service
DROP
    vfs_sudo systemctl daemon-reload
  fi
fi

greeter_name="(none detected)"
if vfs_have_systemd; then
  g="$(vfs_greeter_unit 2>/dev/null || true)"; [ -n "$g" ] && greeter_name="$g"
fi

cat <<EOF

Done. Prompts now accept EITHER your password OR your fingerprint:
  * sudo, su, login               type password + Enter, OR swipe immediately
  * Polkit GUI admin prompts      type password + OK, OR swipe to auto-approve
  * Lock screen                   type password, OR swipe immediately
  * Display manager (${greeter_name})  type password + Enter, or Enter on blank to swipe

Test:
  sudo -k && sudo true            # try typing password, then run again and swipe!
  pkexec true                     # GUI admin prompt: try swiping while it is open!

Undo:
  ./proprietary/enable-auth.sh --undo
EOF
