#!/usr/bin/env python3
"""Offline self-test for proprietary/pam_vfs491.c (simultaneous password OR
fingerprint PAM module).

No hardware, no root, no system D-Bus, and no /etc/pam.d edits required.

Spins up an isolated private dbus-daemon + mock net.reactivated.Fprint service
and exercises pam_sm_authenticate() across:
  1. Interactive PTY/TTY (`sudo`): fingerprint swipe wins mid-typing -> PAM_SUCCESS
  2. Interactive PTY/TTY (`sudo`): password + Enter wins -> PAM_IGNORE + PAM_AUTHTOK
  3. Polkit GUI helper (`polkit-1`, fgets on stdin): fingerprint swipe unblocks
     fgets(stdin) automatically -> PAM_SUCCESS
  4. Polkit GUI helper (`polkit-1`): GUI password entry -> PAM_IGNORE + PAM_AUTHTOK
  5. Polkit GUI helper (`polkit-1`): GUI Cancel (stdin EOF) -> PAM_CONV_ERR
  6. Guard skips (`kde` dual-stack lock screen, remote PAM_RHOST, unenrolled user)
"""

from __future__ import annotations

import os
import pty
import shutil
import subprocess
import sys
import tempfile
import termios
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PAM_C = os.path.join(HERE, "pam_vfs491.c")

HARNESS_C = r"""
#define _GNU_SOURCE
#include <dlfcn.h>
#include <security/pam_appl.h>
#include <security/pam_modules.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Minimal mock libpam item table so we can invoke pam_sm_authenticate() in an
 * unprivileged process without touching /etc/pam.d. */
struct fake_pamh {
    const char *service;
    const char *user;
    const char *rhost;
    char *authtok;
    struct pam_conv conv;
};

int pam_get_item(const pam_handle_t *pamh, int item_type, const void **item)
{
    const struct fake_pamh *h = (const struct fake_pamh *)pamh;
    if (item_type == PAM_SERVICE) { *item = h->service; return PAM_SUCCESS; }
    if (item_type == PAM_RHOST)   { *item = h->rhost;   return PAM_SUCCESS; }
    if (item_type == PAM_AUTHTOK) { *item = h->authtok; return PAM_SUCCESS; }
    if (item_type == PAM_CONV)    { *item = &h->conv;   return PAM_SUCCESS; }
    *item = NULL;
    return PAM_SUCCESS;
}

int pam_set_item(pam_handle_t *pamh, int item_type, const void *item)
{
    struct fake_pamh *h = (struct fake_pamh *)pamh;
    if (item_type == PAM_AUTHTOK) {
        free(h->authtok);
        h->authtok = item ? strdup((const char *)item) : NULL;
        return PAM_SUCCESS;
    }
    return PAM_SUCCESS;
}

int pam_get_user(pam_handle_t *pamh, const char **user, const char *prompt)
{
    (void)prompt;
    const struct fake_pamh *h = (const struct fake_pamh *)pamh;
    *user = h->user;
    return PAM_SUCCESS;
}

/* Exact replica of polkit-agent-helper-1's conversation_function():
 * prints PAM_TEXT_INFO / PAM_PROMPT_ECHO_OFF to stdout, reads fgets(stdin). */
static int polkit_like_conv(int num_msg, const struct pam_message **msg,
                            struct pam_response **resp, void *appdata_ptr)
{
    (void)appdata_ptr;
    struct pam_response *reply = calloc((size_t)num_msg, sizeof(*reply));
    if (!reply)
        return PAM_BUF_ERR;

    for (int i = 0; i < num_msg; i++) {
        if (msg[i]->msg_style == PAM_TEXT_INFO) {
            fprintf(stdout, "INFO:%s\n", msg[i]->msg);
            fflush(stdout);
        } else if (msg[i]->msg_style == PAM_PROMPT_ECHO_OFF ||
                   msg[i]->msg_style == PAM_PROMPT_ECHO_ON) {
            fprintf(stdout, "PROMPT:%s\n", msg[i]->msg);
            fflush(stdout);
            char buf[512];
            if (!fgets(buf, sizeof(buf), stdin)) {
                for (int j = 0; j < i; j++)
                    free(reply[j].resp);
                free(reply);
                return PAM_CONV_ERR;
            }
            size_t l = strlen(buf);
            if (l > 0 && buf[l - 1] == '\n')
                buf[l - 1] = '\0';
            reply[i].resp = strdup(buf);
        }
    }
    *resp = reply;
    return PAM_SUCCESS;
}

typedef int (*fn_auth_t)(pam_handle_t *, int, int, const char **);

int main(int argc, char **argv)
{
    if (argc < 4)
        return 99;
    const char *so_path = argv[1];
    const char *service = argv[2];
    const char *user    = argv[3];
    const char *rhost   = (argc >= 5 && argv[4][0]) ? argv[4] : NULL;

    void *dl = dlopen(so_path, RTLD_NOW);
    if (!dl) {
        fprintf(stderr, "dlopen: %s\n", dlerror());
        return 98;
    }
    fn_auth_t fn = (fn_auth_t)dlsym(dl, "pam_sm_authenticate");
    if (!fn) {
        fprintf(stderr, "dlsym: %s\n", dlerror());
        return 97;
    }

    struct fake_pamh h;
    memset(&h, 0, sizeof(h));
    h.service = service;
    h.user = user;
    h.rhost = rhost;
    h.conv.conv = polkit_like_conv;

    const char *mod_argv[1] = { "timeout=10" };
    int rc = fn((pam_handle_t *)&h, 0, 1, mod_argv);
    fprintf(stdout, "RESULT rc=%d authtok=%s\n",
            rc, h.authtok ? h.authtok : "<null>");
    fflush(stdout);
    free(h.authtok);
    dlclose(dl);
    return 0;
}
"""


def main() -> int:
    cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    dbus_daemon = shutil.which("dbus-daemon")
    pkg_cfg = shutil.which("pkg-config")
    if not (cc and dbus_daemon and pkg_cfg):
        print("SKIP pam_selftest (missing cc, dbus-daemon, or pkg-config)")
        return 0

    # Check pam + dbus headers and python3-dbus + gi
    if subprocess.run([pkg_cfg, "--exists", "dbus-1"]).returncode != 0:
        print("SKIP pam_selftest (dbus-1 headers not installed)")
        return 0
    if not os.path.isfile("/usr/include/security/pam_modules.h"):
        print("SKIP pam_selftest (pam_modules.h not installed)")
        return 0
    try:
        import dbus
        import dbus.mainloop.glib
        import dbus.service
        from gi.repository import GLib
    except ImportError:
        print("SKIP pam_selftest (python3-dbus / gi not installed)")
        return 0

    failures: list[str] = []

    def check(name: str, ok: bool, detail: str = "") -> None:
        print("%-4s %s%s" % ("PASS" if ok else "FAIL", name,
                             "" if ok else "  <- " + str(detail)))
        if not ok:
            failures.append(name)

    tmp = tempfile.mkdtemp(prefix="vfs491-pam-test-")
    bus_proc = None
    loop = None
    try:
        dbus_cflags = subprocess.check_output([pkg_cfg, "--cflags", "dbus-1"],
                                              text=True).split()
        dbus_libs = subprocess.check_output([pkg_cfg, "--libs", "dbus-1"],
                                            text=True).split()

        pam_so = os.path.join(tmp, "pam_vfs491.so")
        r_so = subprocess.run(
            [cc, "-O2", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC",
             "-DVFS491_SELFTEST_BUILD", *dbus_cflags,
             "-o", pam_so, PAM_C, *dbus_libs, "-lpthread"],
            capture_output=True, text=True,
        )
        check("pam_vfs491.c compiles cleanly (-Werror)", r_so.returncode == 0,
              r_so.stderr)
        if r_so.returncode != 0:
            return 1

        harness_c = os.path.join(tmp, "harness.c")
        harness_bin = os.path.join(tmp, "harness")
        with open(harness_c, "w", encoding="utf-8") as fh:
            fh.write(HARNESS_C)
        r_hb = subprocess.run(
            [cc, "-O2", "-Wall", "-Wextra", "-Werror", "-rdynamic",
             "-o", harness_bin, harness_c, "-ldl"],
            capture_output=True, text=True,
        )
        check("PAM test harness compiles cleanly", r_hb.returncode == 0,
              r_hb.stderr)

        # Start isolated private dbus-daemon
        bus_sock = os.path.join(tmp, "bus.sock")
        bus_addr = f"unix:path={bus_sock}"
        bus_conf = os.path.join(tmp, "bus.conf")
        with open(bus_conf, "w", encoding="utf-8") as fh:
            fh.write(f"""<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>session</type>
  <listen>{bus_addr}</listen>
  <policy context="default">
    <allow send_destination="*" eavesdrop="true"/>
    <allow eavesdrop="true"/>
    <allow own="*"/>
  </policy>
</busconfig>
""")
        bus_proc = subprocess.Popen([dbus_daemon, "--config-file=" + bus_conf,
                                     "--nofork", "--nopidfile"],
                                    stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL)
        for _ in range(50):
            if os.path.exists(bus_sock):
                break
            time.sleep(0.02)

        # Register mock net.reactivated.Fprint service
        dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
        bus = dbus.bus.BusConnection(bus_addr)
        bus_name = dbus.service.BusName("net.reactivated.Fprint", bus)

        events = {"claimed": 0, "released": 0, "starts": 0, "stops": 0}
        verify_ready = threading.Event()

        class MockManager(dbus.service.Object):
            @dbus.service.method("net.reactivated.Fprint.Manager",
                                 in_signature="", out_signature="o")
            def GetDefaultDevice(self):
                return dbus.ObjectPath("/net/reactivated/Fprint/Device/0")

        class MockDevice(dbus.service.Object):
            @dbus.service.method("net.reactivated.Fprint.Device",
                                 in_signature="s", out_signature="as")
            def ListEnrolledFingers(self, user):
                if user == "enrolled_user":
                    return ["right-index-finger"]
                return []

            @dbus.service.method("net.reactivated.Fprint.Device",
                                 in_signature="s", out_signature="")
            def Claim(self, user):
                events["claimed"] += 1

            @dbus.service.method("net.reactivated.Fprint.Device",
                                 in_signature="", out_signature="")
            def Release(self):
                events["released"] += 1

            @dbus.service.method("net.reactivated.Fprint.Device",
                                 in_signature="s", out_signature="")
            def VerifyStart(self, finger):
                events["starts"] += 1
                verify_ready.set()

            @dbus.service.method("net.reactivated.Fprint.Device",
                                 in_signature="", out_signature="")
            def VerifyStop(self):
                events["stops"] += 1

            @dbus.service.signal("net.reactivated.Fprint.Device",
                                 signature="sb")
            def VerifyStatus(self, result, done):
                pass

        _mgr = MockManager(bus, "/net/reactivated/Fprint/Manager")
        dev = MockDevice(bus, "/net/reactivated/Fprint/Device/0")
        _keep = (bus_name, _mgr)

        loop = GLib.MainLoop()
        th_glib = threading.Thread(target=loop.run, daemon=True)
        th_glib.start()

        def emit_swipe(result: str, done: bool = True) -> None:
            GLib.idle_add(lambda: (dev.VerifyStatus(result, done), False)[1])

        base_env = {**os.environ, "VFS491_TEST_BUS_ADDR": bus_addr}

        # --- Test 1: TTY sudo -- fingerprint swipe wins mid-typing -----------
        verify_ready.clear()
        m_fd, s_fd = pty.openpty()
        s_path = os.ttyname(s_fd)
        orig_echo = bool(termios.tcgetattr(s_fd)[3] & termios.ECHO)
        p1 = subprocess.Popen(
            [harness_bin, pam_so, "sudo", "enrolled_user"],
            env={**base_env, "VFS491_TEST_TTY_PATH": s_path},
            stdin=s_fd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True,
        )
        verify_ready.wait(timeout=3.0)
        time.sleep(0.05)
        os.write(m_fd, b"par")  # user typed 3 chars, then decided to swipe!
        time.sleep(0.05)
        emit_swipe("verify-match", True)
        out1, err1 = p1.communicate(timeout=4.0)
        after_echo1 = bool(termios.tcgetattr(s_fd)[3] & termios.ECHO)
        os.close(m_fd)
        os.close(s_fd)
        check("TTY sudo: fingerprint swipe wins -> PAM_SUCCESS (0)",
              "RESULT rc=0 authtok=<null>" in out1, out1 + err1)
        check("TTY sudo: terminal ECHO restored after fingerprint match",
              after_echo1 == orig_echo)

        # --- Test 2: TTY sudo -- password + Enter wins -----------------------
        verify_ready.clear()
        stops_before = events["stops"]
        m_fd, s_fd = pty.openpty()
        s_path = os.ttyname(s_fd)
        p2 = subprocess.Popen(
            [harness_bin, pam_so, "sudo", "enrolled_user"],
            env={**base_env, "VFS491_TEST_TTY_PATH": s_path},
            stdin=s_fd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True,
        )
        verify_ready.wait(timeout=3.0)
        time.sleep(0.05)
        os.write(m_fd, b"wrongX\x7fs3cr3t!\n")  # includes Ctrl+U/Backspace test: wait, \x7f deletes 'X' -> wrong + s3cr3t!
        out2, err2 = p2.communicate(timeout=4.0)
        after_echo2 = bool(termios.tcgetattr(s_fd)[3] & termios.ECHO)
        os.close(m_fd)
        os.close(s_fd)
        # PAM_IGNORE == 25 on Linux-PAM
        check("TTY sudo: password + Enter -> PAM_IGNORE + PAM_AUTHTOK set",
              "RESULT rc=25 authtok=wrongs3cr3t!" in out2, out2 + err2)
        check("TTY sudo: VerifyStop called cleanly when password entered",
              events["stops"] > stops_before)
        check("TTY sudo: terminal ECHO restored after password entry",
              after_echo2)

        # --- Test 3: Polkit GUI -- fingerprint swipe unblocks fgets(stdin) ---
        verify_ready.clear()
        p3 = subprocess.Popen(
            [harness_bin, pam_so, "polkit-1", "enrolled_user"],
            env=base_env,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True,
        )
        verify_ready.wait(timeout=3.0)
        # Wait until PROMPT:Password: is emitted (meaning fgets(stdin) is active
        # and p3.stdin MUST stay open just like polkit-kde keeps the pipe open!)
        prompt_line1 = p3.stdout.readline()
        prompt_line2 = p3.stdout.readline()
        emit_swipe("verify-match", True)
        p3.wait(timeout=4.0)
        out3_rest = p3.stdout.read()
        err3 = p3.stderr.read()
        p3.stdin.close()
        out3 = prompt_line1 + prompt_line2 + out3_rest
        check("Polkit GUI: sends INFO banner + PROMPT:Password:",
              "INFO:Swipe your fingerprint" in out3 and "PROMPT:Password: " in out3,
              out3)
        check("Polkit GUI: fingerprint swipe unblocks fgets -> PAM_SUCCESS (0)",
              "RESULT rc=0 authtok=<null>" in out3, out3 + err3)

        # --- Test 4: Polkit GUI -- user enters password in GUI dialog --------
        verify_ready.clear()
        p4 = subprocess.Popen(
            [harness_bin, pam_so, "polkit-1", "enrolled_user"],
            env=base_env,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True,
        )
        verify_ready.wait(timeout=3.0)
        _ = p4.stdout.readline()
        _ = p4.stdout.readline()
        out4, err4 = p4.communicate(input="gui-pass-42\n", timeout=4.0)
        check("Polkit GUI: GUI password -> PAM_IGNORE (25) + PAM_AUTHTOK",
              "RESULT rc=25 authtok=gui-pass-42" in out4, out4 + err4)

        # --- Test 5: Polkit GUI -- user clicks Cancel (EOF on stdin) ---------
        verify_ready.clear()
        p5 = subprocess.Popen(
            [harness_bin, pam_so, "polkit-1", "enrolled_user"],
            env=base_env,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True,
        )
        verify_ready.wait(timeout=3.0)
        _ = p5.stdout.readline()
        _ = p5.stdout.readline()
        p5.stdin.close()
        out5 = p5.stdout.read()
        p5.wait(timeout=4.0)
        # PAM_CONV_ERR == 19 on Linux-PAM
        check("Polkit GUI: Cancel (stdin EOF) -> PAM_CONV_ERR (19)",
              "RESULT rc=19 authtok=<null>" in out5, out5)

        # --- Test 6: Guard skips (kde lock screen, remote rhost, unenrolled) -
        claims_before = events["claimed"]
        for svc, usr, rhost in (("kde", "enrolled_user", ""),
                                ("polkit-1", "enrolled_user", "10.0.0.5"),
                                ("polkit-1", "no_finger_user", "")):
            rg = subprocess.run([harness_bin, pam_so, svc, usr, rhost],
                                env=base_env, input="", capture_output=True,
                                text=True, timeout=4.0)
            check(f"Guard skip ({svc}/{usr}/rhost={bool(rhost)}) -> PAM_IGNORE",
                  "RESULT rc=25 authtok=<null>" in rg.stdout, rg.stdout)
        check("Guard skips never claimed fprintd",
              events["claimed"] == claims_before)
        check("Every Claim() had a matching Release()",
              events["claimed"] == events["released"] and events["claimed"] == 5,
              str(events))

    finally:
        dev = None
        _mgr = None
        _keep = None
        del bus_name
        if loop is not None:
            loop.quit()
        try:
            bus.close()
        except Exception:
            pass
        if bus_proc is not None:
            bus_proc.terminate()
            try:
                bus_proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                bus_proc.kill()
        shutil.rmtree(tmp, ignore_errors=True)

    print()
    if failures:
        print("%d check(s) failed: %s" % (len(failures), ", ".join(failures)))
        return 1
    print("all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
