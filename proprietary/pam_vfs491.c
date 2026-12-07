/*
 * pam_vfs491.c -- PAM module accepting EITHER a password OR a fingerprint
 *                 swipe concurrently on single-stack prompts (sudo, su, login,
 *                 and Polkit GUI admin dialogs).
 *
 * SPDX-License-Identifier: MIT
 *
 * Why this exists:
 *   Standard Linux PAM evaluates modules sequentially:
 *     - Putting pam_fprintd before pam_unix blocks the password prompt/dialog
 *       until the fingerprint times out (~30 s).
 *     - Putting pam_unix before pam_fprintd blocks on keyboard input while the
 *       fingerprint reader stays completely idle.
 *
 *   This module arms fprintd over a private D-Bus connection *at the same time*
 *   the password prompt is shown:
 *     1. Interactive foreground TTY (sudo, su, login): disables terminal echo
 *        on /dev/tty and poll()s both /dev/tty and fprintd's D-Bus socket.
 *        - Fingerprint match -> restores terminal echo and returns PAM_SUCCESS.
 *        - Password + Enter  -> aborts fprintd cleanly (VCSFW 0x04), stores
 *          PAM_AUTHTOK, and returns PAM_IGNORE so `pam_unix.so try_first_pass`
 *          verifies the password immediately without prompting twice.
 *     2. Polkit GUI helper (`polkit-1`, polkit-agent-helper-1): interposes a
 *        poll()-driven relay pipe on stdin before invoking PAM's conversation
 *        callback so the desktop password dialog opens immediately while a
 *        background thread monitors both the GUI password pipe and fprintd.
 *        - Fingerprint match -> unblocks fgets(stdin) and returns PAM_SUCCESS,
 *          dismissing the GUI dialog automatically.
 *        - GUI password OK   -> forwards the password verbatim, aborts fprintd,
 *          stores PAM_AUTHTOK, and returns PAM_IGNORE for pam_unix.so.
 *     3. Dual-stack lock screens (`kde`, `gdm-password`), remote logins
 *        (`PAM_RHOST` / `sshd`), or accounts with no enrolled prints ->
 *        returns PAM_IGNORE immediately with zero delay.
 */

#define _GNU_SOURCE

#include <dbus/dbus.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <security/pam_appl.h>
#include <security/pam_modules.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#define FPRINT_BUS_NAME   "net.reactivated.Fprint"
#define FPRINT_MGR_PATH   "/net/reactivated/Fprint/Manager"
#define FPRINT_MGR_IFACE  "net.reactivated.Fprint.Manager"
#define FPRINT_DEV_IFACE  "net.reactivated.Fprint.Device"
#define SYSTEM_BUS_ADDR   "unix:path=/run/dbus/system_bus_socket"

#define DEFAULT_TIMEOUT_S 35
#define DEFAULT_MAX_TRIES 3
#define MAX_PW_LEN        511

struct fp_session {
    DBusConnection *conn;
    char *dev_path;
    int fd;
    bool claimed;
    bool verifying;
    int tries_done;
    int max_tries;
};

static void wipe_mem(void *p, size_t n)
{
    if (!p || n == 0)
        return;
    volatile unsigned char *vp = (volatile unsigned char *)p;
    while (n--)
        *vp++ = 0;
}

static long long now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000LL + (long long)(ts.tv_nsec / 1000000L);
}

static int write_full(int fd, const void *buf, size_t len)
{
    const char *p = (const char *)buf;
    while (len > 0) {
        ssize_t n = write(fd, p, len);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        p += (size_t)n;
        len -= (size_t)n;
    }
    return 0;
}

/* Call a simple fprintd method with 0 or 1 string arguments. */
static DBusMessage *fp_call(DBusConnection *conn, const char *path,
                            const char *iface, const char *method,
                            const char *arg_str, int timeout_ms)
{
    DBusMessage *req = dbus_message_new_method_call(FPRINT_BUS_NAME, path,
                                                    iface, method);
    if (!req)
        return NULL;
    if (arg_str != NULL) {
        if (!dbus_message_append_args(req, DBUS_TYPE_STRING, &arg_str,
                                      DBUS_TYPE_INVALID)) {
            dbus_message_unref(req);
            return NULL;
        }
    }
    DBusError err;
    dbus_error_init(&err);
    DBusMessage *rep = dbus_connection_send_with_reply_and_block(
        conn, req, timeout_ms, &err);
    dbus_message_unref(req);
    if (dbus_error_is_set(&err)) {
        dbus_error_free(&err);
        if (rep)
            dbus_message_unref(rep);
        return NULL;
    }
    return rep;
}

static void fp_stop_verify(struct fp_session *fp)
{
    if (!fp || !fp->conn || !fp->dev_path || !fp->verifying)
        return;
    DBusMessage *rep = fp_call(fp->conn, fp->dev_path, FPRINT_DEV_IFACE,
                               "VerifyStop", NULL, 1500);
    if (rep)
        dbus_message_unref(rep);
    fp->verifying = false;
}

static bool fp_start_verify(struct fp_session *fp)
{
    if (!fp || !fp->conn || !fp->dev_path || !fp->claimed)
        return false;
    DBusMessage *rep = fp_call(fp->conn, fp->dev_path, FPRINT_DEV_IFACE,
                               "VerifyStart", "any", 3000);
    if (!rep)
        return false;
    dbus_message_unref(rep);
    fp->verifying = true;
    return true;
}

static void fp_close(struct fp_session *fp)
{
    if (!fp)
        return;
    if (fp->conn) {
        fp_stop_verify(fp);
        if (fp->claimed && fp->dev_path) {
            DBusMessage *rep = fp_call(fp->conn, fp->dev_path, FPRINT_DEV_IFACE,
                                       "Release", NULL, 1500);
            if (rep)
                dbus_message_unref(rep);
            fp->claimed = false;
        }
        dbus_connection_close(fp->conn);
        dbus_connection_unref(fp->conn);
        fp->conn = NULL;
    }
    free(fp->dev_path);
    fp->dev_path = NULL;
    fp->fd = -1;
}

/* Open a private D-Bus connection (never touching any host-process shared bus),
 * confirm `user` has >= 1 enrolled fingerprint, Claim the device, and start
 * VerifyStart("any").  Returns 0 on success, -1 if unavailable. */
static int fp_open_and_arm(struct fp_session *fp, const char *user,
                           int max_tries)
{
    memset(fp, 0, sizeof(*fp));
    fp->fd = -1;
    fp->max_tries = (max_tries > 0) ? max_tries : DEFAULT_MAX_TRIES;

    const char *addr = SYSTEM_BUS_ADDR;
#ifdef VFS491_SELFTEST_BUILD
    const char *test_addr = getenv("VFS491_TEST_BUS_ADDR");
    if (test_addr && *test_addr)
        addr = test_addr;
#endif

    DBusError err;
    dbus_error_init(&err);
    fp->conn = dbus_connection_open_private(addr, &err);
    if (!fp->conn || dbus_error_is_set(&err)) {
        dbus_error_free(&err);
        fp_close(fp);
        return -1;
    }
    dbus_connection_set_exit_on_disconnect(fp->conn, FALSE);

    if (!dbus_bus_register(fp->conn, &err) || dbus_error_is_set(&err)) {
        dbus_error_free(&err);
        fp_close(fp);
        return -1;
    }

    if (!dbus_connection_get_unix_fd(fp->conn, &fp->fd) || fp->fd < 0) {
        fp_close(fp);
        return -1;
    }

    /* 1. Locate default fprintd device. */
    DBusMessage *rep = fp_call(fp->conn, FPRINT_MGR_PATH, FPRINT_MGR_IFACE,
                               "GetDefaultDevice", NULL, 2500);
    if (!rep) {
        fp_close(fp);
        return -1;
    }
    const char *dpath = NULL;
    if (!dbus_message_get_args(rep, &err, DBUS_TYPE_OBJECT_PATH, &dpath,
                               DBUS_TYPE_INVALID) || !dpath) {
        dbus_error_free(&err);
        dbus_message_unref(rep);
        fp_close(fp);
        return -1;
    }
    fp->dev_path = strdup(dpath);
    dbus_message_unref(rep);
    if (!fp->dev_path) {
        fp_close(fp);
        return -1;
    }

    /* 2. Check user has at least one enrolled finger. */
    rep = fp_call(fp->conn, fp->dev_path, FPRINT_DEV_IFACE,
                  "ListEnrolledFingers", user, 2500);
    if (!rep) {
        fp_close(fp);
        return -1;
    }
    DBusMessageIter iter, sub;
    int count = 0;
    if (dbus_message_iter_init(rep, &iter) &&
        dbus_message_iter_get_arg_type(&iter) == DBUS_TYPE_ARRAY) {
        dbus_message_iter_recurse(&iter, &sub);
        while (dbus_message_iter_get_arg_type(&sub) == DBUS_TYPE_STRING) {
            count++;
            dbus_message_iter_next(&sub);
        }
    }
    dbus_message_unref(rep);
    if (count <= 0) {
        fp_close(fp);
        return -1;
    }

    /* 3. Subscribe to VerifyStatus signals on this device path. */
    char rule[512];
    snprintf(rule, sizeof(rule),
             "type='signal',interface='%s',member='VerifyStatus',path='%s'",
             FPRINT_DEV_IFACE, fp->dev_path);
    dbus_bus_add_match(fp->conn, rule, &err);
    if (dbus_error_is_set(&err)) {
        dbus_error_free(&err);
        fp_close(fp);
        return -1;
    }

    /* 4. Claim device and start verification. */
    rep = fp_call(fp->conn, fp->dev_path, FPRINT_DEV_IFACE,
                  "Claim", user, 3000);
    if (!rep) {
        fp_close(fp);
        return -1;
    }
    dbus_message_unref(rep);
    fp->claimed = true;

    if (!fp_start_verify(fp)) {
        fp_close(fp);
        return -1;
    }
    return 0;
}

enum fp_poll_res {
    FP_STILL_WAITING = 0,
    FP_MATCHED       = 1,
    FP_EXHAUSTED     = -1
};

/* Pump incoming D-Bus messages without blocking and inspect VerifyStatus. */
static enum fp_poll_res fp_pump(struct fp_session *fp, bool can_read_socket)
{
    if (!fp || !fp->conn || !fp->verifying)
        return FP_EXHAUSTED;

    if (can_read_socket)
        dbus_connection_read_write(fp->conn, 0);

    DBusMessage *msg;
    while ((msg = dbus_connection_pop_message(fp->conn)) != NULL) {
        if (dbus_message_is_signal(msg, FPRINT_DEV_IFACE, "VerifyStatus")) {
            const char *status = NULL;
            dbus_bool_t done = FALSE;
            DBusError err;
            dbus_error_init(&err);
            if (dbus_message_get_args(msg, &err,
                                      DBUS_TYPE_STRING, &status,
                                      DBUS_TYPE_BOOLEAN, &done,
                                      DBUS_TYPE_INVALID) && status) {
                if (strcmp(status, "verify-match") == 0) {
                    dbus_message_unref(msg);
                    fp->verifying = false;
                    return FP_MATCHED;
                }
                if (done) {
                    fp_stop_verify(fp);
                    fp->tries_done++;
                    if (strcmp(status, "verify-no-match") == 0 &&
                        fp->tries_done < fp->max_tries) {
                        if (!fp_start_verify(fp)) {
                            dbus_message_unref(msg);
                            return FP_EXHAUSTED;
                        }
                    } else {
                        dbus_message_unref(msg);
                        return FP_EXHAUSTED;
                    }
                }
            } else {
                dbus_error_free(&err);
            }
        }
        dbus_message_unref(msg);
    }
    return fp->verifying ? FP_STILL_WAITING : FP_EXHAUSTED;
}

/* -------------------------------------------------------------------------
 * Mode 1: Interactive controlling /dev/tty (sudo, su, login)
 * ------------------------------------------------------------------------- */
static int auth_via_tty(pam_handle_t *pamh, int tty_fd, struct fp_session *fp,
                        const char *service, const char *prompt_user,
                        int timeout_s)
{
    struct termios orig_tio, raw_tio;
    if (tcgetattr(tty_fd, &orig_tio) != 0)
        return PAM_IGNORE;

    raw_tio = orig_tio;
    /* Disable ECHO and canonical line buffering so we can handle Enter/Ctrl+C/
     * Backspace byte-by-byte inside poll() alongside fprintd's D-Bus socket. */
    raw_tio.c_lflag &= ~(tcflag_t)(ECHO | ECHOE | ECHOK | ECHONL | ICANON | ISIG);
    raw_tio.c_iflag &= ~(tcflag_t)(ICRNL);
    raw_tio.c_cc[VMIN] = 1;
    raw_tio.c_cc[VTIME] = 0;

    if (tcsetattr(tty_fd, TCSANOW, &raw_tio) != 0)
        return PAM_IGNORE;

    char prompt[256];
    if (service && strncmp(service, "sudo", 4) == 0) {
        snprintf(prompt, sizeof(prompt),
                 "[sudo] password for %s (or swipe fingerprint): ",
                 prompt_user ? prompt_user : "user");
    } else {
        snprintf(prompt, sizeof(prompt),
                 "Password (or swipe fingerprint): ");
    }
    (void)write_full(tty_fd, prompt, strlen(prompt));

    char pw_buf[MAX_PW_LEN + 1];
    size_t pw_len = 0;
    memset(pw_buf, 0, sizeof(pw_buf));

    long long deadline = now_ms() + (long long)timeout_s * 1000LL;
    int pam_rc = PAM_IGNORE;
    bool got_sigint = false;

    for (;;) {
        /* Drain any D-Bus signals already queued before sleeping in poll(). */
        if (fp->verifying) {
            enum fp_poll_res r0 = fp_pump(fp, false);
            if (r0 == FP_MATCHED) {
                pam_rc = PAM_SUCCESS;
                break;
            }
        }

        long long rem = deadline - now_ms();
        /* Only time out automatically while fprintd is still waiting AND the
         * user hasn't started typing; if they started typing, let them finish. */
        int poll_ms = 250;
        if (rem <= 0 && pw_len == 0 && !fp->verifying) {
            pam_rc = PAM_AUTH_ERR;
            break;
        }
        if (rem > 0 && rem < 250)
            poll_ms = (int)rem;

        struct pollfd pfds[2];
        nfds_t nfds = 0;
        pfds[nfds].fd = tty_fd;
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        nfds++;

        if (fp->verifying && fp->fd >= 0) {
            pfds[nfds].fd = fp->fd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }

        int pr = poll(pfds, nfds, poll_ms);
        if (pr < 0) {
            if (errno == EINTR)
                continue;
            pam_rc = PAM_AUTH_ERR;
            break;
        }

        if (nfds == 2 && (pfds[1].revents & (POLLIN | POLLHUP | POLLERR))) {
            enum fp_poll_res fr = fp_pump(fp, true);
            if (fr == FP_MATCHED) {
                pam_rc = PAM_SUCCESS;
                break;
            }
        }

        if (pfds[0].revents & POLLIN) {
            unsigned char ch = 0;
            ssize_t n = read(tty_fd, &ch, 1);
            if (n <= 0) {
                pam_rc = PAM_AUTH_ERR;
                break;
            }
            if (ch == 0x03) { /* Ctrl+C */
                got_sigint = true;
                pam_rc = PAM_AUTH_ERR;
                break;
            }
            if (ch == 0x04 && pw_len == 0) { /* Ctrl+D on empty line */
                pam_rc = PAM_AUTH_ERR;
                break;
            }
            if (ch == '\r' || ch == '\n') {
                pw_buf[pw_len] = '\0';
                /* Hand typed password to pam_unix.so (try_first_pass). */
                if (pam_set_item(pamh, PAM_AUTHTOK, pw_buf) == PAM_SUCCESS)
                    pam_rc = PAM_IGNORE;
                else
                    pam_rc = PAM_AUTH_ERR;
                break;
            }
            if (ch == 0x7f || ch == 0x08) { /* Backspace */
                if (pw_len > 0)
                    pw_buf[--pw_len] = '\0';
            } else if (ch == 0x15) { /* Ctrl+U: clear line */
                wipe_mem(pw_buf, pw_len);
                pw_len = 0;
            } else if (ch >= 0x20 && pw_len < MAX_PW_LEN) {
                pw_buf[pw_len++] = (char)ch;
            }
        } else if (pfds[0].revents & (POLLHUP | POLLERR)) {
            pam_rc = PAM_AUTH_ERR;
            break;
        }
    }

    (void)tcsetattr(tty_fd, TCSANOW, &orig_tio);
    (void)write_full(tty_fd, "\n", 1);
    wipe_mem(pw_buf, sizeof(pw_buf));
    fp_close(fp);

    if (got_sigint)
        kill(getpid(), SIGINT);

    return pam_rc;
}

/* -------------------------------------------------------------------------
 * Mode 2: Polkit GUI helper (`polkit-1` / polkit-agent-helper-1)
 * ------------------------------------------------------------------------- */
enum pk_outcome {
    PK_NONE        = 0,
    PK_PASSWORD    = 1,
    PK_FINGERPRINT = 2,
    PK_CANCEL      = 3
};

struct pk_race_ctx {
    struct fp_session *fp;
    int real_stdin;
    int proxy_wr;
    int stop_rd;
    int timeout_s;
    pthread_mutex_t mu;
    enum pk_outcome outcome;
};

static void *pk_race_thread(void *arg)
{
    struct pk_race_ctx *ctx = (struct pk_race_ctx *)arg;
    long long deadline = now_ms() + (long long)ctx->timeout_s * 1000LL;
    char line_buf[512];
    size_t line_len = 0;

    for (;;) {
        if (ctx->fp->verifying) {
            enum fp_poll_res r0 = fp_pump(ctx->fp, false);
            if (r0 == FP_MATCHED) {
                pthread_mutex_lock(&ctx->mu);
                ctx->outcome = PK_FINGERPRINT;
                pthread_mutex_unlock(&ctx->mu);
                (void)write_full(ctx->proxy_wr, "\n", 1);
                return NULL;
            }
        }

        long long rem = deadline - now_ms();
        int poll_ms = (rem > 250 || rem <= 0) ? 250 : (int)rem;

        struct pollfd pfds[3];
        nfds_t nfds = 0;

        pfds[nfds].fd = ctx->stop_rd;
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        nfds++;

        pfds[nfds].fd = ctx->real_stdin;
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        nfds++;

        if (ctx->fp->verifying && ctx->fp->fd >= 0) {
            pfds[nfds].fd = ctx->fp->fd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }

        int pr = poll(pfds, nfds, poll_ms);
        if (pr < 0) {
            if (errno == EINTR)
                continue;
            break;
        }

        /* Main thread requested stop. */
        if (pfds[0].revents & (POLLIN | POLLHUP | POLLERR))
            return NULL;

        /* Check fprintd D-Bus socket. */
        if (nfds == 3 && (pfds[2].revents & (POLLIN | POLLHUP | POLLERR))) {
            enum fp_poll_res fr = fp_pump(ctx->fp, true);
            if (fr == FP_MATCHED) {
                pthread_mutex_lock(&ctx->mu);
                ctx->outcome = PK_FINGERPRINT;
                pthread_mutex_unlock(&ctx->mu);
                wipe_mem(line_buf, sizeof(line_buf));
                (void)write_full(ctx->proxy_wr, "\n", 1);
                return NULL;
            }
        }

        /* Check GUI agent stdin pipe. */
        if (pfds[1].revents & POLLIN) {
            ssize_t n = read(ctx->real_stdin, line_buf + line_len,
                             sizeof(line_buf) - line_len);
            if (n <= 0) {
                pthread_mutex_lock(&ctx->mu);
                ctx->outcome = PK_CANCEL;
                pthread_mutex_unlock(&ctx->mu);
                close(ctx->proxy_wr);
                ctx->proxy_wr = -1;
                wipe_mem(line_buf, sizeof(line_buf));
                return NULL;
            }
            line_len += (size_t)n;
            if (memchr(line_buf, '\n', line_len) != NULL ||
                line_len == sizeof(line_buf)) {
                pthread_mutex_lock(&ctx->mu);
                ctx->outcome = PK_PASSWORD;
                pthread_mutex_unlock(&ctx->mu);
                (void)write_full(ctx->proxy_wr, line_buf, line_len);
                wipe_mem(line_buf, sizeof(line_buf));
                return NULL;
            }
        } else if (pfds[1].revents & (POLLHUP | POLLERR)) {
            pthread_mutex_lock(&ctx->mu);
            ctx->outcome = PK_CANCEL;
            pthread_mutex_unlock(&ctx->mu);
            close(ctx->proxy_wr);
            ctx->proxy_wr = -1;
            wipe_mem(line_buf, sizeof(line_buf));
            return NULL;
        }
    }

    wipe_mem(line_buf, sizeof(line_buf));
    return NULL;
}

static int auth_via_polkit(pam_handle_t *pamh, const struct pam_conv *conv,
                           struct fp_session *fp, int timeout_s)
{
    int real_in = dup(STDIN_FILENO);
    if (real_in < 0)
        return PAM_IGNORE;
    (void)fcntl(real_in, F_SETFD, FD_CLOEXEC);

    int proxy_p[2] = {-1, -1};
    int stop_p[2]  = {-1, -1};
    if (pipe2(proxy_p, O_CLOEXEC) != 0 || pipe2(stop_p, O_CLOEXEC) != 0) {
        if (proxy_p[0] >= 0) close(proxy_p[0]);
        if (proxy_p[1] >= 0) close(proxy_p[1]);
        close(real_in);
        return PAM_IGNORE;
    }

    if (dup2(proxy_p[0], STDIN_FILENO) < 0) {
        close(proxy_p[0]); close(proxy_p[1]);
        close(stop_p[0]);  close(stop_p[1]);
        close(real_in);
        return PAM_IGNORE;
    }
    close(proxy_p[0]);
    clearerr(stdin);

    struct pk_race_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.fp = fp;
    ctx.real_stdin = real_in;
    ctx.proxy_wr = proxy_p[1];
    ctx.stop_rd = stop_p[0];
    ctx.timeout_s = timeout_s;
    pthread_mutex_init(&ctx.mu, NULL);

    pthread_t th;
    if (pthread_create(&th, NULL, pk_race_thread, &ctx) != 0) {
        (void)dup2(real_in, STDIN_FILENO);
        close(real_in);
        close(proxy_p[1]);
        close(stop_p[0]); close(stop_p[1]);
        pthread_mutex_destroy(&ctx.mu);
        return PAM_IGNORE;
    }

    struct pam_message info_msg, pw_msg;
    const struct pam_message *info_p = &info_msg;
    const struct pam_message *pw_p = &pw_msg;
    struct pam_response *info_resp = NULL;
    struct pam_response *resp = NULL;

    info_msg.msg_style = PAM_TEXT_INFO;
    info_msg.msg = "Swipe your fingerprint or enter your password.";
    (void)conv->conv(1, &info_p, &info_resp, conv->appdata_ptr);
    if (info_resp != NULL) {
        free(info_resp[0].resp);
        free(info_resp);
    }

    pw_msg.msg_style = PAM_PROMPT_ECHO_OFF;
    pw_msg.msg = "Password: ";

    int conv_rc = conv->conv(1, &pw_p, &resp, conv->appdata_ptr);

    /* Stop and join the relay thread, then restore original stdin. */
    (void)write_full(stop_p[1], "x", 1);
    close(stop_p[1]);
    pthread_join(th, NULL);

    (void)dup2(real_in, STDIN_FILENO);
    clearerr(stdin);
    close(real_in);
    if (ctx.proxy_wr >= 0)
        close(ctx.proxy_wr);
    close(stop_p[0]);

    pthread_mutex_lock(&ctx.mu);
    enum pk_outcome out = ctx.outcome;
    pthread_mutex_unlock(&ctx.mu);
    pthread_mutex_destroy(&ctx.mu);

    fp_close(fp);

    int pam_rc = PAM_CONV_ERR;
    if (out == PK_FINGERPRINT) {
        pam_rc = PAM_SUCCESS;
    } else if (out == PK_PASSWORD && conv_rc == PAM_SUCCESS &&
               resp != NULL && resp[0].resp != NULL) {
        if (pam_set_item(pamh, PAM_AUTHTOK, resp[0].resp) == PAM_SUCCESS)
            pam_rc = PAM_IGNORE; /* hand off to pam_unix.so try_first_pass */
        else
            pam_rc = PAM_AUTH_ERR;
    }

    if (resp != NULL) {
        if (resp[0].resp != NULL) {
            wipe_mem(resp[0].resp, strlen(resp[0].resp));
            free(resp[0].resp);
        }
        free(resp);
    }
    return pam_rc;
}

/* Return true if the current process is `sudo` invoked with non-TTY flags
 * (-n/--non-interactive, -S/--stdin, -A/--askpass), where opening /dev/tty
 * directly would violate caller expectations. */
static bool sudo_has_nontty_flag(const char *service)
{
    if (!service || strncmp(service, "sudo", 4) != 0)
        return false;
    int fd = open("/proc/self/cmdline", O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return false;
    char buf[2048];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0)
        return false;
    buf[n] = '\0';

    /* Skip argv[0], inspect option flags before command name / "--". */
    ssize_t pos = (ssize_t)strlen(buf) + 1;
    while (pos < n) {
        const char *arg = buf + pos;
        size_t alen = strlen(arg);
        pos += (ssize_t)alen + 1;
        if (alen == 0)
            continue;
        if (strcmp(arg, "--") == 0 || arg[0] != '-')
            break;
        if (strcmp(arg, "--non-interactive") == 0 ||
            strcmp(arg, "--stdin") == 0 ||
            strcmp(arg, "--askpass") == 0)
            return true;
        if (arg[1] != '-') {
            /* Short option cluster, e.g. -n, -kS, -A */
            for (size_t k = 1; k < alen; k++) {
                if (arg[k] == 'n' || arg[k] == 'S' || arg[k] == 'A')
                    return true;
                /* Options taking a separate argument */
                if (strchr("CcgDhpRrtUuT", arg[k]) != NULL) {
                    if (k + 1 == alen && pos < n)
                        pos += (ssize_t)strlen(buf + pos) + 1;
                    break;
                }
            }
        }
    }
    return false;
}

static bool service_excluded(const char *svc)
{
    if (!svc || !*svc)
        return false;
    /* Lock screens / greeters that ALREADY spawn a parallel fingerprint PAM
     * stack (`kde` + `kde-fingerprint`, `gdm-password` + `gdm-fingerprint`),
     * plus non-interactive / remote daemons. */
    static const char *const skip[] = {
        "kde", "kde-fingerprint", "kde-smartcard",
        "gdm-password", "gdm-fingerprint", "gdm-smartcard",
        "sshd", "crond", "atd", "cockpit", "systemd-user",
        NULL
    };
    for (int i = 0; skip[i] != NULL; i++) {
        if (strcmp(svc, skip[i]) == 0)
            return true;
    }
    return false;
}

PAM_EXTERN int pam_sm_authenticate(pam_handle_t *pamh, int flags,
                                   int argc, const char **argv)
{
    (void)flags;

    int timeout_s = DEFAULT_TIMEOUT_S;
    int max_tries = DEFAULT_MAX_TRIES;
    for (int i = 0; i < argc; i++) {
        if (strncmp(argv[i], "timeout=", 8) == 0) {
            int v = atoi(argv[i] + 8);
            if (v >= 5 && v <= 120)
                timeout_s = v;
        } else if (strncmp(argv[i], "max-tries=", 10) == 0) {
            int v = atoi(argv[i] + 10);
            if (v >= 1 && v <= 10)
                max_tries = v;
        }
    }

    /* 1. Never engage on remote logins (SSH, remote PAM). */
    const void *rhost = NULL;
    if (pam_get_item(pamh, PAM_RHOST, &rhost) == PAM_SUCCESS &&
        rhost != NULL && *((const char *)rhost) != '\0')
        return PAM_IGNORE;

    /* 2. If a previous module already collected a password, let pam_unix run. */
    const void *existing_tok = NULL;
    if (pam_get_item(pamh, PAM_AUTHTOK, &existing_tok) == PAM_SUCCESS &&
        existing_tok != NULL)
        return PAM_IGNORE;

    /* 3. Skip services with native parallel fingerprint stacks or daemons. */
    const void *svc_item = NULL;
    const char *service = NULL;
    if (pam_get_item(pamh, PAM_SERVICE, &svc_item) == PAM_SUCCESS)
        service = (const char *)svc_item;
    if (service_excluded(service))
        return PAM_IGNORE;

    const char *user = NULL;
    if (pam_get_user(pamh, &user, NULL) != PAM_SUCCESS || !user || !*user)
        return PAM_IGNORE;

    /* 4. Determine whether we can run concurrent auth in this caller:
     *    - Polkit GUI helper (`polkit-1` with a non-tty stdin pipe), OR
     *    - Interactive foreground controlling terminal (`/dev/tty`). */
    bool is_polkit = (service != NULL && strcmp(service, "polkit-1") == 0 &&
                      !isatty(STDIN_FILENO));
    int tty_fd = -1;

#ifdef VFS491_SELFTEST_BUILD
    const char *test_tty = getenv("VFS491_TEST_TTY_PATH");
    if (!is_polkit && test_tty && *test_tty)
        tty_fd = open(test_tty, O_RDWR | O_NOCTTY | O_CLOEXEC);
#endif

    if (!is_polkit && tty_fd < 0 && !sudo_has_nontty_flag(service)) {
        /* Only take /dev/tty when stdin or stderr is a terminal and our
         * process group is in the foreground (avoids breaking `sudo -S` /
         * `sudo -A` / background non-interactive callers). */
        if (isatty(STDIN_FILENO) || isatty(STDERR_FILENO)) {
            int fd = open("/dev/tty", O_RDWR | O_NOCTTY | O_CLOEXEC);
            if (fd >= 0) {
                pid_t fg = tcgetpgrp(fd);
                if (fg < 0 || fg == getpgrp())
                    tty_fd = fd;
                else
                    close(fd);
            }
        }
    }

    if (!is_polkit && tty_fd < 0)
        return PAM_IGNORE;

    const void *conv_item = NULL;
    const struct pam_conv *conv = NULL;
    if (is_polkit) {
        if (pam_get_item(pamh, PAM_CONV, &conv_item) != PAM_SUCCESS ||
            conv_item == NULL) {
            if (tty_fd >= 0)
                close(tty_fd);
            return PAM_IGNORE;
        }
        conv = (const struct pam_conv *)conv_item;
        if (!conv->conv)
            return PAM_IGNORE;
    }

    /* 5. Open private fprintd session & arm fingerprint verification.
     *    If user has no enrolled prints or sensor/fprintd is busy, fall back
     *    transparently to standard password-only PAM (`PAM_IGNORE`). */
    struct fp_session fp;
    if (fp_open_and_arm(&fp, user, max_tries) != 0) {
        if (tty_fd >= 0)
            close(tty_fd);
        return PAM_IGNORE;
    }

    if (is_polkit)
        return auth_via_polkit(pamh, conv, &fp, timeout_s);

    int rc = auth_via_tty(pamh, tty_fd, &fp, service, user, timeout_s);
    close(tty_fd);
    return rc;
}

PAM_EXTERN int pam_sm_setcred(pam_handle_t *pamh, int flags,
                              int argc, const char **argv)
{
    (void)pamh;
    (void)flags;
    (void)argc;
    (void)argv;
    return PAM_SUCCESS;
}
