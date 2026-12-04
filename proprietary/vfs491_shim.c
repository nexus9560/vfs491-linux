/*
 * vfs491_shim.c -- zero-gdb in-process controller for HP's validity-sensor
 *                  (4.5-136.0, SoftPaq sp84530).
 *
 * SPDX-License-Identifier: MIT
 *
 * Why this exists:
 *   Earlier versions drove validity-sensor-unlocked under gdb on every swipe,
 *   paying ~0.7 s for gdb + Python startup and ~1.4 s to cold-init the sensor
 *   (USB reset, RAM patches, SSLv3 handshake, baseline calibration) *after*
 *   fprintd had already asked for a finger, then killing the process with
 *   SIGKILL when an auth prompt was cancelled (halting the USB endpoints).
 *
 *   validity-sensor is linked with -rdynamic and exports its internal VCS/IR
 *   functions in .dynsym. Loading this small shared library via LD_PRELOAD:
 *     1. intercepts __libc_start_main so HP's CLI main() never runs;
 *     2. installs two ABI-safe trampolines on scsSensorPostFingerprintBufferEx
 *        (the "sensor armed" point) and IRqualityDetermination (where the
 *        motion-compensated 200x300 image sits at *(ctx + 0xa8));
 *     3. in persistent worker mode (VFS491_CTRL_FD), initializes the sensor
 *        ONCE at service startup and keeps the SSLv3 session warm across
 *        swipes, using vcsSensorAbortFingerprint() (VCSFW 0x04) for clean
 *        cancellation when a password is entered first;
 *     4. in one-shot mode (VFS_ASM_OUT), captures one swipe without gdb.
 */

#define _GNU_SOURCE

#ifndef __x86_64__
#error "vfs491_shim targets the x86_64 validity-sensor ELF binary"
#endif

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#define MAX_IMAGE_BYTES (4U * 1024U * 1024U)
#define CFG_INTERNAL_SENTINEL ((const void *)(uintptr_t)0xffffffffU)
#define VCS_STATUS_CANCELLED 0x22U

/* Exported symbols in validity-sensor 4.5-136.0 (.dynsym). */
typedef void *(*fn_get_sensor_t)(uint32_t mode);
typedef int (*fn_destroy_sensor_t)(void);
typedef uint32_t (*fn_get_fp_t)(void *h_sensor, void **pp_img,
                                const void *cfg_file, void *param,
                                uint32_t cal_type, uint32_t timeout_ms);
typedef uint32_t (*fn_abort_fp_t)(void *h_sensor);
typedef uint32_t (*fn_img_destroy_t)(void *h_img);
typedef uint32_t (*fn_get_fstate_t)(void *a0, void *a1);
typedef int (*fn_ir_quality_t)(void *ctx);
typedef int (*fn_pal_event_set_t)(void *ev);

typedef int (*libc_start_main_t)(int (*main_fn)(int, char **, char **),
                                 int argc, char **ubp_av,
                                 void (*init)(void), void (*fini)(void),
                                 void (*rtld_fini)(void), void *stack_end);

static struct {
    fn_get_sensor_t get_sensor;
    fn_destroy_sensor_t destroy_sensor;
    fn_get_fp_t get_fp;
    fn_abort_fp_t abort_fp;
    fn_img_destroy_t img_destroy;
    fn_get_fstate_t orig_get_fstate;
    fn_ir_quality_t orig_ir_quality;
    fn_pal_event_set_t pal_event_set; /* optional: wakes GetSensor() on QUIT */
    uint8_t *g_sensor_ctx;            /* optional: gSensorContext (+0x08 ev) */
    void **g_hSensor;
    uint32_t *gMode;
    uint32_t *gDoInit;
    uint32_t *gScriptCommand;
} vfn;

/* Exact instruction-aligned prologues from validity-sensor 4.5-136.0.
 * Neither contains RIP-relative addressing, so relocating them verbatim into
 * an executable trampoline is exact.
 *
 * IMPORTANT: scsSensorSendGetFingerState_V4 (0x5088f0) is the TRUE armed
 * signal -- unlike scsSensorPostFingerprintBufferEx (which also runs 17 times
 * during ADC/PGA calibration and empty-sensor baseline reads), the 0x17
 * GetFingerState poll only begins 36 ms *after* all calibration + baseline
 * reads have finished and the final `02 10 01 00` swipe read is live. */
static const uint8_t sig_get_fstate[18] = {
    0x48, 0x89, 0x6c, 0x24, 0xf0, /* mov %rbp, -0x10(%rsp) */
    0x4c, 0x89, 0x64, 0x24, 0xf8, /* mov %r12, -0x8(%rsp)  */
    0x48, 0x89, 0xf5,             /* mov %rsi, %rbp        */
    0x48, 0x89, 0x5c, 0x24, 0xe8  /* mov %rbx, -0x18(%rsp) */
};

static const uint8_t sig_ir_quality[20] = {
    0x55,                                     /* push %rbp                 */
    0x53,                                     /* push %rbx                 */
    0x48, 0x89, 0xfb,                         /* mov %rdi, %rbx            */
    0x48, 0x83, 0xec, 0x08,                   /* sub $0x8, %rsp            */
    0x48, 0x8b, 0x4f, 0x28,                   /* mov 0x28(%rdi), %rcx      */
    0x0f, 0xb7, 0x87, 0x4c, 0x02, 0x00, 0x00  /* movzwl 0x24c(%rdi), %eax  */
};

/* Shared capture/worker state. */
static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_cv = PTHREAD_COND_INITIALIZER;
static pthread_mutex_t g_io_mu = PTHREAD_MUTEX_INITIALIZER;

static int g_ctrl_fd = -1;
static const char *g_armed_path = NULL;

static bool g_quit = false;
static bool g_have_req = false;
static bool g_in_capture = false;
static uint64_t g_req_id = 0;
static uint32_t g_req_timeout_ms = 60000;
static uint64_t g_abort_req_id = 0;

static uint64_t g_active_req_id = 0;
static bool g_armed_notified = false;
static bool g_have_img = false;
static uint32_t g_img_w = 0;
static uint32_t g_img_h = 0;
static uint8_t *g_img_buf = NULL;
static size_t g_img_cap = 0;

static void shim_log(const char *fmt, ...)
    __attribute__((format(printf, 1, 2)));

static void shim_log(const char *fmt, ...)
{
    va_list ap;
    fprintf(stderr, "[vfs491-shim] ");
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    fflush(stderr);
}

static int write_all(int fd, const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    while (len > 0) {
        ssize_t n = send(fd, p, len, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            if (errno == ENOTSOCK) {
                n = write(fd, p, len);
                if (n < 0) {
                    if (errno == EINTR)
                        continue;
                    return -1;
                }
            } else {
                return -1;
            }
        }
        if (n == 0)
            return -1;
        p += (size_t)n;
        len -= (size_t)n;
    }
    return 0;
}

static int send_msg(const char *hdr, const void *payload, size_t payload_len)
{
    int rc = 0;
    if (g_ctrl_fd < 0)
        return 0;
    pthread_mutex_lock(&g_io_mu);
    if (write_all(g_ctrl_fd, hdr, strlen(hdr)) < 0) {
        rc = -1;
    } else if (payload && payload_len > 0 &&
               write_all(g_ctrl_fd, payload, payload_len) < 0) {
        rc = -1;
    }
    pthread_mutex_unlock(&g_io_mu);
    return rc;
}

static void touch_armed_file(void)
{
    if (!g_armed_path || !*g_armed_path)
        return;
    int fd = open(g_armed_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd >= 0)
        close(fd);
}

/* Hook 1: entered at the first GetFingerState (0x17) poll, which fires ~36 ms
 * AFTER calibration + empty-sensor baseline reads have finished and the final
 * `02 10 01 00` live swipe command is armed on the sensor. */
static uint32_t hook_get_fstate(void *a0, void *a1)
{
    uint64_t req_to_notify = 0;
    bool notify = false;

    pthread_mutex_lock(&g_mu);
    if (g_in_capture && !g_armed_notified) {
        g_armed_notified = true;
        req_to_notify = g_active_req_id;
        notify = true;
    }
    pthread_mutex_unlock(&g_mu);

    if (notify) {
        touch_armed_file();
        if (g_ctrl_fd >= 0) {
            char line[64];
            snprintf(line, sizeof(line), "ARMED %" PRIu64 "\n", req_to_notify);
            send_msg(line, NULL, 0);
        }
    }
    return vfn.orig_get_fstate(a0, a1);
}

/* Hook 2: entered at IRqualityDetermination(ctx) right after motion-compensated
 * reconstruction, contrast enhancement, and orientation matching the existing
 * fprintd enrollments.  [ctx + 0xa8] points to pixels; width is at img - 0x44
 * and height at img - 0x48. */
static int hook_ir_quality(void *ctx)
{
    if (ctx != NULL) {
        uint8_t *const *img_slot =
            (uint8_t *const *)((const uint8_t *)ctx + 0xa8);
        const uint8_t *img = *img_slot;

        if (img != NULL) {
            uint32_t w = 0, h = 0;
            memcpy(&w, img - 0x44, sizeof(w));
            memcpy(&h, img - 0x48, sizeof(h));

            if (w > 0 && w <= 5000 && h > 0 && h <= 20000 &&
                (uint64_t)w * (uint64_t)h <= MAX_IMAGE_BYTES) {
                size_t need = (size_t)w * (size_t)h;
                pthread_mutex_lock(&g_mu);
                if (g_in_capture && !g_have_img) {
                    if (need > g_img_cap) {
                        uint8_t *nb = (uint8_t *)realloc(g_img_buf, need);
                        if (nb != NULL) {
                            g_img_buf = nb;
                            g_img_cap = need;
                        }
                    }
                    if (g_img_cap >= need && g_img_buf != NULL) {
                        memcpy(g_img_buf, img, need);
                        g_img_w = w;
                        g_img_h = h;
                        g_have_img = true;
                    }
                }
                pthread_mutex_unlock(&g_mu);
            }
        }
    }
    return vfn.orig_ir_quality(ctx);
}

/* Write a 14-byte absolute indirect jump: ff 25 00 00 00 00 <u64 dst>. */
static void emit_abs_jmp(uint8_t *p, uintptr_t dst)
{
    p[0] = 0xff;
    p[1] = 0x25;
    p[2] = 0x00;
    p[3] = 0x00;
    p[4] = 0x00;
    p[5] = 0x00;
    memcpy(p + 6, &dst, sizeof(dst));
}

static int install_inline_hook(void *target, const uint8_t *expected_sig,
                               size_t sig_len, void *replacement,
                               uint8_t *tramp_slot, void **orig_out,
                               const char *name)
{
    if (sig_len < 14) {
        shim_log("%s: signature too short (%zu)", name, sig_len);
        return -1;
    }
    if (memcmp(target, expected_sig, sig_len) != 0) {
        shim_log("%s: unexpected prologue bytes at %p (binary mismatch)",
                 name, target);
        return -1;
    }

    /* Build trampoline: <relocated prologue> + abs_jmp(target + sig_len). */
    memcpy(tramp_slot, target, sig_len);
    emit_abs_jmp(tramp_slot + sig_len, (uintptr_t)target + sig_len);
    __builtin___clear_cache((char *)tramp_slot,
                            (char *)(tramp_slot + sig_len + 14));

    long page_sz = sysconf(_SC_PAGESIZE);
    if (page_sz <= 0)
        page_sz = 4096;
    uintptr_t start = (uintptr_t)target & ~(uintptr_t)(page_sz - 1);
    uintptr_t end = ((uintptr_t)target + sig_len + (size_t)page_sz - 1) &
                    ~(uintptr_t)(page_sz - 1);

    /* Strict W^X: target lives in the main executable (0x400000..) while this
     * function runs inside libvfs491_shim.so before any worker threads exist,
     * so we can switch RX -> RW -> RX without ever mapping a page RWX. */
    if (mprotect((void *)start, end - start, PROT_READ | PROT_WRITE) != 0) {
        shim_log("%s: mprotect RW failed: %s", name, strerror(errno));
        return -1;
    }

    uint8_t patch[32];
    memset(patch, 0x90, sizeof(patch)); /* NOP pad to instruction boundary */
    emit_abs_jmp(patch, (uintptr_t)replacement);
    memcpy(target, patch, sig_len);

    if (mprotect((void *)start, end - start, PROT_READ | PROT_EXEC) != 0) {
        shim_log("%s: mprotect RX restore failed: %s", name, strerror(errno));
        return -1;
    }
    __builtin___clear_cache((char *)target, (char *)target + sig_len);

    *orig_out = (void *)tramp_slot;
    return 0;
}

static int resolve_and_hook(void)
{
#define LOAD_SYM(field, symname)                                            \
    do {                                                                    \
        void *p = dlsym(RTLD_DEFAULT, symname);                             \
        if (!p) {                                                           \
            shim_log("missing required symbol: %s", symname);               \
            return -1;                                                      \
        }                                                                   \
        memcpy(&(field), &p, sizeof(p));                                    \
    } while (0)

    fn_get_fstate_t fstate_target = NULL;
    fn_ir_quality_t qual_target = NULL;

    LOAD_SYM(vfn.get_sensor, "GetSensor");
    LOAD_SYM(vfn.destroy_sensor, "DestroySensor");
    LOAD_SYM(vfn.get_fp, "vcsTestSensorGetFingerprint");
    LOAD_SYM(vfn.abort_fp, "vcsSensorAbortFingerprint");
    LOAD_SYM(vfn.img_destroy, "vcsSafeImageHandleDestroy");
    LOAD_SYM(fstate_target, "scsSensorSendGetFingerState_V4");
    LOAD_SYM(qual_target, "IRqualityDetermination");
    LOAD_SYM(vfn.g_hSensor, "g_hSensor");
    LOAD_SYM(vfn.gMode, "gMode");
    LOAD_SYM(vfn.gDoInit, "gDoInit");
    LOAD_SYM(vfn.gScriptCommand, "gScriptCommand");
#undef LOAD_SYM

    /* Optional symbols present in the real validity-sensor binary: used to
     * wake GetSensor()'s 100 s hotplug wait immediately on QUIT, and to trim
     * that 100 s timeout down to 8 s when the device cannot be opened. */
    {
        void *ev_fn = dlsym(RTLD_DEFAULT, "palEventSet");
        void *sctx = dlsym(RTLD_DEFAULT, "gSensorContext");
        memcpy(&vfn.pal_event_set, &ev_fn, sizeof(ev_fn));
        vfn.g_sensor_ctx = (uint8_t *)sctx;

        uint8_t *gs = (uint8_t *)(uintptr_t)vfn.get_sensor;
        static const uint8_t wait_100s[5] = {0xbe, 0xa0, 0x86, 0x01, 0x00};
        static const uint8_t wait_8s[5]   = {0xbe, 0x40, 0x1f, 0x00, 0x00};
        if (vfn.g_sensor_ctx != NULL &&
            memcmp(gs + 0x194, wait_100s, sizeof(wait_100s)) == 0) {
            long page_sz = sysconf(_SC_PAGESIZE);
            if (page_sz <= 0)
                page_sz = 4096;
            uintptr_t p = ((uintptr_t)(gs + 0x194)) & ~(uintptr_t)(page_sz - 1);
            if (mprotect((void *)p, (size_t)page_sz * 2,
                         PROT_READ | PROT_WRITE) == 0) {
                memcpy(gs + 0x194, wait_8s, sizeof(wait_8s));
                mprotect((void *)p, (size_t)page_sz * 2, PROT_READ | PROT_EXEC);
                __builtin___clear_cache((char *)(gs + 0x194),
                                        (char *)(gs + 0x199));
            }
        }
    }

    uint8_t *tramp_page = (uint8_t *)mmap(
        NULL, 4096, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (tramp_page == MAP_FAILED) {
        shim_log("mmap trampoline failed: %s", strerror(errno));
        return -1;
    }

    void *orig_fstate = NULL;
    void *orig_qual = NULL;
    if (install_inline_hook((void *)(uintptr_t)fstate_target, sig_get_fstate,
                            sizeof(sig_get_fstate),
                            (void *)(uintptr_t)hook_get_fstate,
                            tramp_page, &orig_fstate,
                            "scsSensorSendGetFingerState_V4") != 0)
        return -1;

    if (install_inline_hook((void *)(uintptr_t)qual_target, sig_ir_quality,
                            sizeof(sig_ir_quality),
                            (void *)(uintptr_t)hook_ir_quality,
                            tramp_page + 64, &orig_qual,
                            "IRqualityDetermination") != 0)
        return -1;

    if (mprotect(tramp_page, 4096, PROT_READ | PROT_EXEC) != 0) {
        shim_log("mprotect trampoline RX failed: %s", strerror(errno));
        return -1;
    }
    __builtin___clear_cache((char *)tramp_page, (char *)(tramp_page + 128));

    memcpy(&vfn.orig_get_fstate, &orig_fstate, sizeof(orig_fstate));
    memcpy(&vfn.orig_ir_quality, &orig_qual, sizeof(orig_qual));
    return 0;
}

static void *ensure_sensor_open(void)
{
    if (*vfn.g_hSensor != NULL)
        return *vfn.g_hSensor;

    /* Match Execute()'s -doinit + script-mode persistence flags. */
    *vfn.gDoInit = 1;
    *vfn.gMode &= 0x7fffffffU;
    *vfn.gScriptCommand = 1;

    void *h = vfn.get_sensor(*vfn.gMode);
    *vfn.g_hSensor = h;
    return h;
}

static void close_sensor(void)
{
    if (*vfn.g_hSensor != NULL) {
        vfn.destroy_sensor();
        *vfn.g_hSensor = NULL;
    }
}

/* Worker thread for persistent daemon mode (VFS491_CTRL_FD). */
static void *capture_worker_thread(void *arg)
{
    (void)arg;

    /* Acknowledge control channel immediately so the bridge is never blocked,
     * then warm-initialize the sensor + SSLv3 session in the background. */
    send_msg("READY 1\n", NULL, 0);

    pthread_mutex_lock(&g_mu);
    bool quit_now = g_quit;
    pthread_mutex_unlock(&g_mu);
    if (!quit_now) {
        void *h_init = ensure_sensor_open();
        if (h_init != NULL)
            shim_log("sensor initialized and SSLv3 session warm");
        else
            shim_log("sensor not ready at startup; will retry on capture");
    }

    for (;;) {
        uint64_t req_id = 0;
        uint32_t timeout_ms = 60000;
        bool already_aborted = false;

        pthread_mutex_lock(&g_mu);
        while (!g_quit && !g_have_req)
            pthread_cond_wait(&g_cv, &g_mu);
        if (g_quit) {
            pthread_mutex_unlock(&g_mu);
            break;
        }
        req_id = g_req_id;
        timeout_ms = g_req_timeout_ms;
        g_have_req = false;
        already_aborted = (g_abort_req_id == req_id);

        g_active_req_id = req_id;
        g_armed_notified = false;
        g_have_img = false;
        g_img_w = 0;
        g_img_h = 0;
        g_in_capture = !already_aborted;
        pthread_mutex_unlock(&g_mu);

        if (already_aborted) {
            char msg[64];
            snprintf(msg, sizeof(msg), "ABORTED %" PRIu64 " 34\n", req_id);
            send_msg(msg, NULL, 0);
            continue;
        }

        void *h = ensure_sensor_open();
        if (h == NULL) {
            pthread_mutex_lock(&g_mu);
            g_in_capture = false;
            pthread_mutex_unlock(&g_mu);

            char msg[64];
            snprintf(msg, sizeof(msg), "FAULT %" PRIu64 " 14\n", req_id);
            send_msg(msg, NULL, 0);
            continue;
        }

        /* Re-check abort in case ABORT arrived while ensure_sensor_open() ran. */
        pthread_mutex_lock(&g_mu);
        already_aborted = (g_abort_req_id == req_id || g_quit);
        if (already_aborted)
            g_in_capture = false;
        pthread_mutex_unlock(&g_mu);

        if (already_aborted) {
            char msg[64];
            snprintf(msg, sizeof(msg), "ABORTED %" PRIu64 " 34\n", req_id);
            send_msg(msg, NULL, 0);
            continue;
        }

        void *h_img = NULL;
        uint32_t rc = vfn.get_fp(h, &h_img, CFG_INTERNAL_SENTINEL,
                                 NULL, 1U, timeout_ms);
        if (h_img != NULL)
            vfn.img_destroy(h_img);

        bool have_img = false;
        bool was_aborted = false;
        bool was_armed = false;
        uint32_t w = 0, h_px = 0;
        uint8_t *copy = NULL;
        size_t copy_len = 0;

        pthread_mutex_lock(&g_mu);
        g_in_capture = false;
        was_aborted = (g_abort_req_id == req_id) || (rc == VCS_STATUS_CANCELLED);
        was_armed = g_armed_notified;
        if (g_have_img && !was_aborted) {
            w = g_img_w;
            h_px = g_img_h;
            copy_len = (size_t)w * (size_t)h_px;
            copy = (uint8_t *)malloc(copy_len);
            if (copy != NULL) {
                memcpy(copy, g_img_buf, copy_len);
                have_img = true;
            }
        }
        pthread_mutex_unlock(&g_mu);

        if (have_img) {
            char hdr[96];
            snprintf(hdr, sizeof(hdr), "IMAGE %" PRIu64 " %u %u\n",
                     req_id, w, h_px);
            send_msg(hdr, copy, copy_len);
            free(copy);

            /* Refresh the VCS session in the background *after* delivering the
             * image (zero auth latency): Falcon ROM 4.60 does not re-arm WOE
             * cleanly on a second completed swipe on the same handle (yielding
             * a 200x2 stub), whereas a fresh DestroySensor()+GetSensor() cycle
             * keeps every subsequent swipe identical to capture #1 without any
             * USB re-enumeration. */
            pthread_mutex_lock(&g_mu);
            bool idle_now = !g_quit;
            pthread_mutex_unlock(&g_mu);
            if (idle_now) {
                close_sensor();
                ensure_sensor_open();
            }
        } else if (was_aborted) {
            char msg[64];
            snprintf(msg, sizeof(msg), "ABORTED %" PRIu64 " %u\n", req_id, rc);
            send_msg(msg, NULL, 0);
        } else if (!was_armed && rc != 0) {
            /* Failed before the sensor could even arm -> stale/dead USB handle. */
            shim_log("capture %" PRIu64 " failed before arming (rc=0x%x); "
                     "dropping handle", req_id, rc);
            close_sensor();
            char msg[64];
            snprintf(msg, sizeof(msg), "FAULT %" PRIu64 " %u\n", req_id, rc);
            send_msg(msg, NULL, 0);
        } else {
            char msg[64];
            snprintf(msg, sizeof(msg), "NONE %" PRIu64 " %u\n", req_id, rc);
            send_msg(msg, NULL, 0);

            pthread_mutex_lock(&g_mu);
            bool idle_now = !g_quit;
            pthread_mutex_unlock(&g_mu);
            if (idle_now) {
                close_sensor();
                ensure_sensor_open();
            }
        }
    }

    close_sensor();
    return NULL;
}

static int run_daemon_mode(int ctrl_fd)
{
    g_ctrl_fd = ctrl_fd;

    pthread_t worker;
    if (pthread_create(&worker, NULL, capture_worker_thread, NULL) != 0) {
        shim_log("pthread_create failed: %s", strerror(errno));
        return 1;
    }

    FILE *fp = fdopen(dup(ctrl_fd), "r");
    if (!fp) {
        shim_log("fdopen failed: %s", strerror(errno));
        pthread_mutex_lock(&g_mu);
        g_quit = true;
        pthread_cond_broadcast(&g_cv);
        pthread_mutex_unlock(&g_mu);
        pthread_join(worker, NULL);
        return 1;
    }

    char line[256];
    while (fgets(line, sizeof(line), fp) != NULL) {
        uint64_t req_id = 0;
        uint32_t timeout_ms = 60000;

        if (sscanf(line, "CAPTURE %" SCNu64 " %u", &req_id, &timeout_ms) >= 1) {
            if (timeout_ms < 1000)
                timeout_ms = 1000;
            pthread_mutex_lock(&g_mu);
            g_req_id = req_id;
            g_req_timeout_ms = timeout_ms;
            g_have_req = true;
            pthread_cond_signal(&g_cv);
            pthread_mutex_unlock(&g_mu);
        } else if (sscanf(line, "ABORT %" SCNu64, &req_id) == 1) {
            bool do_abort_call = false;
            void *h = NULL;

            pthread_mutex_lock(&g_mu);
            g_abort_req_id = req_id;
            if (g_have_req && g_req_id == req_id) {
                /* Not started yet: worker will see g_abort_req_id. */
            } else if (g_in_capture && g_active_req_id == req_id) {
                h = *vfn.g_hSensor;
                do_abort_call = (h != NULL);
            }
            pthread_mutex_unlock(&g_mu);

            if (do_abort_call)
                vfn.abort_fp(h);
        } else if (strncmp(line, "PING", 4) == 0) {
            send_msg("PONG 0\n", NULL, 0);
        } else if (strncmp(line, "QUIT", 4) == 0) {
            break;
        }
    }

    fclose(fp);

    /* Clean shutdown: abort an in-flight capture so worker exits promptly. */
    void *h = NULL;
    pthread_mutex_lock(&g_mu);
    g_quit = true;
    if (g_in_capture) {
        g_abort_req_id = g_active_req_id;
        h = *vfn.g_hSensor;
    }
    pthread_cond_broadcast(&g_cv);
    pthread_mutex_unlock(&g_mu);

    if (h != NULL)
        vfn.abort_fp(h);

    /* If GetSensor() is waiting for a hotplug event, wake it immediately. */
    if (vfn.pal_event_set != NULL && vfn.g_sensor_ctx != NULL) {
        void *ev = NULL;
        memcpy(&ev, vfn.g_sensor_ctx + 0x08, sizeof(ev));
        if (ev != NULL)
            vfn.pal_event_set(ev);
    }

    pthread_join(worker, NULL);
    return 0;
}

static int run_oneshot_mode(const char *out_path)
{
    uint32_t timeout_ms = 60000;
    const char *t_env = getenv("VFS_TIMEOUT");
    if (t_env && *t_env) {
        long s = strtol(t_env, NULL, 10);
        if (s > 0 && s < 600)
            timeout_ms = (uint32_t)(s * 1000L);
    }

    void *h = ensure_sensor_open();
    if (h == NULL) {
        shim_log("failed to open/initialize sensor");
        return 10;
    }

    pthread_mutex_lock(&g_mu);
    g_active_req_id = 1;
    g_armed_notified = false;
    g_have_img = false;
    g_in_capture = true;
    pthread_mutex_unlock(&g_mu);

    void *h_img = NULL;
    uint32_t rc = vfn.get_fp(h, &h_img, CFG_INTERNAL_SENTINEL,
                             NULL, 1U, timeout_ms);
    if (h_img != NULL)
        vfn.img_destroy(h_img);

    pthread_mutex_lock(&g_mu);
    g_in_capture = false;
    bool ok = g_have_img;
    uint32_t w = g_img_w;
    uint32_t h_px = g_img_h;
    pthread_mutex_unlock(&g_mu);

    close_sensor();

    if (!ok) {
        shim_log("no usable swipe captured (rc=0x%x)", rc);
        return 10;
    }

    int fd = open(out_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) {
        shim_log("cannot open %s: %s", out_path, strerror(errno));
        return 1;
    }
    uint32_t hdr[2] = {w, h_px};
    int wrc = 0;
    if (write_all(fd, hdr, sizeof(hdr)) < 0 ||
        write_all(fd, g_img_buf, (size_t)w * (size_t)h_px) < 0)
        wrc = 1;
    close(fd);
    return wrc == 0 ? 0 : 1;
}

static int shim_main(int argc, char **argv, char **envp)
{
    (void)argc;
    (void)argv;
    (void)envp;

    signal(SIGPIPE, SIG_IGN);
    g_armed_path = getenv("VFS_ARMED");

    if (resolve_and_hook() != 0)
        return 2;

    const char *ctrl_env = getenv("VFS491_CTRL_FD");
    if (ctrl_env && *ctrl_env) {
        char *end = NULL;
        long fd = strtol(ctrl_env, &end, 10);
        if (end == ctrl_env || fd < 0) {
            shim_log("invalid VFS491_CTRL_FD='%s'", ctrl_env);
            return 2;
        }
        return run_daemon_mode((int)fd);
    }

    const char *out_env = getenv("VFS_ASM_OUT");
    if (out_env && *out_env)
        return run_oneshot_mode(out_env);

    shim_log("set VFS491_CTRL_FD (daemon mode) or VFS_ASM_OUT (one-shot mode)");
    return 2;
}

int __libc_start_main(int (*main_fn)(int, char **, char **),
                      int argc, char **ubp_av,
                      void (*init)(void), void (*fini)(void),
                      void (*rtld_fini)(void), void *stack_end)
{
    (void)main_fn;
    libc_start_main_t real_start =
        (libc_start_main_t)dlsym(RTLD_NEXT, "__libc_start_main");
    if (!real_start)
        _exit(127);
    return real_start(shim_main, argc, ubp_av, init, fini, rtld_fini, stack_end);
}
