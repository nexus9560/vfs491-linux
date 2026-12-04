/*
 * vfs491_reconstruct_cli.c -- standalone CLI & self-test for the open VFS491
 *                             DLI decoder + 2-band motion reconstructor.
 *
 * Usage:
 *   vfs491_reconstruct IN.pt OUT.pgm          # decrypted EP 0x82 -> PGM
 *   vfs491_reconstruct --raw IN.raw OUT.pgm   # VFS491RAW1 -> PGM
 *   vfs491_reconstruct --selftest [DUMP_DIR]  # hardware-free 2-band test
 *
 * SPDX-License-Identifier: MIT
 */

#include "vfs491_reconstruct.h"

#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

static int write_pgm(const char *path, const uint8_t *img, int w, int h)
{
    FILE *f = fopen(path, "wb");
    if (!f)
        return -1;
    fprintf(f, "P5\n%d %d\n255\n", w, h);
    size_t n = (size_t)w * (size_t)h;
    int ok = (fwrite(img, 1, n, f) == n) ? 0 : -1;
    fclose(f);
    return ok;
}

static uint8_t *read_entire_file(const char *path, size_t *len_out)
{
    FILE *f = fopen(path, "rb");
    if (!f)
        return NULL;
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return NULL;
    }
    long sz = ftell(f);
    if (sz <= 0 || fseek(f, 0, SEEK_SET) != 0) {
        fclose(f);
        return NULL;
    }
    uint8_t *buf = (uint8_t *)malloc((size_t)sz);
    if (!buf) {
        fclose(f);
        return NULL;
    }
    if (fread(buf, 1, (size_t)sz, f) != (size_t)sz) {
        free(buf);
        fclose(f);
        return NULL;
    }
    fclose(f);
    *len_out = (size_t)sz;
    return buf;
}

/* Synthesize a realistic 508-DPI dermatoglyphic ridge field (240 x 360) with
 * core curvature and 28 topological phase dislocations (true bifurcations and
 * ridge endings for NBIS mindtct/bozorth3), capacitive bright-ridge polarity. */
struct synth_finger {
    int n_min;
    double mx[32];
    double my[32];
    int msign[32];
    double core_x;
    double core_y;
    double freq;
};

static uint32_t lcg_next(uint32_t *state)
{
    *state = (*state * 1664525U) + 1013904223U;
    return *state;
}

static void init_synth_finger(struct synth_finger *fp, uint32_t seed)
{
    uint32_t st = seed * 747796405U + 2891336453U;
    fp->core_x = 92.0 + (double)(lcg_next(&st) % 24U);
    fp->core_y = 155.0 + (double)(lcg_next(&st) % 30U);
    fp->freq = (2.0 * M_PI) / (9.2 + 0.8 * ((double)(lcg_next(&st) % 100U) / 100.0));
    fp->n_min = 26;
    for (int i = 0; i < fp->n_min; i++) {
        /* Spread minutiae across the 200x300 finger interior with >=18 px spacing. */
        for (int tries = 0; tries < 50; tries++) {
            double x = 34.0 + (double)(lcg_next(&st) % 132U);
            double y = 45.0 + (double)(lcg_next(&st) % 230U);
            int ok = 1;
            for (int j = 0; j < i; j++) {
                double dx = x - fp->mx[j], dy = y - fp->my[j];
                if (dx * dx + dy * dy < 18.0 * 18.0) {
                    ok = 0;
                    break;
                }
            }
            fp->mx[i] = x;
            fp->my[i] = y;
            if (ok)
                break;
        }
        fp->msign[i] = (lcg_next(&st) & 1U) ? 1 : -1;
    }
}

/* Evaluate capacitive sensor intensity at skin coordinate (x, y).
 * Ridges yield higher capacitance (brighter raw ADC values, ~165) than valleys (~85). */
static double eval_skin(const struct synth_finger *fp, double x, double y)
{
    /* Elliptical finger contact pad centered at (100, 175). */
    double nx = (x - 100.0) / 92.0;
    double ny = (y - 175.0) / 190.0;
    double r2 = nx * nx + ny * ny;
    if (r2 >= 1.0)
        return 0.0;
    double env = 1.0 - r2 * r2 * r2;

    /* Arch + loop-like base phase field + localized minutiae dislocations. */
    double dx_c = x - fp->core_x;
    double dy_c = y - fp->core_y;
    double arch = 24.0 * exp(-(dx_c * dx_c) / (2.0 * 46.0 * 46.0)) *
                  (1.0 / (1.0 + exp(-dy_c / 38.0)));
    double phase = fp->freq * (y + arch + 0.12 * dx_c);

    /* Core Poincare +1/2 loop twist + minutiae +/-2pi dislocations. */
    phase += 0.5 * atan2(dy_c, dx_c);
    for (int i = 0; i < fp->n_min; i++)
        phase += (double)fp->msign[i] * atan2(y - fp->my[i], x - fp->mx[i]);

    double ridge = cos(phase);
    /* Sharpen ridge profile slightly like real epidermal ridges. */
    double shaped = tanh(1.6 * ridge);
    return env * (38.0 * shaped + 10.0);
}

/* Simulate a variable-speed, laterally drifting swipe across the VFS491's
 * 2-band silicon die (primary 200 px at Y, secondary 64 px at Y - 8.0) and
 * encode into scrambled 288B/272B DLI wire frames. */
static uint8_t *simulate_dli_swipe(const struct synth_finger *fp,
                                   double v_start, double v_end,
                                   double lateral_drift, double y_offset,
                                   int swipe_dir, size_t *stream_len_out,
                                   int *n_frames_out)
{
    uint8_t col_gain[VFS491_SCANLINE_WIDTH];
    uint32_t st = 0x138a003dU;
    for (int c = 0; c < VFS491_PRI_WIDTH; c++)
        col_gain[c] = (uint8_t)(108 + (int)(lcg_next(&st) % 36U));
    /* Secondary array has a distinct DC offset/gain on real silicon. */
    for (int c = VFS491_PRI_WIDTH; c < VFS491_SCANLINE_WIDTH; c++)
        col_gain[c] = (uint8_t)(126 + (int)(lcg_next(&st) % 32U));

    size_t cap = 4096 * VFS491_FRAME_FIRST_LEN;
    uint8_t *stream = (uint8_t *)malloc(cap);
    if (!stream)
        return NULL;

    size_t pos = 0;
    uint16_t seq = 1;
    int frames = 0;

    /* 30 empty-sensor baseline scanlines before finger touch. */
    uint8_t row[VFS491_SCANLINE_WIDTH];
    for (int i = 0; i < 30; i++) {
        for (int c = 0; c < VFS491_SCANLINE_WIDTH; c++)
            row[c] = col_gain[c];
        pos += (size_t)vfs491_dli_encode_line(row, seq++, frames == 0,
                                              stream + pos);
        frames++;
    }

    double y = (swipe_dir > 0) ? (5.0 + y_offset) : (325.0 + y_offset);
    while ((swipe_dir > 0 && y < 325.0 + y_offset) ||
           (swipe_dir < 0 && y > 5.0 + y_offset)) {
        double prog = (swipe_dir > 0)
                          ? ((y - (5.0 + y_offset)) / 320.0)
                          : (((325.0 + y_offset) - y) / 320.0);
        if (prog < 0.0)
            prog = 0.0;
        if (prog > 1.0)
            prog = 1.0;

        /* Smooth non-uniform velocity profile + sinusoidal speed wobble. */
        double speed = (1.0 - prog) * v_start + prog * v_end +
                       0.12 * sin(2.0 * M_PI * prog * 2.5);
        if (speed < 0.22)
            speed = 0.22;

        double x_off = lateral_drift * sin(M_PI * prog) +
                       lateral_drift * 0.5 * (prog - 0.5);

        /* Primary sensor line sits at skin coordinate y; secondary 64-px line
         * sits 8.0 rows behind on the silicon die (`y - 8.0` in skin coords). */
        double y_pri = y;
        double y_sec = y - VFS491_DIE_SEP_ROWS;

        for (int x = 0; x < VFS491_PRI_WIDTH; x++) {
            double v = (double)col_gain[x] + eval_skin(fp, (double)x + x_off, y_pri);
            if (v < 0.0) v = 0.0;
            if (v > 255.0) v = 255.0;
            row[x] = (uint8_t)(v + 0.5);
        }
        for (int s = 0; s < VFS491_SEC_WIDTH; s++) {
            double x = (double)(VFS491_NAV_PRI_OFFSET + s);
            /* Secondary amplifier gain ~0.85x of primary. */
            double v = (double)col_gain[VFS491_PRI_WIDTH + s] +
                       0.85 * eval_skin(fp, x + x_off, y_sec);
            if (v < 0.0) v = 0.0;
            if (v > 255.0) v = 255.0;
            row[VFS491_PRI_WIDTH + s] = (uint8_t)(v + 0.5);
        }

        if (pos + VFS491_FRAME_FIRST_LEN > cap)
            break;
        pos += (size_t)vfs491_dli_encode_line(row, seq++, frames == 0,
                                              stream + pos);
        frames++;
        y += (swipe_dir > 0) ? speed : -speed;
    }

    /* 25 trailing empty scanlines after finger lift. */
    for (int i = 0; i < 25 && pos + VFS491_FRAME_FIRST_LEN <= cap; i++) {
        for (int c = 0; c < VFS491_SCANLINE_WIDTH; c++)
            row[c] = col_gain[c];
        pos += (size_t)vfs491_dli_encode_line(row, seq++, 0, stream + pos);
        frames++;
    }

    *stream_len_out = pos;
    *n_frames_out = frames;
    return stream;
}

static int run_selftest(const char *dump_dir)
{
    struct synth_finger finger_a, finger_b;
    init_synth_finger(&finger_a, 101U);
    init_synth_finger(&finger_b, 202U);

    size_t len_a1 = 0, len_a2 = 0, len_a3 = 0, len_b1 = 0;
    int nf_a1 = 0, nf_a2 = 0, nf_a3 = 0, nf_b1 = 0;

    /* Swipe A1: slow accelerating downward swipe (+4.5 px lateral drift). */
    uint8_t *s_a1 = simulate_dli_swipe(&finger_a, 0.34, 0.72, +4.5, 0.0, +1,
                                       &len_a1, &nf_a1);
    /* Swipe A2: ~2x faster decelerating downward swipe (-4.0 px drift, +8px y). */
    uint8_t *s_a2 = simulate_dli_swipe(&finger_a, 1.18, 0.52, -4.0, 8.0, +1,
                                       &len_a2, &nf_a2);
    /* Swipe A3: upward reverse-direction swipe (+2.5 px drift). */
    uint8_t *s_a3 = simulate_dli_swipe(&finger_a, 0.55, 0.90, +2.5, 4.0, -1,
                                       &len_a3, &nf_a3);
    /* Swipe B1: impostor finger. */
    uint8_t *s_b1 = simulate_dli_swipe(&finger_b, 0.48, 0.80, +2.0, 0.0, +1,
                                       &len_b1, &nf_b1);

    uint8_t *img_a1 = NULL, *img_a2 = NULL, *img_a3 = NULL, *img_b1 = NULL;
    int w1 = 0, h1 = 0, w2 = 0, h2 = 0, w3 = 0, h3 = 0, wb = 0, hb = 0;
    struct vfs491_recon_stats st1, st2, st3, stb;

    int rc1 = vfs491_reconstruct_from_pt(s_a1, len_a1, NULL, &img_a1, &w1, &h1, &st1);
    int rc2 = vfs491_reconstruct_from_pt(s_a2, len_a2, NULL, &img_a2, &w2, &h2, &st2);
    int rc3 = vfs491_reconstruct_from_pt(s_a3, len_a3, NULL, &img_a3, &w3, &h3, &st3);
    int rcb = vfs491_reconstruct_from_pt(s_b1, len_b1, NULL, &img_b1, &wb, &hb, &stb);

    int fail = 0;
    if (rc1 != 0 || rc2 != 0 || rc3 != 0 || rcb != 0) {
        fprintf(stderr, "FAIL: reconstruction returned non-zero (%d,%d,%d,%d)\n",
                rc1, rc2, rc3, rcb);
        fail = 1;
    } else {
        printf("A1 (slow, %3d lines): %dx%d dir=%+d lag=%.2f ncc=%.3f dy=%.1f dx=%+.1f\n",
               nf_a1, w1, h1, st1.swipe_dir, st1.mean_lag, st1.mean_ncc,
               st1.total_dy, st1.total_dx);
        printf("A2 (fast, %3d lines): %dx%d dir=%+d lag=%.2f ncc=%.3f dy=%.1f dx=%+.1f\n",
               nf_a2, w2, h2, st2.swipe_dir, st2.mean_lag, st2.mean_ncc,
               st2.total_dy, st2.total_dx);
        printf("A3 (up,   %3d lines): %dx%d dir=%+d lag=%.2f ncc=%.3f dy=%.1f dx=%+.1f\n",
               nf_a3, w3, h3, st3.swipe_dir, st3.mean_lag, st3.mean_ncc,
               st3.total_dy, st3.total_dx);
        printf("B1 (imp,  %3d lines): %dx%d dir=%+d lag=%.2f ncc=%.3f dy=%.1f dx=%+.1f\n",
               nf_b1, wb, hb, stb.swipe_dir, stb.mean_lag, stb.mean_ncc,
               stb.total_dy, stb.total_dx);

        /* Despite a ~1.6x difference in raw frame count (nf_a1 vs nf_a2) and a
         * reversed swipe direction (A3), integrated physical travel total_dy
         * across all three swipes of Finger A must agree closely! */
        if (fabs(st1.total_dy - st2.total_dy) > 20.0 ||
            fabs(st1.total_dy - st3.total_dy) > 20.0) {
            fprintf(stderr, "FAIL: cross-swipe travel mismatch "
                            "(%.1f, %.1f, %.1f)\n",
                    st1.total_dy, st2.total_dy, st3.total_dy);
            fail = 1;
        }
        if (st1.swipe_dir != +1 || st2.swipe_dir != +1 || st3.swipe_dir != -1) {
            fprintf(stderr, "FAIL: swipe direction detection wrong (%d,%d,%d)\n",
                    st1.swipe_dir, st2.swipe_dir, st3.swipe_dir);
            fail = 1;
        }
        if (w1 != 200 || h1 < 280 || w2 != 200 || h2 < 280) {
            fprintf(stderr, "FAIL: unexpected output dims %dx%d / %dx%d\n",
                    w1, h1, w2, h2);
            fail = 1;
        }

        if (dump_dir && *dump_dir) {
            char p[512];
            snprintf(p, sizeof(p), "%s/fingerA_slow.pgm", dump_dir);
            write_pgm(p, img_a1, w1, h1);
            snprintf(p, sizeof(p), "%s/fingerA_fast.pgm", dump_dir);
            write_pgm(p, img_a2, w2, h2);
            snprintf(p, sizeof(p), "%s/fingerA_up.pgm", dump_dir);
            write_pgm(p, img_a3, w3, h3);
            snprintf(p, sizeof(p), "%s/fingerB_imp.pgm", dump_dir);
            write_pgm(p, img_b1, wb, hb);
        }
    }

    free(s_a1); free(s_a2); free(s_a3); free(s_b1);
    free(img_a1); free(img_a2); free(img_a3); free(img_b1);

    if (!fail)
        printf("reconstruct_selftest: PASS\n");
    return fail ? 1 : 0;
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--selftest") == 0)
        return run_selftest(argc >= 3 ? argv[2] : NULL);

    int raw_mode = 0;
    int argi = 1;
    if (argi < argc && strcmp(argv[argi], "--raw") == 0) {
        raw_mode = 1;
        argi++;
    }
    if (argc - argi != 2) {
        fprintf(stderr,
                "usage:\n"
                "  %s [--raw] IN.{pt|raw} OUT.pgm\n"
                "  %s --selftest [DUMP_DIR]\n",
                argv[0], argv[0]);
        return 2;
    }

    size_t in_len = 0;
    uint8_t *in_buf = read_entire_file(argv[argi], &in_len);
    if (!in_buf) {
        fprintf(stderr, "cannot read %s\n", argv[argi]);
        return 1;
    }

    uint8_t *img = NULL;
    int w = 0, h = 0;
    struct vfs491_recon_stats st;
    memset(&st, 0, sizeof(st));
    int rc = -1;

    if (raw_mode || (in_len > 18 && memcmp(in_buf, "VFS491RAW1", 10) == 0)) {
        if (in_len <= 18) {
            free(in_buf);
            fprintf(stderr, "short VFS491RAW1 file\n");
            return 1;
        }
        uint32_t rw = 0, rh = 0;
        memcpy(&rw, in_buf + 10, 4);
        memcpy(&rh, in_buf + 14, 4);
        if (rw != VFS491_SCANLINE_WIDTH ||
            18ULL + (uint64_t)rw * rh > in_len) {
            free(in_buf);
            fprintf(stderr, "invalid VFS491RAW1 dimensions %ux%u\n", rw, rh);
            return 1;
        }
        rc = vfs491_reconstruct(in_buf + 18, (int)rh, NULL, &img, &w, &h, &st);
    } else {
        rc = vfs491_reconstruct_from_pt(in_buf, in_len, NULL, &img, &w, &h, &st);
    }
    free(in_buf);

    if (rc != 0 || !img) {
        fprintf(stderr, "reconstruction failed (swipe too short or unaligned)\n");
        return 10;
    }

    if (write_pgm(argv[argi + 1], img, w, h) != 0) {
        free(img);
        fprintf(stderr, "cannot write %s\n", argv[argi + 1]);
        return 1;
    }
    printf("reconstructed %dx%d -> %s (lines=%d active=%d dir=%+d lag=%.2f ncc=%.3f dy=%.1f)\n",
           w, h, argv[argi + 1], st.total_lines, st.active_lines,
           st.swipe_dir, st.mean_lag, st.mean_ncc, st.total_dy);
    free(img);
    return 0;
}
