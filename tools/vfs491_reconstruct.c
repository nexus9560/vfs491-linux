/*
 * vfs491_reconstruct.c -- open-source DLI scanline decoder and 2-band
 *                         motion-compensated image reconstructor for the
 *                         Validity VFS491 (USB 138a:003d, flex_id 0x13).
 *
 * SPDX-License-Identifier: MIT
 */

#include "vfs491_reconstruct.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>

/* VFS4xx_12A timeslot permutation: out[descramble[i]] = wire_pixel[i].
 * Wire 0..199   -> primary array cols 199..0
 * Wire 200..263 -> secondary 64-px navigation array cols 200..263 */
static const uint16_t vfs491_perm[VFS491_SCANLINE_WIDTH] = {
#include "standalone/vfs491_descramble_body.inc"
};

static int is_dli_hdr(const uint8_t *p, size_t rem)
{
    if (rem < VFS491_DLI_HDR_LEN)
        return 0;
    if (p[0] != 0x01)
        return 0;
    if (p[1] != 0x01 && p[1] != 0xfe)
        return 0;
    if (p[7] != 0x00)
        return 0;
    return 1;
}

static size_t pick_frame_step(const uint8_t *s, size_t len, size_t pos)
{
    size_t rem = len - pos;
    const uint8_t *p = s + pos;
    uint16_t seq = (uint16_t)(p[2] | ((uint16_t)p[3] << 8));
    uint16_t next_seq = (uint16_t)(seq + 1U);

    /* First-of-swipe 01 01 frames are 288 B; normal 01 fe frames are 272 B
     * (288 B in legacy unencrypted raw reads). Check exact seq+1 continuity
     * first so random 01 fe bytes in pixel payloads never cause drift. */
    const size_t cands[2] = {
        (p[1] == 0x01) ? VFS491_FRAME_FIRST_LEN : VFS491_FRAME_STD_LEN,
        (p[1] == 0x01) ? VFS491_FRAME_STD_LEN   : VFS491_FRAME_FIRST_LEN,
    };

    for (int pass = 0; pass < 2; pass++) {
        for (int k = 0; k < 2; k++) {
            size_t step = cands[k];
            if (rem < step)
                continue;
            if (rem == step)
                return step;
            if (is_dli_hdr(p + step, rem - step)) {
                uint16_t s2 = (uint16_t)(p[step + 2] |
                                         ((uint16_t)p[step + 3] << 8));
                if (pass == 0 && s2 == next_seq)
                    return step;
                if (pass == 1)
                    return step;
            }
        }
    }

    if (rem >= VFS491_FRAME_FIRST_LEN && p[1] == 0x01)
        return VFS491_FRAME_FIRST_LEN;
    if (rem >= VFS491_FRAME_STD_LEN)
        return VFS491_FRAME_STD_LEN;
    return 0;
}

int vfs491_dli_decode(const uint8_t *stream, size_t stream_len,
                      uint8_t **rows_out)
{
    if (!rows_out)
        return -1;
    *rows_out = NULL;
    if (!stream || stream_len < VFS491_FRAME_STD_LEN)
        return 0;

    size_t cap = (stream_len / VFS491_FRAME_STD_LEN) + 4;
    uint8_t *out = (uint8_t *)malloc(cap * VFS491_SCANLINE_WIDTH);
    if (!out)
        return -1;

    int nrows = 0;
    size_t pos = 0;
    while (pos + VFS491_FRAME_STD_LEN <= stream_len) {
        /* Skip the 272-byte `01 01 00 00 7f 7f 7f 7f` arming marker emitted at
         * the start of a live `02 10 01 00` stream before finger contact. */
        if (stream[pos] == 0x01 && stream[pos + 1] == 0x01 &&
            stream[pos + 4] == 0x7f && stream[pos + 7] == 0x7f) {
            pos += VFS491_FRAME_STD_LEN;
            continue;
        }
        if (!is_dli_hdr(stream + pos, stream_len - pos)) {
            pos++;
            continue;
        }
        size_t step = pick_frame_step(stream, stream_len, pos);
        if (step < VFS491_FRAME_STD_LEN || pos + step > stream_len)
            break;

        const uint8_t *hdr = stream + pos;
        const uint8_t *pay = hdr + VFS491_DLI_HDR_LEN;
        uint8_t scale = hdr[6] & 0x0fU;
        uint8_t *dst = out + (size_t)nrows * VFS491_SCANLINE_WIDTH;

        if (scale == 4 && step >= VFS491_DLI_HDR_LEN + VFS491_SCANLINE_WIDTH / 2) {
            for (int i = 0; i < VFS491_SCANLINE_WIDTH; i += 2) {
                uint8_t b = pay[i >> 1];
                dst[vfs491_perm[i]]     = (uint8_t)(b & 0xf0U);
                dst[vfs491_perm[i + 1]] = (uint8_t)((b & 0x0fU) << 4);
            }
        } else {
            /* 8-bit direct mode (scale nibble 8, the VFS491/VFS495 default). */
            for (int i = 0; i < VFS491_SCANLINE_WIDTH; i++)
                dst[vfs491_perm[i]] = pay[i];
        }

        nrows++;
        pos += step;
    }

    if (nrows == 0) {
        free(out);
        return 0;
    }
    *rows_out = out;
    return nrows;
}

int vfs491_dli_encode_line(const uint8_t row264[VFS491_SCANLINE_WIDTH],
                           uint16_t seq, int first, uint8_t *out_frame)
{
    int len = first ? VFS491_FRAME_FIRST_LEN : VFS491_FRAME_STD_LEN;
    memset(out_frame, 0, (size_t)len);
    out_frame[0] = 0x01;
    out_frame[1] = first ? 0x01 : 0xfe;
    out_frame[2] = (uint8_t)(seq & 0xffU);
    out_frame[3] = (uint8_t)((seq >> 8) & 0xffU);
    out_frame[4] = first ? 0x04 : 0x0a;
    out_frame[5] = first ? 0x0f : 0x0a;
    out_frame[6] = first ? 0x08 : 0x18; /* low nibble 8 => 8-bit direct */
    out_frame[7] = 0x00;

    uint8_t *pay = out_frame + VFS491_DLI_HDR_LEN;
    for (int i = 0; i < VFS491_SCANLINE_WIDTH; i++)
        pay[i] = row264[vfs491_perm[i]];
    return len;
}

static double median5(double a, double b, double c, double d, double e)
{
    double v[5] = {a, b, c, d, e};
    for (int i = 0; i < 4; i++) {
        for (int j = i + 1; j < 5; j++) {
            if (v[j] < v[i]) {
                double t = v[i];
                v[i] = v[j];
                v[j] = t;
            }
        }
    }
    return v[2];
}

static double parabolic_offset(double ym1, double y0, double yp1)
{
    double denom = 2.0 * (ym1 - 2.0 * y0 + yp1);
    if (fabs(denom) < 1e-9)
        return 0.0;
    double d = (ym1 - yp1) / denom;
    if (d < -0.5)
        d = -0.5;
    if (d > 0.5)
        d = 0.5;
    return d;
}

/* 2D strip normalized cross-correlation over a `2*half_h + 1` x 64 patch
 * centered at scanlines `r_sec` (in `hp_sec`) and `r_pri` (in `hp_pri` at
 * column `col_pri`). Using a multi-line 2D strip instead of a single 1D row
 * resolves the aperture ambiguity on diagonal ridges and suppresses single-row
 * sensor noise. */
static double ncc_strip64(const float *hp_sec, const float *hp_pri,
                          int n_lines, int r_sec, int r_pri,
                          int col_pri, int half_h)
{
    double sum_a = 0.0, sum_b = 0.0;
    int cnt = 0;

    for (int dh = -half_h; dh <= half_h; dh += 2) {
        int rs = r_sec + dh;
        int rp = r_pri + dh;
        if (rs < 0 || rs >= n_lines || rp < 0 || rp >= n_lines)
            continue;
        const float *a = hp_sec + (size_t)rs * VFS491_SEC_WIDTH;
        const float *b = hp_pri + (size_t)rp * VFS491_PRI_WIDTH + col_pri;
        for (int i = 0; i < VFS491_SEC_WIDTH; i++) {
            sum_a += a[i];
            sum_b += b[i];
        }
        cnt += VFS491_SEC_WIDTH;
    }
    if (cnt < VFS491_SEC_WIDTH)
        return 0.0;

    double ma = sum_a / (double)cnt;
    double mb = sum_b / (double)cnt;
    double dot = 0.0, na = 0.0, nb = 0.0;

    for (int dh = -half_h; dh <= half_h; dh += 2) {
        int rs = r_sec + dh;
        int rp = r_pri + dh;
        if (rs < 0 || rs >= n_lines || rp < 0 || rp >= n_lines)
            continue;
        const float *a = hp_sec + (size_t)rs * VFS491_SEC_WIDTH;
        const float *b = hp_pri + (size_t)rp * VFS491_PRI_WIDTH + col_pri;
        for (int i = 0; i < VFS491_SEC_WIDTH; i++) {
            double va = a[i] - ma;
            double vb = b[i] - mb;
            dot += va * vb;
            na += va * va;
            nb += vb * vb;
        }
    }
    if (na < 32.0 || nb < 32.0)
        return 0.0;
    return dot / sqrt(na * nb);
}

/* Remove low-frequency shading along a scanline so NCC locks onto 6-14 px
 * ridge structure rather than broad finger-contact brightness. */
static void highpass_1d(const float *in, int w, int radius, float *out)
{
    double psum[VFS491_SCANLINE_WIDTH + 1];
    psum[0] = 0.0;
    for (int x = 0; x < w; x++)
        psum[x + 1] = psum[x] + in[x];
    for (int x = 0; x < w; x++) {
        int lo = x - radius;
        int hi = x + radius + 1;
        if (lo < 0)
            lo = 0;
        if (hi > w)
            hi = w;
        float smooth = (float)((psum[hi] - psum[lo]) / (double)(hi - lo));
        out[x] = in[x] - smooth;
    }
}

int vfs491_reconstruct(const uint8_t *lines, int n_lines,
                       const struct vfs491_recon_opt *opt,
                       uint8_t **img_out, int *w_out, int *h_out,
                       struct vfs491_recon_stats *stats_out)
{
    if (!lines || !img_out || !w_out || !h_out || n_lines < 24)
        return -1;
    *img_out = NULL;
    *w_out = 0;
    *h_out = 0;

    const int max_out_rows = (opt && opt->max_out_rows > 0)
                                 ? opt->max_out_rows
                                 : VFS491_TARGET_MAX_ROWS;
    const int min_out_rows = (opt && opt->min_out_rows > 0)
                                 ? opt->min_out_rows
                                 : 64;
    const int do_invert = (opt && opt->invert >= 0) ? opt->invert : 1;

    /* 1. Estimate per-column fixed sensor pattern.
     * Rows where the finger is absent have minimal temporal change relative to
     * neighboring rows; if enough quiet rows exist, average them as the true
     * empty-sensor baseline, otherwise fall back to the full-swipe column mean. */
    double *temp_diff = (double *)calloc((size_t)n_lines, sizeof(double));
    float *clean = (float *)malloc((size_t)n_lines * VFS491_SCANLINE_WIDTH *
                                   sizeof(float));
    if (!temp_diff || !clean) {
        free(temp_diff);
        free(clean);
        return -1;
    }

    double max_tdiff = 0.0;
    for (int r = 0; r < n_lines; r++) {
        int r_other = (r + 8 < n_lines) ? (r + 8) : (r >= 8 ? r - 8 : 0);
        const uint8_t *a = lines + (size_t)r * VFS491_SCANLINE_WIDTH;
        const uint8_t *b = lines + (size_t)r_other * VFS491_SCANLINE_WIDTH;
        int sum = 0;
        for (int x = 16; x < VFS491_PRI_WIDTH - 16; x++)
            sum += abs((int)a[x] - (int)b[x]);
        temp_diff[r] = (double)sum / (double)(VFS491_PRI_WIDTH - 32);
        if (temp_diff[r] > max_tdiff)
            max_tdiff = temp_diff[r];
    }

    double base[VFS491_SCANLINE_WIDTH];
    memset(base, 0, sizeof(base));
    int quiet_cnt = 0;
    double quiet_thr = (max_tdiff > 6.0) ? (0.22 * max_tdiff) : -1.0;
    for (int r = 0; r < n_lines; r++) {
        if (temp_diff[r] <= quiet_thr) {
            const uint8_t *row = lines + (size_t)r * VFS491_SCANLINE_WIDTH;
            for (int c = 0; c < VFS491_SCANLINE_WIDTH; c++)
                base[c] += row[c];
            quiet_cnt++;
        }
    }
    if (quiet_cnt >= 12) {
        for (int c = 0; c < VFS491_SCANLINE_WIDTH; c++)
            base[c] /= (double)quiet_cnt;
    } else {
        memset(base, 0, sizeof(base));
        for (int r = 0; r < n_lines; r++) {
            const uint8_t *row = lines + (size_t)r * VFS491_SCANLINE_WIDTH;
            for (int c = 0; c < VFS491_SCANLINE_WIDTH; c++)
                base[c] += row[c];
        }
        for (int c = 0; c < VFS491_SCANLINE_WIDTH; c++)
            base[c] /= (double)n_lines;
    }

    for (int r = 0; r < n_lines; r++) {
        const uint8_t *src = lines + (size_t)r * VFS491_SCANLINE_WIDTH;
        float *dst = clean + (size_t)r * VFS491_SCANLINE_WIDTH;
        for (int c = 0; c < VFS491_SCANLINE_WIDTH; c++)
            dst[c] = (float)((double)src[c] - base[c]);
    }
    free(temp_diff);

    /* 2. Build ridge-band high-passed arrays for correlation + ridge energy. */
    float *hp_pri = (float *)malloc((size_t)n_lines * VFS491_PRI_WIDTH * sizeof(float));
    float *hp_sec = (float *)malloc((size_t)n_lines * VFS491_SEC_WIDTH * sizeof(float));
    double *energy = (double *)calloc((size_t)n_lines, sizeof(double));
    double *energy_s = (double *)calloc((size_t)n_lines, sizeof(double));
    if (!hp_pri || !hp_sec || !energy || !energy_s) {
        free(clean);
        free(hp_pri);
        free(hp_sec);
        free(energy);
        free(energy_s);
        return -1;
    }

    for (int r = 0; r < n_lines; r++) {
        const float *row = clean + (size_t)r * VFS491_SCANLINE_WIDTH;
        float *hp_p = hp_pri + (size_t)r * VFS491_PRI_WIDTH;
        float *hp_s = hp_sec + (size_t)r * VFS491_SEC_WIDTH;
        highpass_1d(row, VFS491_PRI_WIDTH, 7, hp_p);
        highpass_1d(row + VFS491_PRI_WIDTH, VFS491_SEC_WIDTH, 7, hp_s);

        double e = 0.0;
        for (int x = 20; x < VFS491_PRI_WIDTH - 20; x++)
            e += fabs((double)hp_p[x]);
        energy[r] = e / (double)(VFS491_PRI_WIDTH - 40);
    }

    /* Boxcar-smooth per-line ridge energy (radius 10) and select active run. */
    double min_e = 1e30, max_e = 0.0;
    for (int r = 0; r < n_lines; r++) {
        int lo = (r - 10 < 0) ? 0 : (r - 10);
        int hi = (r + 11 > n_lines) ? n_lines : (r + 11);
        double s = 0.0;
        for (int k = lo; k < hi; k++)
            s += energy[k];
        energy_s[r] = s / (double)(hi - lo);
        if (energy_s[r] < min_e)
            min_e = energy_s[r];
        if (energy_s[r] > max_e)
            max_e = energy_s[r];
    }

    int act0 = 0, act1 = n_lines;
    if (max_e > min_e + 1.5) {
        double thr = min_e + 0.30 * (max_e - min_e);
        uint8_t *on = (uint8_t *)calloc((size_t)n_lines, 1);
        if (on) {
            for (int r = 0; r < n_lines; r++)
                on[r] = (energy_s[r] >= thr) ? 1 : 0;
            /* Bridge brief (<100-line) contact dips inside one swipe. */
            for (int r = 0; r < n_lines;) {
                if (!on[r]) {
                    int j = r;
                    while (j < n_lines && !on[j])
                        j++;
                    if (r > 0 && j < n_lines && (j - r) <= 100) {
                        for (int k = r; k < j; k++)
                            on[k] = 1;
                    }
                    r = j;
                } else {
                    r++;
                }
            }
            int best_lo = 0, best_hi = 0;
            for (int r = 0; r < n_lines;) {
                if (on[r]) {
                    int j = r;
                    while (j < n_lines && on[j])
                        j++;
                    if (j - r > best_hi - best_lo) {
                        best_lo = r;
                        best_hi = j;
                    }
                    r = j;
                } else {
                    r++;
                }
            }
            if (best_hi - best_lo >= 24) {
                act0 = (best_lo > 8) ? (best_lo - 8) : 0;
                act1 = (best_hi + 8 < n_lines) ? (best_hi + 8) : n_lines;
            }
            free(on);
        }
    }
    int act_len = act1 - act0;
    if (act_len < 24) {
        free(clean);
        free(hp_pri);
        free(hp_sec);
        free(energy);
        free(energy_s);
        return -1;
    }

    /* 3. Determine swipe direction (+1: primary hit before secondary;
     *    -1: secondary hit before primary) from interior sample lines, and
     *    seed initial lag from the median high-confidence probe. */
    const int max_lag = 48;
    const int max_dx = 3;
    const int strip_hh = 2; /* 3-row strided 2D strip (dh = -2, 0, +2) */
    double score_pos = 0.0, score_neg = 0.0;
    double probe_lags_pos[40], probe_lags_neg[40];
    int n_pos_lags = 0, n_neg_lags = 0;
    int n_probes = (act_len < 48) ? 12 : 32;
    for (int p = 0; p < n_probes; p++) {
        /* Sample interior 15%..85% of active run where both bands have skin. */
        int r = act0 + (act_len * 15) / 100 +
                ((p + 1) * (act_len * 70 / 100)) / (n_probes + 2);
        double best_p = 0.0, best_n = 0.0;
        int lp = 12, ln = 12;
        for (int lag = 2; lag <= max_lag; lag++) {
            if (r - lag >= act0) {
                for (int dx = -2; dx <= 2; dx++) {
                    double c = ncc_strip64(hp_sec, hp_pri, n_lines, r, r - lag,
                                           VFS491_NAV_PRI_OFFSET + dx, strip_hh);
                    if (c > best_p) {
                        best_p = c;
                        lp = lag;
                    }
                }
            }
            if (r + lag < act1) {
                for (int dx = -2; dx <= 2; dx++) {
                    double c = ncc_strip64(hp_sec, hp_pri, n_lines, r, r + lag,
                                           VFS491_NAV_PRI_OFFSET + dx, strip_hh);
                    if (c > best_n) {
                        best_n = c;
                        ln = lag;
                    }
                }
            }
        }
        score_pos += best_p;
        score_neg += best_n;
        if (best_p > 0.45 && n_pos_lags < 40)
            probe_lags_pos[n_pos_lags++] = (double)lp;
        if (best_n > 0.45 && n_neg_lags < 40)
            probe_lags_neg[n_neg_lags++] = (double)ln;
    }
    int swipe_dir = (score_neg > score_pos + 0.25) ? -1 : 1;

    /* Compute secondary-band ridge energy threshold so leading/trailing lines
     * where the secondary array has not yet touched skin are interpolated
     * rather than locked onto empty baseline noise. */
    double max_sec_e = 0.0;
    double *sec_energy = (double *)calloc((size_t)n_lines, sizeof(double));
    if (sec_energy) {
        for (int r = act0; r < act1; r++) {
            const float *hs = hp_sec + (size_t)r * VFS491_SEC_WIDTH;
            double se = 0.0;
            for (int i = 4; i < VFS491_SEC_WIDTH - 4; i++)
                se += fabs((double)hs[i]);
            sec_energy[r] = se / (double)(VFS491_SEC_WIDTH - 8);
            if (sec_energy[r] > max_sec_e)
                max_sec_e = sec_energy[r];
        }
    }
    double sec_thr = 0.22 * max_sec_e;

    /* 4. Per-scanline 2-band (lag, dx) estimation across the active run. */
    double *raw_dy = (double *)calloc((size_t)act_len, sizeof(double));
    double *raw_dx = (double *)calloc((size_t)act_len, sizeof(double));
    double *raw_q  = (double *)calloc((size_t)act_len, sizeof(double));
    if (!raw_dy || !raw_dx || !raw_q || !sec_energy) {
        free(clean);
        free(hp_pri);
        free(hp_sec);
        free(energy);
        free(energy_s);
        free(sec_energy);
        free(raw_dy);
        free(raw_dx);
        free(raw_q);
        return -1;
    }

    double prev_lag = 12.0;
    {
        double *pl = (swipe_dir > 0) ? probe_lags_pos : probe_lags_neg;
        int np = (swipe_dir > 0) ? n_pos_lags : n_neg_lags;
        if (np > 0) {
            double s = 0.0;
            for (int i = 0; i < np; i++)
                s += pl[i];
            prev_lag = s / (double)np;
        }
    }
    int prev_dx = 0;
    double lag_grid[64];

    for (int idx = 0; idx < act_len; idx++) {
        int r = act0 + idx;

        /* Skip correlation when secondary array has no finger ridges yet. */
        if (sec_energy[r] < sec_thr) {
            raw_dy[idx] = -1.0;
            raw_dx[idx] = 0.0;
            raw_q[idx] = 0.0;
            continue;
        }

        /* Direct 1-row correlation between primary[r-1] and primary[r] for pause. */
        double adj_corr = 0.0;
        if (r > 0) {
            const float *p0 = hp_pri + (size_t)(r - 1) * VFS491_PRI_WIDTH +
                              VFS491_NAV_PRI_OFFSET;
            const float *p1 = hp_pri + (size_t)r * VFS491_PRI_WIDTH +
                              VFS491_NAV_PRI_OFFSET;
            double dot = 0.0, n0 = 0.0, n1 = 0.0;
            for (int i = 0; i < VFS491_SEC_WIDTH; i++) {
                dot += (double)p0[i] * p1[i];
                n0  += (double)p0[i] * p0[i];
                n1  += (double)p1[i] * p1[i];
            }
            adj_corr = (n0 > 16.0 && n1 > 16.0) ? (dot / sqrt(n0 * n1)) : 0.0;
        }

        double best_val = -1.0;
        int best_lag = 8;
        int best_dx = 0;

        for (int lag = 3; lag <= max_lag; lag++) {
            int rp = (swipe_dir > 0) ? (r - lag) : (r + lag);
            lag_grid[lag] = -1.0;
            if (rp < act0 || rp >= act1)
                continue;

            double row_best = -1.0;
            int row_dx = 0;
            for (int dx = -max_dx; dx <= max_dx; dx++) {
                double c = ncc_strip64(hp_sec, hp_pri, n_lines, r, rp,
                                       VFS491_NAV_PRI_OFFSET + dx, strip_hh);
                /* Gentle bezel-grooved dx prior + lag continuity prevents
                 * diagonal-ridge aperture drift and 1-period aliasing. */
                double pen = 0.003 * fabs((double)lag - prev_lag) +
                             0.008 * abs(dx - prev_dx) +
                             0.018 * (double)(dx * dx);
                double adj = c - pen;
                if (adj > row_best) {
                    row_best = adj;
                    row_dx = dx;
                }
            }
            lag_grid[lag] = row_best;
            if (row_best > best_val) {
                best_val = row_best;
                best_lag = lag;
                best_dx = row_dx;
            }
        }

        /* Re-evaluate true unpenalized NCC and parabolic sub-line/sub-col peak. */
        int rp_best = (swipe_dir > 0) ? (r - best_lag) : (r + best_lag);
        double true_ncc = 0.0;
        double sub_lag = (double)best_lag;
        double sub_dx = (double)best_dx;

        if (rp_best >= 0 && rp_best < n_lines) {
            true_ncc = ncc_strip64(hp_sec, hp_pri, n_lines, r, rp_best,
                                   VFS491_NAV_PRI_OFFSET + best_dx, strip_hh);

            if (best_lag > 1 && best_lag < max_lag &&
                lag_grid[best_lag - 1] > -0.5 && lag_grid[best_lag + 1] > -0.5) {
                sub_lag += parabolic_offset(lag_grid[best_lag - 1],
                                            lag_grid[best_lag],
                                            lag_grid[best_lag + 1]);
            }
            if (best_dx > -max_dx && best_dx < max_dx) {
                double cm1 = ncc_strip64(hp_sec, hp_pri, n_lines, r, rp_best,
                                         VFS491_NAV_PRI_OFFSET + best_dx - 1,
                                         strip_hh) -
                             0.018 * (double)((best_dx - 1) * (best_dx - 1));
                double c0  = true_ncc - 0.018 * (double)(best_dx * best_dx);
                double cp1 = ncc_strip64(hp_sec, hp_pri, n_lines, r, rp_best,
                                         VFS491_NAV_PRI_OFFSET + best_dx + 1,
                                         strip_hh) -
                             0.018 * (double)((best_dx + 1) * (best_dx + 1));
                sub_dx += parabolic_offset(cm1, c0, cp1);
            }
        }

        if (sub_lag < 2.5)
            sub_lag = 2.5;

        if (adj_corr > 0.996 && true_ncc < 0.55) {
            /* Finger held completely stationary (>50 lines per 8 px). */
            raw_dy[idx] = 0.05;
            raw_dx[idx] = 0.0;
            raw_q[idx] = 0.65;
        } else if (true_ncc >= 0.60) {
            raw_dy[idx] = VFS491_DIE_SEP_ROWS / sub_lag;
            /* If swipe_dir > 0, sec[r] matched pri[r - lag] at +sub_dx, meaning
             * the finger shifted by -sub_dx over `sub_lag` scanlines; when
             * swipe_dir < 0, pri[r + lag] matched sec[r] at +sub_dx (+sub_dx). */
            double sign_x = (swipe_dir > 0) ? -1.0 : 1.0;
            raw_dx[idx] = (sign_x * sub_dx) / sub_lag;
            raw_q[idx] = true_ncc;
            prev_lag = 0.85 * prev_lag + 0.15 * sub_lag;
            prev_dx = best_dx;
        } else {
            raw_dy[idx] = -1.0; /* mark for neighbor interpolation */
            raw_dx[idx] = 0.0;
            raw_q[idx] = true_ncc;
        }
    }

    free(sec_energy);

    /* Fill low-NCC gaps from nearest valid neighbors (or fallback novelty). */
    int valid_ncc_cnt = 0;
    double sum_ncc = 0.0, sum_lag = 0.0;
    for (int i = 0; i < act_len; i++) {
        if (raw_dy[i] > 0.0 && raw_q[i] >= 0.60) {
            valid_ncc_cnt++;
            sum_ncc += raw_q[i];
            sum_lag += VFS491_DIE_SEP_ROWS / raw_dy[i];
        }
    }

    double fallback_dy = (valid_ncc_cnt > 0)
                             ? (VFS491_DIE_SEP_ROWS / (sum_lag / valid_ncc_cnt))
                             : 0.35;
    for (int i = 0; i < act_len; i++) {
        if (raw_dy[i] < 0.0) {
            int l = i - 1, h = i + 1;
            while (l >= 0 && raw_dy[l] < 0.0)
                l--;
            while (h < act_len && raw_dy[h] < 0.0)
                h++;
            if (l >= 0 && h < act_len) {
                double t = (double)(i - l) / (double)(h - l);
                raw_dy[i] = (1.0 - t) * raw_dy[l] + t * raw_dy[h];
                raw_dx[i] = (1.0 - t) * raw_dx[l] + t * raw_dx[h];
            } else if (l >= 0) {
                raw_dy[i] = raw_dy[l];
                raw_dx[i] = raw_dx[l];
            } else if (h < act_len) {
                raw_dy[i] = raw_dy[h];
                raw_dx[i] = raw_dx[h];
            } else {
                raw_dy[i] = fallback_dy;
                raw_dx[i] = 0.0;
            }
        }
    }

    /* 5-tap median + 5-tap smoothing (IRfinalizeYlagEstimates / Xlag). */
    double *filt_dy = (double *)calloc((size_t)act_len, sizeof(double));
    double *filt_dx = (double *)calloc((size_t)act_len, sizeof(double));
    double *pos_y   = (double *)calloc((size_t)act_len, sizeof(double));
    double *pos_x   = (double *)calloc((size_t)act_len, sizeof(double));
    if (!filt_dy || !filt_dx || !pos_y || !pos_x) {
        free(clean);
        free(hp_pri);
        free(hp_sec);
        free(energy);
        free(energy_s);
        free(raw_dy);
        free(raw_dx);
        free(raw_q);
        free(filt_dy);
        free(filt_dx);
        free(pos_y);
        free(pos_x);
        return -1;
    }

    for (int i = 0; i < act_len; i++) {
        int i0 = (i - 2 < 0) ? 0 : i - 2;
        int i1 = (i - 1 < 0) ? 0 : i - 1;
        int i3 = (i + 1 >= act_len) ? act_len - 1 : i + 1;
        int i4 = (i + 2 >= act_len) ? act_len - 1 : i + 2;
        filt_dy[i] = median5(raw_dy[i0], raw_dy[i1], raw_dy[i],
                             raw_dy[i3], raw_dy[i4]);
        filt_dx[i] = median5(raw_dx[i0], raw_dx[i1], raw_dx[i],
                             raw_dx[i3], raw_dx[i4]);
    }

    pos_y[0] = 0.0;
    pos_x[0] = 0.0;
    for (int i = 1; i < act_len; i++) {
        int lo = (i - 2 < 0) ? 0 : i - 2;
        int hi = (i + 3 > act_len) ? act_len : i + 3;
        double sy = 0.0, sx = 0.0;
        for (int k = lo; k < hi; k++) {
            sy += filt_dy[k];
            sx += filt_dx[k];
        }
        double dy = sy / (double)(hi - lo);
        double dx = sx / (double)(hi - lo);
        if (dy < 0.02)
            dy = 0.02;
        if (dy > 6.0)
            dy = 6.0;
        pos_y[i] = pos_y[i - 1] + dy;
        pos_x[i] = pos_x[i - 1] + dx;
    }

    double total_y = pos_y[act_len - 1];
    double total_x = pos_x[act_len - 1];

    /* Center cumulative X around the swipe midpoint and clamp extreme drift. */
    double mid_x = pos_x[act_len / 2];
    for (int i = 0; i < act_len; i++) {
        pos_x[i] -= mid_x;
        if (pos_x[i] < -24.0)
            pos_x[i] = -24.0;
        if (pos_x[i] > 24.0)
            pos_x[i] = 24.0;
    }

    int out_h = (int)floor(total_y) + 1;
    if (out_h < min_out_rows) {
        free(clean);
        free(hp_pri);
        free(hp_sec);
        free(energy);
        free(energy_s);
        free(raw_dy);
        free(raw_dx);
        free(raw_q);
        free(filt_dy);
        free(filt_dx);
        free(pos_y);
        free(pos_x);
        return -1;
    }

    /* If physical travel exceeds max_out_rows (300), select the 300-row window
     * with highest ridge energy so the core sits cleanly inside 200x300. */
    double y_start = 0.0;
    if (out_h > max_out_rows) {
        int full_h = out_h;
        double *row_e = (double *)calloc((size_t)full_h, sizeof(double));
        if (row_e) {
            int cur = 0;
            for (int y = 0; y < full_h; y++) {
                while (cur + 1 < act_len && pos_y[cur + 1] < (double)y)
                    cur++;
                row_e[y] = energy_s[act0 + cur];
            }
            double win = 0.0;
            for (int y = 0; y < max_out_rows; y++)
                win += row_e[y];
            double best_win = win;
            int best_y0 = 0;
            for (int y = 1; y + max_out_rows <= full_h; y++) {
                win += row_e[y + max_out_rows - 1] - row_e[y - 1];
                if (win > best_win) {
                    best_win = win;
                    best_y0 = y;
                }
            }
            y_start = (double)best_y0;
            free(row_e);
        }
        out_h = max_out_rows;
    }

    /* 5. Resample onto true 1:1 508-DPI silicon grid with anti-aliased vertical
     * integration (when oversampled) and sub-pixel lateral skew compensation. */
    const int out_w = VFS491_PRI_WIDTH;
    float *recon = (float *)calloc((size_t)out_h * out_w, sizeof(float));
    if (!recon) {
        free(clean);
        free(hp_pri);
        free(hp_sec);
        free(energy);
        free(energy_s);
        free(raw_dy);
        free(raw_dx);
        free(raw_q);
        free(filt_dy);
        free(filt_dx);
        free(pos_y);
        free(pos_x);
        return -1;
    }

    int cursor = 0;
    for (int ry = 0; ry < out_h; ry++) {
        double target_y = y_start + (double)ry;
        while (cursor + 1 < act_len && pos_y[cursor + 1] < target_y)
            cursor++;

        /* Average all input scanlines falling within [target_y - 0.5, target_y + 0.5]
         * when oversampled; otherwise linearly interpolate between cursor and cursor+1. */
        int i_lo = cursor;
        while (i_lo > 0 && pos_y[i_lo - 1] >= target_y - 0.5)
            i_lo--;
        int i_hi = cursor;
        while (i_hi + 1 < act_len && pos_y[i_hi + 1] <= target_y + 0.5)
            i_hi++;

        int dst_ry = (swipe_dir < 0) ? (out_h - 1 - ry) : ry;
        float *dst_row = recon + (size_t)dst_ry * out_w;

        if (i_hi > i_lo) {
            double wsum = 0.0;
            for (int k = i_lo; k <= i_hi; k++) {
                double w = 1.0 - fabs(pos_y[k] - target_y);
                if (w < 0.15)
                    w = 0.15;
                double x_shift = pos_x[k];
                const float *src = clean + (size_t)(act0 + k) * VFS491_SCANLINE_WIDTH;
                for (int x = 0; x < out_w; x++) {
                    double sx = (double)x - x_shift;
                    if (sx < 0.0)
                        sx = 0.0;
                    if (sx > (double)(out_w - 1))
                        sx = (double)(out_w - 1);
                    int x0 = (int)floor(sx);
                    int x1 = (x0 + 1 < out_w) ? (x0 + 1) : x0;
                    double fx = sx - (double)x0;
                    double v = (1.0 - fx) * src[x0] + fx * src[x1];
                    dst_row[x] += (float)(w * v);
                }
                wsum += w;
            }
            float inv = (float)(1.0 / wsum);
            for (int x = 0; x < out_w; x++)
                dst_row[x] *= inv;
        } else {
            int k0 = cursor;
            int k1 = (cursor + 1 < act_len) ? (cursor + 1) : cursor;
            double denom = pos_y[k1] - pos_y[k0];
            double fy = (denom > 1e-6) ? ((target_y - pos_y[k0]) / denom) : 0.0;
            if (fy < 0.0)
                fy = 0.0;
            if (fy > 1.0)
                fy = 1.0;
            double x_shift = (1.0 - fy) * pos_x[k0] + fy * pos_x[k1];
            const float *s0 = clean + (size_t)(act0 + k0) * VFS491_SCANLINE_WIDTH;
            const float *s1 = clean + (size_t)(act0 + k1) * VFS491_SCANLINE_WIDTH;

            for (int x = 0; x < out_w; x++) {
                double sx = (double)x - x_shift;
                if (sx < 0.0)
                    sx = 0.0;
                if (sx > (double)(out_w - 1))
                    sx = (double)(out_w - 1);
                int x0 = (int)floor(sx);
                int x1 = (x0 + 1 < out_w) ? (x0 + 1) : x0;
                double fx = sx - (double)x0;
                double v0 = (1.0 - fx) * s0[x0] + fx * s0[x1];
                double v1 = (1.0 - fx) * s1[x0] + fx * s1[x1];
                dst_row[x] = (float)((1.0 - fy) * v0 + fy * v1);
            }
        }
    }

    /* 6. Polarity inversion (capacitive ridges bright -> NBIS ridges dark) and
     * 2D integral-image local mean/stddev contrast enhancement. */
    if (do_invert) {
        for (int i = 0; i < out_h * out_w; i++)
            recon[i] = -recon[i];
    }

    int stride = out_w + 1;
    double *ii  = (double *)calloc((size_t)(out_h + 1) * stride, sizeof(double));
    double *ii2 = (double *)calloc((size_t)(out_h + 1) * stride, sizeof(double));
    uint8_t *out_img = (uint8_t *)malloc((size_t)out_h * out_w);
    if (!ii || !ii2 || !out_img) {
        free(clean);
        free(hp_pri);
        free(hp_sec);
        free(energy);
        free(energy_s);
        free(raw_dy);
        free(raw_dx);
        free(raw_q);
        free(filt_dy);
        free(filt_dx);
        free(pos_y);
        free(pos_x);
        free(recon);
        free(ii);
        free(ii2);
        free(out_img);
        return -1;
    }

    for (int y = 0; y < out_h; y++) {
        double rs = 0.0, rs2 = 0.0;
        for (int x = 0; x < out_w; x++) {
            double v = recon[y * out_w + x];
            rs += v;
            rs2 += v * v;
            ii[(y + 1) * stride + (x + 1)]  = ii[y * stride + (x + 1)] + rs;
            ii2[(y + 1) * stride + (x + 1)] = ii2[y * stride + (x + 1)] + rs2;
        }
    }

    const int win_r = 12; /* 25x25 local window (~2.5 ridge periods at 508 DPI) */
    for (int y = 0; y < out_h; y++) {
        int y0 = (y - win_r < 0) ? 0 : (y - win_r);
        int y1 = (y + win_r + 1 > out_h) ? out_h : (y + win_r + 1);
        for (int x = 0; x < out_w; x++) {
            int x0 = (x - win_r < 0) ? 0 : (x - win_r);
            int x1 = (x + win_r + 1 > out_w) ? out_w : (x + win_r + 1);
            double area = (double)((y1 - y0) * (x1 - x0));
            double sum = ii[y1 * stride + x1] - ii[y0 * stride + x1] -
                         ii[y1 * stride + x0] + ii[y0 * stride + x0];
            double sum2 = ii2[y1 * stride + x1] - ii2[y0 * stride + x1] -
                          ii2[y1 * stride + x0] + ii2[y0 * stride + x0];
            double mean = sum / area;
            double var = (sum2 / area) - mean * mean;
            if (var < 0.0)
                var = 0.0;
            double std = sqrt(var);

            /* Softly attenuate low-signal background/margins toward white (235)
             * so NBIS mindtct never extracts spurious minutiae from noise. */
            double presence = (std - 2.0) / 5.0;
            if (presence < 0.0)
                presence = 0.0;
            if (presence > 1.0)
                presence = 1.0;

            double norm = (recon[y * out_w + x] - mean) / (std + 3.5);
            if (norm < -2.2)
                norm = -2.2;
            if (norm > 2.2)
                norm = 2.2;
            double px_fg = 128.0 + (norm / 2.2) * 112.0;
            double px = presence * px_fg + (1.0 - presence) * 235.0;
            if (px < 0.0)
                px = 0.0;
            if (px > 255.0)
                px = 255.0;
            out_img[y * out_w + x] = (uint8_t)(px + 0.5);
        }
    }

    if (stats_out) {
        stats_out->total_lines = n_lines;
        stats_out->active_start = act0;
        stats_out->active_lines = act_len;
        stats_out->swipe_dir = swipe_dir;
        stats_out->mean_lag = (valid_ncc_cnt > 0) ? (sum_lag / valid_ncc_cnt) : 0.0;
        stats_out->mean_ncc = (valid_ncc_cnt > 0) ? (sum_ncc / valid_ncc_cnt) : 0.0;
        stats_out->total_dy = total_y;
        stats_out->total_dx = total_x;
    }

    free(clean);
    free(hp_pri);
    free(hp_sec);
    free(energy);
    free(energy_s);
    free(raw_dy);
    free(raw_dx);
    free(raw_q);
    free(filt_dy);
    free(filt_dx);
    free(pos_y);
    free(pos_x);
    free(recon);
    free(ii);
    free(ii2);

    *img_out = out_img;
    *w_out = out_w;
    *h_out = out_h;
    return 0;
}

int vfs491_reconstruct_from_pt(const uint8_t *pt, size_t pt_len,
                               const struct vfs491_recon_opt *opt,
                               uint8_t **img_out, int *w_out, int *h_out,
                               struct vfs491_recon_stats *stats_out)
{
    uint8_t *rows = NULL;
    int nrows = vfs491_dli_decode(pt, pt_len, &rows);
    if (nrows <= 0) {
        free(rows);
        return -1;
    }
    int rc = vfs491_reconstruct(rows, nrows, opt, img_out, w_out, h_out,
                                stats_out);
    free(rows);
    return rc;
}
