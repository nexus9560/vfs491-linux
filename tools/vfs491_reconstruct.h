/*
 * vfs491_reconstruct.h -- open-source DLI scanline decoder and 2-band
 *                         motion-compensated image reconstructor for the
 *                         Validity VFS491 (USB 138a:003d, flex_id 0x13).
 *
 * SPDX-License-Identifier: MIT
 *
 * Silicon geometry (from VFS4xx_12A flex descriptor, flex_id 0x13):
 *   - Resolution:       508 DPI (~20 px/mm), isotropic when resampled 1:1
 *   - Primary array:    200 pixels wide (descrambled cols 0..199)
 *   - Secondary array:   64 pixels wide (descrambled cols 200..263),
 *                       horizontally aligned with primary cols 68..131 and
 *                       vertically separated by 8.0 rows on the silicon die.
 *   - Raw polarity:     capacitive ridges read brighter than valleys; output
 *                       is inverted so ridges are dark (NBIS / libfprint).
 */

#ifndef VFS491_RECONSTRUCT_H
#define VFS491_RECONSTRUCT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define VFS491_DLI_HDR_LEN     8
#define VFS491_PRI_WIDTH       200
#define VFS491_SEC_WIDTH       64
#define VFS491_SCANLINE_WIDTH  (VFS491_PRI_WIDTH + VFS491_SEC_WIDTH) /* 264 */
#define VFS491_FRAME_FIRST_LEN 288
#define VFS491_FRAME_STD_LEN   272

#define VFS491_NAV_PRI_OFFSET  68     /* (200 - 64) / 2, per SecToPriMap */
#define VFS491_DIE_SEP_ROWS    8.0    /* dutyCycleInsDelSep8: 8-row die gap */
#define VFS491_TARGET_MAX_ROWS 300    /* standard output height cap */

struct vfs491_recon_opt {
    int max_out_rows;  /* 0 => default 300 */
    int min_out_rows;  /* 0 => default 80  */
    int invert;        /* <0 => auto/default 1 (capacitive bright->dark ridges) */
};

struct vfs491_recon_stats {
    int total_lines;
    int active_start;
    int active_lines;
    int swipe_dir;     /* +1 = primary-first (down), -1 = secondary-first (up) */
    double mean_lag;   /* average scanlines per 8-row die travel */
    double mean_ncc;   /* average peak normalized cross-correlation */
    double total_dy;   /* integrated physical travel in 508-DPI rows */
    double total_dx;   /* net lateral drift in 508-DPI columns */
};

/* Decode a decrypted EP 0x82 DLI scanline byte stream (288-byte initial 01 01
 * frame + 272-byte 01 fe frames, or concatenated 272/288-byte frames) into a
 * newly allocated buffer of `N * 264` descrambled pixels:
 *   row[0..199]   = primary 200-pixel scanline
 *   row[200..263] = secondary 64-pixel navigation scanline
 *
 * Returns the number of decoded 264-byte scanlines (>= 0), or -1 on OOM.
 * Caller frees `*rows_out` with free(). */
int vfs491_dli_decode(const uint8_t *stream, size_t stream_len,
                      uint8_t **rows_out);

/* Reconstruct a 508-DPI ridges-dark grayscale fingerprint image (`200 x H`)
 * from `n_lines` descrambled 264-byte scanlines (`lines` has length
 * `n_lines * 264`).
 *
 * Returns 0 on success (`*img_out` is heap-allocated `(*w_out) * (*h_out)`
 * bytes; caller frees with free()), or -1 if no usable swipe is present. */
int vfs491_reconstruct(const uint8_t *lines, int n_lines,
                       const struct vfs491_recon_opt *opt,
                       uint8_t **img_out, int *w_out, int *h_out,
                       struct vfs491_recon_stats *stats_out);

/* Convenience: decode a decrypted EP 0x82 stream and reconstruct in one step. */
int vfs491_reconstruct_from_pt(const uint8_t *pt, size_t pt_len,
                               const struct vfs491_recon_opt *opt,
                               uint8_t **img_out, int *w_out, int *h_out,
                               struct vfs491_recon_stats *stats_out);

/* Encode a single descrambled 264-byte scanline into wire DLI frame format
 * (inverse permutation, for hardware-free testing).  `out_frame` must hold at
 * least `first ? 288 : 272` bytes.  Returns frame byte length. */
int vfs491_dli_encode_line(const uint8_t row264[VFS491_SCANLINE_WIDTH],
                           uint16_t seq, int first, uint8_t *out_frame);

#ifdef __cplusplus
}
#endif

#endif /* VFS491_RECONSTRUCT_H */
