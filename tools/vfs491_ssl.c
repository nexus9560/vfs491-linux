/*
 * vfs491_ssl.c -- complete the VFS491 proprietary-SSLv3 handshake with our own code.
 *
 * Part of vfs491-linux.  Open source; no vendor code.
 *
 * This is the successor to vfs491_session.c.  Where that tool stopped after the
 * ServerHello, this one carries the handshake through to the sensor's Finished:
 *
 *   1. unlock           GET_VERSION/GET_START_INFO, upload the two 0x06 patches
 *                       (from files *you* supply), do the two 0x1f reads
 *   2. ClientHello      self-built, tunneled as 11 <u16 LE len> <record>
 *   3. ServerHello      raw TLS on ep 0x81 (ServerHello + CertificateRequest
 *                       + ServerHelloDone)
 *   4. client flight    Certificate + ClientKeyExchange + CertificateVerify(0x0f)
 *                       in one 16 record, then ChangeCipherSpec, then the
 *                       AES-256-CBC encrypted Finished, all in one 0x11 tunnel
 *   5. verify           decrypt the sensor's CCS/Finished with the server keys
 *
 * The crypto ports the byte-exact-validated VFS495 work (reference/vfs495-linux,
 * docs/SSL_PROTOCOL.md): RSA-2048 PKCS#1 v1.5 premaster, SSLv3 MD5/SHA1 PRF,
 * SSLv3 Finished with the sender label hashed as the raw LE int (0x434c4e54 ->
 * bytes 54 4e 4c 43), and the Validity record-MAC variant that omits the length.
 *
 * The sensor's flash partition holds several RSA keys.  The client
 * Certificate carries the *client* key (storage DataID 0xc) and is echoed back;
 * the ClientKeyExchange, however, is encrypted to the *server* key
 * (DataID 0xa) -- a DIFFERENT modulus.  Pass the client key with --pubkey and
 * the server key with --cke-key.  Nothing here writes to the sensor: patches
 * land in RAM only.
 *
 * Build:  make
 * Run:    sudo ./build/vfs491_ssl P1 P2 --pubkey CERT.bin --cke-key SERVER.bin [options]
 */

#include <libusb-1.0/libusb.h>

#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/rsa.h>
#include <openssl/pem.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <dirent.h>
#include <errno.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/un.h>

#include "vfs491_reconstruct.h"

#define VID 0x138a
#define PID 0x003d

#define EP_CMD_OUT  0x01
#define EP_CMD_IN   0x81
#define EP_IMAGE_IN 0x82

#define CMD_GET_VERSION      0x01
#define CMD_DOWNLOAD_PATCH   0x06
#define CMD_SSL_TUNNEL       0x11
#define CMD_GET_FINGER_STATE 0x17
#define CMD_GET_START_INFO   0x19
#define CMD_UNLOAD_PATCH     0x1a
#define CMD_SPI_READ         0x1f

#define TIMEOUT_MS 2000

/* --poll-debug: print the first few decrypted GetFingerState replies so the
 * finger-state encoding can be identified on hardware. */
static int g_poll_debug;
/* --ssl-debug: print every decrypted command reply during --ssl-app replay. */
static int g_ssl_debug;

#define MODLEN 256
#define TBUFSZ 262144

/* ------------------------------------------------------------------ utils */

static void hexdump(const char *prefix, const unsigned char *buf, int len)
{
	for (int i = 0; i < len; i += 16) {
		printf("%s%04x  ", prefix, i);
		for (int j = 0; j < 16; j++) {
			if (i + j < len)
				printf("%02x ", buf[i + j]);
			else
				printf("   ");
			if (j == 7)
				printf(" ");
		}
		printf(" |");
		for (int j = 0; j < 16 && i + j < len; j++) {
			unsigned char c = buf[i + j];
			printf("%c", (c >= 0x20 && c < 0x7f) ? c : '.');
		}
		printf("|\n");
	}
}

static unsigned char *read_file(const char *path, int *lenp)
{
	FILE *f = fopen(path, "rb");
	unsigned char *buf;
	long n;

	if (!f) {
		fprintf(stderr, "cannot open %s\n", path);
		return NULL;
	}
	fseek(f, 0, SEEK_END);
	n = ftell(f);
	fseek(f, 0, SEEK_SET);
	if (n <= 0) {
		fprintf(stderr, "%s is empty\n", path);
		fclose(f);
		return NULL;
	}
	buf = malloc((size_t)n);
	if (!buf || fread(buf, 1, (size_t)n, f) != (size_t)n) {
		fprintf(stderr, "cannot read %s\n", path);
		free(buf);
		fclose(f);
		return NULL;
	}
	fclose(f);
	*lenp = (int)n;
	return buf;
}

static int randbytes(unsigned char *out, int n)
{
	FILE *f = fopen("/dev/urandom", "rb");
	if (!f)
		return -1;
	if (fread(out, 1, (size_t)n, f) != (size_t)n) {
		fclose(f);
		return -1;
	}
	fclose(f);
	return 0;
}

/* The capture command carries a 110-byte "security params" blob:
 *
 *   06 00 6a 00 | key[32] | iv[32] | 00 x32 | 00 03 00 00 | len_code | 01
 *
 * where key/iv are fresh host-generated random bytes for THIS capture, the
 * 32-byte zero field is the (unused) signing key slot, 0x300 is the buffer
 * size and len_code is 1/2/4 for AES-128/192/256.  Search a captured vendor
 * command for that structure so a replay can decrypt the EP 0x82 stream
 * without knowing where the blob sits in the register table. */
static int find_security_params(const unsigned char *cmd, int len,
				const unsigned char **key,
				const unsigned char **iv,
				int *keylen)
{
	int i;

	for (i = 0; i + 0x6e <= len; i++) {
		unsigned char lc;
		if (cmd[i] != 0x06 || cmd[i + 1] != 0x00 ||
		    cmd[i + 2] != 0x6a || cmd[i + 3] != 0x00)
			continue;
		if (cmd[i + 0x68] != 0x00 || cmd[i + 0x69] != 0x03 ||
		    cmd[i + 0x6a] != 0x00 || cmd[i + 0x6b] != 0x00)
			continue;
		lc = cmd[i + 0x6c];
		if (lc != 1 && lc != 2 && lc != 4)
			continue;
		*key = cmd + i + 4;
		*iv = cmd + i + 4 + 0x20;
		/* len_code is the session key length / 8: 16 B -> 1 (AES-128),
		 * 24 B -> 2 (AES-192), 32 B -> 4 (AES-256).  It is NOT lc*64. */
		*keylen = (lc == 1) ? 128 : (lc == 2) ? 192 : 256;
		return 0;
	}
	return -1;
}

/* AES-CBC decrypt `len` bytes.  The sensor encrypts each command's EP 0x82
 * segment as an independent CBC stream under that command's key/IV, so the
 * replay path decrypts one segment at a time.  Returns the number of plaintext
 * bytes written, or -1. */
static int aes_cbc_decrypt(const unsigned char *key, int keybits,
			   const unsigned char *iv,
			   const unsigned char *in, int len,
			   unsigned char *out)
{
	EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
	const EVP_CIPHER *cipher;
	int ol = 0, fl = 0, r = -1;

	if (!c)
		return -1;
	switch (keybits) {
	case 128: cipher = EVP_aes_128_cbc(); break;
	case 192: cipher = EVP_aes_192_cbc(); break;
	case 256: cipher = EVP_aes_256_cbc(); break;
	default: goto out;
	}
	len -= len % 16;
	if (len <= 0)
		goto out;
	if (EVP_DecryptInit_ex(c, cipher, NULL, key, iv) != 1)
		goto out;
	EVP_CIPHER_CTX_set_padding(c, 0);
	if (EVP_DecryptUpdate(c, out, &ol, in, len) != 1)
		goto out;
	if (EVP_DecryptFinal_ex(c, out + ol, &fl) != 1)
		goto out;
	r = ol + fl;
out:
	EVP_CIPHER_CTX_free(c);
	return r;
}

/* Count 272-byte scan-line rows in a decrypted stream.  Rows begin
 *   01 [01|fe] <seq lo> <seq hi> ... 00
 * and are 272 bytes each after the first 288-byte special line.  Align to the
 * first 01 fe marker instead of assuming the stream starts with one. */
static int frame_hdr(const unsigned char *p, int len, int i)
{
	return i + 8 <= len && p[i] == 0x01 &&
	       (p[i + 1] == 0x01 || p[i + 1] == 0xfe) && p[i + 7] == 0x00;
}

static int count_frames(const unsigned char *p, int len)
{
	int i, n = 0;

	for (i = 0; i + 8 <= len; i++)
		if (p[i] == 0x01 && p[i + 1] == 0xfe && p[i + 7] == 0x00)
			break;
	for (; i + 272 <= len; i += 272)
		if (frame_hdr(p, len, i))
			n++;
	return n;
}

/* Report how complete a decrypted swipe looks: row count and the sequence
 * numbers in the row headers reveal duplication (a re-issued request returning
 * old data) and gaps (dropped chunks). */
static void summarize_image(const unsigned char *p, int len)
{
	int i, n = 0, first_seq = -1, last_seq = -1, dup = 0, gaps = 0;

	for (i = 0; i + 8 <= len; i++)
		if (p[i] == 0x01 && p[i + 1] == 0xfe && p[i + 7] == 0x00)
			break;
	for (; i + 272 <= len; i += 272) {
		int seq;

		if (!frame_hdr(p, len, i))
			continue;
		seq = p[i + 2] | (p[i + 3] << 8);
		if (first_seq < 0)
			first_seq = seq;
		if (last_seq >= 0) {
			int d = (seq - last_seq) & 0xffff;

			if (d == 0)
				dup++;
			else if (d != 1)
				gaps++;
		}
		last_seq = seq;
		n++;
	}
	printf("   rows: %d (seq %d..%d), duplicates %d, out-of-order %d\n",
	       n, first_seq, last_seq, dup, gaps);
}

/* ------------------------------------------------------------------ crypto */

static void digest(const EVP_MD *md, const unsigned char *in, int inlen,
		   unsigned char *out, unsigned *outlen)
{
	EVP_MD_CTX *c = EVP_MD_CTX_new();
	EVP_DigestInit_ex(c, md, NULL);
	EVP_DigestUpdate(c, in, (size_t)inlen);
	EVP_DigestFinal_ex(c, out, outlen);
	EVP_MD_CTX_free(c);
}

/* SSLv3 PRF: out = MD5(secret || SHA1(salt || secret || seedA || seedB))
 * with salt = (i+1) bytes of 0x41+i, concatenated until n bytes. */
static void ssl3_prf(const unsigned char *secret, int slen,
		     const unsigned char *seedA, int alen,
		     const unsigned char *seedB, int blen,
		     unsigned char *out, int n)
{
	static unsigned char buf[TBUFSZ];
	int done = 0, i = 0;

	while (done < n) {
		unsigned char salt[64];
		int saltlen = i + 1;
		unsigned char sh[20], md[16];
		unsigned shl, mdl;
		int bl = 0, take;

		memset(salt, 0x41 + i, (size_t)saltlen);
		memcpy(buf + bl, salt, (size_t)saltlen); bl += saltlen;
		memcpy(buf + bl, secret, (size_t)slen);  bl += slen;
		memcpy(buf + bl, seedA, (size_t)alen);   bl += alen;
		memcpy(buf + bl, seedB, (size_t)blen);   bl += blen;
		digest(EVP_sha1(), buf, bl, sh, &shl);

		memcpy(buf, secret, (size_t)slen);
		memcpy(buf + slen, sh, 20);
		digest(EVP_md5(), buf, slen + 20, md, &mdl);

		take = (n - done < 16) ? (n - done) : 16;
		memcpy(out + done, md, (size_t)take);
		done += take;
		i++;
	}
}

/* SSLv3 Finished: 36 bytes (MD5^16 || SHA1^20).
 * The sender label is appended as raw bytes; the caller passes the LE-int
 * representation (client = 54 4e 4c 43, server = 52 56 52 53).
 *
 * `labellen` may be 0: the vendor's CertificateVerify runs the very same
 * construction (scsSSLHsHashFinish with sender 0) with NO label at all. */
static void ssl3_finished_ex(const unsigned char *master /*48*/,
			     const unsigned char *hs, int hslen,
			     const unsigned char *label, int labellen,
			     unsigned char out[36])
{
	static unsigned char buf[TBUFSZ];
	unsigned char p1[48], p2[48], inner[20], d[20];
	unsigned il, dl;
	int bl;

	/* MD5 part, pad length 48 */
	memset(p1, 0x36, 48);
	memset(p2, 0x5c, 48);
	bl = 0;
	memcpy(buf + bl, hs, (size_t)hslen); bl += hslen;
	if (labellen > 0) { memcpy(buf + bl, label, (size_t)labellen); bl += labellen; }
	memcpy(buf + bl, master, 48); bl += 48;
	memcpy(buf + bl, p1, 48); bl += 48;
	digest(EVP_md5(), buf, bl, inner, &il);
	memcpy(buf, master, 48);
	memcpy(buf + 48, p2, 48);
	memcpy(buf + 96, inner, 16);
	digest(EVP_md5(), buf, 48 + 48 + 16, d, &dl);
	memcpy(out, d, 16);

	/* SHA1 part, pad length 40 */
	memset(p1, 0x36, 40);
	memset(p2, 0x5c, 40);
	bl = 0;
	memcpy(buf + bl, hs, (size_t)hslen); bl += hslen;
	if (labellen > 0) { memcpy(buf + bl, label, (size_t)labellen); bl += labellen; }
	memcpy(buf + bl, master, 48); bl += 48;
	memcpy(buf + bl, p1, 40); bl += 40;
	digest(EVP_sha1(), buf, bl, inner, &il);
	memcpy(buf, master, 48);
	memcpy(buf + 48, p2, 40);
	memcpy(buf + 88, inner, 20);
	digest(EVP_sha1(), buf, 48 + 40 + 20, d, &dl);
	memcpy(out + 16, d, 20);
}

static void ssl3_finished(const unsigned char *master /*48*/,
			  const unsigned char *hs, int hslen,
			  const unsigned char label[4],
			  unsigned char out[36])
{
	ssl3_finished_ex(master, hs, hslen, label, 4, out);
}

static int aes256cbc_encrypt(const unsigned char key[32], const unsigned char iv[16],
			     const unsigned char *in, int inlen,
			     unsigned char *out)
{
	EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
	int n1 = 0, n2 = 0, ok;

	ok = EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv);
	EVP_CIPHER_CTX_set_padding(ctx, 0);
	ok &= EVP_EncryptUpdate(ctx, out, &n1, in, inlen);
	ok &= EVP_EncryptFinal_ex(ctx, out + n1, &n2);
	EVP_CIPHER_CTX_free(ctx);
	if (!ok)
		return -1;
	return n1 + n2;
}

static int aes256cbc_decrypt(const unsigned char key[32], const unsigned char iv[16],
			     const unsigned char *in, int inlen,
			     unsigned char *out)
{
	EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
	int n1 = 0, n2 = 0, ok;

	ok = EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv);
	EVP_CIPHER_CTX_set_padding(ctx, 0);
	ok &= EVP_DecryptUpdate(ctx, out, &n1, in, inlen);
	ok &= EVP_DecryptFinal_ex(ctx, out + n1, &n2);
	EVP_CIPHER_CTX_free(ctx);
	if (!ok)
		return -1;
	return n1 + n2;
}

/* MD5(transcript) || SHA1(transcript): the SSLv3 handshake hash covered by a
 * CertificateVerify.  OpenSSL signs/verifies this as NID_md5_sha1. */
static void md5_sha1(const unsigned char *in, int inlen, unsigned char *out)
{
	unsigned int l;
	EVP_MD_CTX *c = EVP_MD_CTX_new();

	EVP_DigestInit_ex(c, EVP_md5(), NULL);
	EVP_DigestUpdate(c, in, (size_t)inlen);
	EVP_DigestFinal_ex(c, out, &l);
	EVP_DigestInit_ex(c, EVP_sha1(), NULL);
	EVP_DigestUpdate(c, in, (size_t)inlen);
	EVP_DigestFinal_ex(c, out + 16, &l);
	EVP_MD_CTX_free(c);
}

static void reverse_buf(unsigned char *b, int n)
{
	int i;

	for (i = 0; i < n / 2; i++) {
		unsigned char t = b[i];
		b[i] = b[n - 1 - i];
		b[n - 1 - i] = t;
	}
}

/* Fresh RSA keypair; writes the big-endian modulus into n_be. */
static RSA *gen_rsa(unsigned char *n_be, int nlen)
{
	RSA *rsa = RSA_new();
	BIGNUM *e = BN_new();
	const BIGNUM *n = NULL;

	if (!rsa || !e)
		return NULL;
	BN_set_word(e, RSA_F4);
	if (RSA_generate_key_ex(rsa, nlen * 8, e, NULL) != 1) {
		RSA_free(rsa);
		BN_free(e);
		return NULL;
	}
	RSA_get0_key(rsa, &n, NULL, NULL);
	BN_bn2binpad(n, n_be, nlen);
	BN_free(e);
	return rsa;
}

/* Load the device-provisioned client RSA private key: the decrypted DataID
 * 0x0d storage blob (1184 bytes; every integer stored little-endian):
 *   n@0x14, p@0x114, q@0x194, dmp1@0x214, dmq1@0x294, iqmp@0x314, d@0x394.
 * A PEM/DER PKCS#1 key is accepted as a fallback. */
static RSA *load_cv_key(const char *path)
{
	unsigned char *b;
	int len = 0;

	b = read_file(path, &len);
	if (!b)
		return NULL;
	/* Raw slot blob: DER starts with 0x30, PEM with '-'. */
	if (len >= 0x494 && b[0] != 0x30 && b[0] != '-') {
		BIGNUM *n, *e, *d, *p, *q, *dmp1, *dmq1, *iqmp;
		RSA *r;

		n    = BN_lebin2bn(b + 0x14,  0x100, NULL);
		p    = BN_lebin2bn(b + 0x114, 0x80,  NULL);
		q    = BN_lebin2bn(b + 0x194, 0x80,  NULL);
		dmp1 = BN_lebin2bn(b + 0x214, 0x80,  NULL);
		dmq1 = BN_lebin2bn(b + 0x294, 0x80,  NULL);
		iqmp = BN_lebin2bn(b + 0x314, 0x80,  NULL);
		d    = BN_lebin2bn(b + 0x394, 0x100, NULL);
		e    = BN_new();
		r    = RSA_new();
		free(b);
		if (!n || !p || !q || !dmp1 || !dmq1 || !iqmp || !d || !e || !r)
			return NULL;
		BN_set_word(e, RSA_F4);
		if (RSA_set0_key(r, n, e, d) != 1 ||
		    RSA_set0_factors(r, p, q) != 1 ||
		    RSA_set0_crt_params(r, dmp1, dmq1, iqmp) != 1)
			return NULL;
		return r;
	}
	{
		BIO *bio = BIO_new_mem_buf(b, len);
		RSA *r = NULL;
		if (bio) {
			r = PEM_read_bio_RSAPrivateKey(bio, NULL, NULL, NULL);
			BIO_free(bio);
			if (!r) {
				bio = BIO_new_mem_buf(b, len);
				r = d2i_RSAPrivateKey_bio(bio, NULL);
				BIO_free(bio);
			}
		}
		free(b);
		return r;
	}
}

/* Raw RSA PKCS#1 v1.5 signature over `dig` (type 1, no DigestInfo header):
 * exactly what the vendor stack emits for the 0x0f CertificateVerify.
 * Output is standard big-endian (as it appears on the wire). */
static int raw_pkcs1_sign(RSA *r, const unsigned char *dig, int diglen,
			  unsigned char *out)
{
	int k = RSA_size(r);
	unsigned char em[512];
	int i, padlen = k - 3 - diglen;

	if (k <= 3 + diglen || k > (int)sizeof(em))
		return -1;
	em[0] = 0x00;
	em[1] = 0x01;
	for (i = 0; i < padlen; i++)
		em[2 + i] = 0xff;
	em[2 + padlen] = 0x00;
	memcpy(em + 3 + padlen, dig, (size_t)diglen);
	return RSA_private_encrypt(k, em, out, r, RSA_NO_PADDING);
}

/* RSA PKCS#1 v1.5 type-2 encrypt a short message.  `le` selects whether the
 * stored modulus buffer is read as a little-endian integer (VFS495 uses LE).
 * The wire ciphertext is big-endian, exactly like the sensor's. */
static int rsa_pkcs1_encrypt(const unsigned char *mod, int modlen, int le,
			     const unsigned char *msg, int msglen,
			     unsigned char *out)
{
	BIGNUM *n = le ? BN_lebin2bn(mod, modlen, NULL) : BN_bin2bn(mod, modlen, NULL);
	BIGNUM *e = BN_new();
	BIGNUM *m = BN_new();
	BIGNUM *c = BN_new();
	BN_CTX *ctx = BN_CTX_new();
	unsigned char em[MODLEN];
	int pslen = modlen - 3 - msglen, i, ret = -1;

	if (!n || !e || !m || !c || !ctx || pslen < 8)
		goto out;

	em[0] = 0x00;
	em[1] = 0x02;
	{
		/* One read, not one fopen per byte: latency between the
		 * ServerHello and the client flight is suspected to matter. */
		unsigned char ps[MODLEN];
		if (pslen > MODLEN || randbytes(ps, pslen) < 0)
			goto out;
		for (i = 0; i < pslen; i++)
			em[2 + i] = ps[i] ? ps[i] : 0x01;  /* PKCS#1 PS != 0 */
	}
	em[2 + pslen] = 0x00;
	memcpy(em + 3 + pslen, msg, (size_t)msglen);

	BN_set_word(e, 0x10001);
	BN_bin2bn(em, modlen, m);
	if (!BN_mod_exp(c, m, e, n, ctx))
		goto out;
	if (BN_bn2binpad(c, out, modlen) != modlen)
		goto out;
	ret = 0;
out:
	BN_free(n); BN_free(e); BN_free(m); BN_free(c); BN_CTX_free(ctx);
	return ret;
}

/* ------------------------------------------------------------------ record */

struct conn {
	unsigned char cmac[20], smac[20];
	unsigned char ckey[32], skey[32];
	unsigned char civ[16],  siv[16];
	uint64_t send_seq, recv_seq;
};

/* Validity SSLv3 record MAC variant: header is seq(8) + type(1), no length. */
static void rec_mac(const unsigned char key[20], uint64_t seq, unsigned char type,
		    const unsigned char *data, int len, unsigned char out[20])
{
	static unsigned char buf[TBUFSZ];
	unsigned char p1[40], p2[40], inner[20];
	unsigned il;
	int bl = 0;

	memset(p1, 0x36, 40);
	memset(p2, 0x5c, 40);
	memcpy(buf + bl, key, 20); bl += 20;
	memcpy(buf + bl, p1, 40); bl += 40;
	for (int i = 0; i < 8; i++)
		buf[bl++] = (unsigned char)(seq >> (56 - 8 * i));
	buf[bl++] = type;
	memcpy(buf + bl, data, (size_t)len); bl += len;
	digest(EVP_sha1(), buf, bl, inner, &il);

	bl = 0;
	memcpy(buf + bl, key, 20); bl += 20;
	memcpy(buf + bl, p2, 40); bl += 40;
	memcpy(buf + bl, inner, 20); bl += 20;
	digest(EVP_sha1(), buf, bl, out, &il);
}

/* Encrypt one record (TLS 5-byte header + AES-256-CBC ciphertext). */
static int seal_record(struct conn *c, unsigned char type,
		       const unsigned char *data, int len, unsigned char *out)
{
	static unsigned char mac[20];
	static unsigned char body[TBUFSZ];
	static unsigned char ct[TBUFSZ];
	int bl = 0, padlen, ctl;

	rec_mac(c->cmac, c->send_seq, type, data, len, mac);
	c->send_seq++;

	memcpy(body, data, (size_t)len); bl = len;
	memcpy(body + bl, mac, 20); bl += 20;
	padlen = 16 - (bl % 16);
	memset(body + bl, padlen - 1, (size_t)padlen); bl += padlen;

	ctl = aes256cbc_encrypt(c->ckey, c->civ, body, bl, ct);
	if (ctl < 0)
		return -1;
	memcpy(c->civ, ct + ctl - 16, 16);

	out[0] = type; out[1] = 0x03; out[2] = 0x00;
	out[3] = (unsigned char)(ctl >> 8); out[4] = (unsigned char)ctl;
	memcpy(out + 5, ct, (size_t)ctl);
	return 5 + ctl;
}

/* Decrypt one record body in place (returns plaintext length, or -1). */
static int open_record(struct conn *c, unsigned char type,
		       const unsigned char *ct, int ctlen, unsigned char *out)
{
	static unsigned char pt[TBUFSZ];
	static unsigned char mac[20];
	int n = aes256cbc_decrypt(c->skey, c->siv, ct, ctlen, pt);
	int padlen, datalen;

	if (n < 0)
		return -1;
	padlen = pt[n - 1] + 1;
	datalen = n - 20 - padlen;
	if (datalen < 0 || datalen > n)
		return -1;
	rec_mac(c->smac, c->recv_seq, type, pt, datalen, mac);
	c->recv_seq++;
	memcpy(c->siv, ct + ctlen - 16, 16);
	if (memcmp(mac, pt + datalen, 20) != 0)
		return -1;   /* MAC mismatch (wrong keys or not our record) */
	memcpy(out, pt, (size_t)datalen);
	return datalen;
}

/* ------------------------------------------------------------------ usb */

static int read_all(libusb_device_handle *h, unsigned char ep,
		    unsigned char *out, int cap, unsigned timeout_ms)
{
	int total = 0;

	while (total < cap) {
		int got = 0;
		unsigned t = total ? 20 : timeout_ms;
		int r = libusb_bulk_transfer(h, ep, out + total, cap - total, &got, t);
		if (r == LIBUSB_ERROR_TIMEOUT || r == LIBUSB_ERROR_PIPE)
			break;
		if (r < 0) {
			fprintf(stderr, "  bulk IN failed: %s\n", libusb_error_name(r));
			return -1;
		}
		if (got == 0)
			break;
		total += got;
	}
	return total;
}

static int send_cmd(libusb_device_handle *h, const unsigned char *cmd, int len,
		    unsigned char *reply, int cap)
{
	int xfer = 0;
	int r = libusb_bulk_transfer(h, EP_CMD_OUT, (unsigned char *)cmd, len,
				     &xfer, TIMEOUT_MS);
	if (r < 0) {
		fprintf(stderr, "  bulk OUT failed: %s\n", libusb_error_name(r));
		return -1;
	}
	return read_all(h, EP_CMD_IN, reply, cap, TIMEOUT_MS);
}

/* Read one command's EP 0x82 image segment.  Wait up to first_ms for the
 * first byte, then keep reading until idle_ms passes without new data (the
 * sensor stops after the row count the command asked for). */
static int read_image_segment(libusb_device_handle *h, unsigned char *out,
			      int cap, unsigned first_ms, unsigned idle_ms)
{
	int total = 0;

	while (total < cap) {
		int got = 0;
		unsigned t = total ? idle_ms : first_ms;
		int r = libusb_bulk_transfer(h, EP_IMAGE_IN, out + total,
					     cap - total, &got, t);
		if (r == LIBUSB_ERROR_TIMEOUT)
			break;
		if (r < 0) {
			fprintf(stderr, "  bulk IN failed: %s\n",
				libusb_error_name(r));
			break;
		}
		if (got == 0)
			break;
		total += got;
	}
	return total;
}

/* Like send_cmd(), but only wait first_ms for the command reply.  The vendor's
 * scsSend() is asynchronous (it queues a descriptor and returns), so a long
 * wait here would block the caller and starve EP 0x82 exactly when the sensor
 * is streaming a live swipe. */
static int send_cmd_timed(libusb_device_handle *h, const unsigned char *cmd,
			  int len, unsigned char *reply, int cap,
			  unsigned first_ms)
{
	int xfer = 0;
	int r = libusb_bulk_transfer(h, EP_CMD_OUT, (unsigned char *)cmd, len,
				     &xfer, TIMEOUT_MS);
	if (r < 0) {
		fprintf(stderr, "  bulk OUT failed: %s\n", libusb_error_name(r));
		return -1;
	}
	return read_all(h, EP_CMD_IN, reply, cap, first_ms);
}

/* Defined below; poll_capture() drains its 0x17 replies through it too. */
static int read_replies(libusb_device_handle *h, struct conn *c,
			unsigned first_ms, unsigned inter_ms,
			int maxrec, int dbg);

/* Live-swap capture.  After the final "all remaining" read the sensor streams
 * encrypted scan lines on EP 0x82, but only while the host keeps asking for its
 * state: the vendor's scsSensorSendGetFingerState_V4() sends a one-byte 0x17
 * command roughly every 52 ms for the duration of the swipe.  Mirror that by
 * interleaving a sealed 0x17 poll (plus a short EP 0x81 reply read) with
 * short-timeout drains of EP 0x82, accumulating the raw CBC ciphertext.
 *
 * window_s > 0  : poll for exactly that many seconds.
 * window_s <= 0 : auto -- stop after idle_stop_ms without data once something
 *                 arrived, with a hard cap of 6 s.
 * Returns the number of ciphertext bytes accumulated (>= 0), or -1 on a hard
 * endpoint error.  *polls_out receives the number of 0x17 polls sent. */
static int poll_capture(libusb_device_handle *h, struct conn *c,
			unsigned char *out, int cap, int window_s,
			int poll_ms, int idle_stop_ms, int *polls_out)
{
	struct timespec t0, now;
	unsigned char pollrec[256];
	unsigned char fs = CMD_GET_FINGER_STATE;
	int total = 0, polls = 0, got_any = 0;
	long elapsed, last_data = 0, next_poll = 30;
	int r;

	if (polls_out)
		*polls_out = 0;
	clock_gettime(CLOCK_MONOTONIC, &t0);

	for (;;) {
		int got = 0;

		clock_gettime(CLOCK_MONOTONIC, &now);
		elapsed = (now.tv_sec - t0.tv_sec) * 1000L +
			  (now.tv_nsec - t0.tv_nsec) / 1000000L;

		if (window_s > 0) {
			if (elapsed >= window_s * 1000L)
				break;
		} else {
			if (got_any && elapsed - last_data >= idle_stop_ms)
				break;
			if (elapsed >= 4000)   /* hard cap for the auto window */
				break;
		}

		/* Send the next state poll on an absolute schedule so slow USB
		 * reads cannot stretch the cadence (the vendor uses ~52 ms). */
		if (elapsed >= next_poll) {
			int al = seal_record(c, 0x17, &fs, 1, pollrec);

			if (al > 0) {
				int xfer = 0;
				r = libusb_bulk_transfer(h, EP_CMD_OUT, pollrec,
							 al, &xfer, 100);
				polls++;
				if (r == LIBUSB_ERROR_PIPE) {
					libusb_clear_halt(h, EP_CMD_OUT);
				} else if (r < 0) {
					fprintf(stderr, "   poll send failed: %s\n",
						libusb_error_name(r));
				} else {
					/* Drain and decrypt whatever reply is
					 * ready, on record boundaries, without
					 * stalling the ~52 ms poll cadence. */
					read_replies(h, c, 5, 2, 8,
						     g_poll_debug);
				}
			}
			next_poll += poll_ms;
			if (next_poll <= elapsed)
				next_poll = elapsed + poll_ms;
			continue;   /* do not also block on EP 0x82 this tick */
		}

		/* Read EP 0x82, but never longer than the time to the next poll. */
		if (total >= cap)
			break;
		{
			long wait = next_poll - elapsed;

			if (wait < 1)
				wait = 1;
			if (wait > 20)
				wait = 20;
			r = libusb_bulk_transfer(h, EP_IMAGE_IN, out + total,
						 cap - total, &got,
						 (unsigned)wait);
		}
		if (r == LIBUSB_ERROR_PIPE) {
			libusb_clear_halt(h, EP_IMAGE_IN);
		} else if (r < 0 && r != LIBUSB_ERROR_TIMEOUT) {
			fprintf(stderr, "   image IN failed: %s\n",
				libusb_error_name(r));
			if (polls_out)
				*polls_out = polls;
			return -1;
		}
		if (got > 0) {
			total += got;
			got_any = 1;
			last_data = elapsed;
		}
	}

	if (polls_out)
		*polls_out = polls;
	return total;
}

/* Number of EP 0x82 bytes a capture request asks for.  Bytes 3..4 (u16 LE) of
 * a 0x02 request hold the scan-line count (0 = all remaining); the first
 * 02 20 01 response is 16 bytes longer than one line.  Returns -1 for
 * "all remaining". */
static long segment_size(const unsigned char *cmd, int len)
{
	int n;

	if (len < 6)
		return -1;
	n = cmd[3] | (cmd[4] << 8);
	if (n == 0)
		return -1;
	if (cmd[1] == 0x20)
		return 16 + (long)n * 272;
	return (long)n * 272;
}

/* Sorted cmd*.bin names under dir.  Returns the count, or -1 if dir is bad. */
static int list_cmds(const char *dir, char names[][256], int max)
{
	DIR *dp = opendir(dir);
	struct dirent *de;
	int nf = 0, fi, j;

	if (!dp)
		return -1;
	while ((de = readdir(dp)) != NULL && nf < max) {
		if (strncmp(de->d_name, "cmd", 3) == 0 &&
		    strstr(de->d_name, ".bin") != NULL)
			snprintf(names[nf++], 256, "%s", de->d_name);
	}
	closedir(dp);
	for (fi = 1; fi < nf; fi++) {
		char t[256];
		snprintf(t, sizeof(t), "%s", names[fi]);
		for (j = fi - 1; j >= 0 && strcmp(names[j], t) > 0; j--)
			snprintf(names[j + 1], 256, "%s", names[j]);
		snprintf(names[j + 1], 256, "%s", t);
	}
	return nf;
}

/* Offline: decrypt a saved EP 0x82 dump using the keys carried by the captured
 * cmd*.bin files, splitting at each re-key command.  Hardware-free equivalent
 * of --replay-dir, used to validate against a vendor ep82.ct/pt pair. */
/* Reconstruct a 200x300 NBIS-ready fingerprint image from decrypted EP 0x82
 * scanlines using the open 2-band (primary + 64-col navigation) reconstructor,
 * optionally saving a PGM and/or delivering directly to libfprint's
 * virtual_image Unix socket. */
static int finish_open_image(const unsigned char *pt, int ptlen,
			     const char *pgm_out, const char *deliver_sock)
{
	uint8_t *img = NULL;
	int w = 0, h = 0;
	struct vfs491_recon_stats st;

	if (!pgm_out && !deliver_sock)
		return 0;
	if (!pt || ptlen <= 0)
		return -1;
	memset(&st, 0, sizeof(st));
	if (vfs491_reconstruct_from_pt(pt, (size_t)ptlen, NULL,
				       &img, &w, &h, &st) != 0 || !img) {
		fprintf(stderr, "-> open 2-band reconstruction failed "
				"(swipe too short or unaligned)\n");
		return -1;
	}
	printf("-> open 2-band reconstruction: %dx%d (lines=%d active=%d "
	       "dir=%+d lag=%.2f ncc=%.3f dy=%.1f)\n",
	       w, h, st.total_lines, st.active_lines, st.swipe_dir,
	       st.mean_lag, st.mean_ncc, st.total_dy);

	if (pgm_out) {
		FILE *fp = fopen(pgm_out, "wb");
		if (!fp) {
			fprintf(stderr, "cannot write %s\n", pgm_out);
			free(img);
			return -1;
		}
		fprintf(fp, "P5\n%d %d\n255\n", w, h);
		fwrite(img, 1, (size_t)w * (size_t)h, fp);
		fclose(fp);
		printf("-> wrote reconstructed PGM to %s\n", pgm_out);
	}

	if (deliver_sock) {
		int fd = socket(AF_UNIX, SOCK_STREAM, 0);
		struct sockaddr_un addr;
		int32_t hdr[2] = { (int32_t)w, (int32_t)h };
		size_t rem = (size_t)w * (size_t)h;
		const uint8_t *p = img;

		if (fd < 0) {
			perror("socket(AF_UNIX)");
			free(img);
			return -1;
		}
		memset(&addr, 0, sizeof(addr));
		addr.sun_family = AF_UNIX;
		snprintf(addr.sun_path, sizeof(addr.sun_path), "%s",
			 deliver_sock);
		if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
			fprintf(stderr, "cannot connect to %s: %s\n",
				deliver_sock, strerror(errno));
			close(fd);
			free(img);
			return -1;
		}
		if (send(fd, hdr, sizeof(hdr), MSG_NOSIGNAL) != (ssize_t)sizeof(hdr)) {
			fprintf(stderr, "short header write to %s\n", deliver_sock);
			close(fd);
			free(img);
			return -1;
		}
		while (rem > 0) {
			ssize_t n = send(fd, p, rem, MSG_NOSIGNAL);
			if (n <= 0) {
				if (n < 0 && errno == EINTR)
					continue;
				fprintf(stderr, "short pixel write to %s\n",
					deliver_sock);
				close(fd);
				free(img);
				return -1;
			}
			p += (size_t)n;
			rem -= (size_t)n;
		}
		close(fd);
		printf("-> delivered %dx%d to virtual_image (%s)\n",
		       w, h, deliver_sock);
	}

	free(img);
	return 0;
}

static int decrypt_dir_file(const char *ctpath, const char *dir,
			    const char *outpath, const char *pgm_out,
			    const char *deliver_sock)
{
	char names[64][256];
	int clen = 0, nf, fi, off = 0;
	unsigned char *ct = read_file(ctpath, &clen);
	unsigned char *out;
	FILE *f;

	if (!ct) {
		fprintf(stderr, "cannot read %s\n", ctpath);
		return -1;
	}
	out = malloc((size_t)clen);
	if (!out) {
		free(ct);
		return -1;
	}
	nf = list_cmds(dir, names, 64);
	if (nf < 0) {
		fprintf(stderr, "cannot list %s\n", dir);
		free(ct);
		free(out);
		return -1;
	}
	for (fi = 0; fi < nf && off < clen; fi++) {
		char path[512];
		const unsigned char *key = NULL, *iv = NULL;
		unsigned char *cmd;
		int l = 0, kb = 256;
		long sz;

		snprintf(path, sizeof(path), "%s/%s", dir, names[fi]);
		cmd = read_file(path, &l);
		if (!cmd)
			continue;
		if (find_security_params(cmd, l, &key, &iv, &kb) != 0) {
			free(cmd);
			continue;
		}
		sz = segment_size(cmd, l);
		if (sz < 0 || off + sz > clen)
			sz = clen - off;
		{
			int pl = aes_cbc_decrypt(key, kb, iv, ct + off,
						 (int)sz, out + off);
			printf("  %s: %ld bytes -> %d plaintext\n",
			       names[fi], sz, pl);
			if (pl > 0)
				off += pl;
		}
		free(cmd);
	}
	if (off < clen)
		fprintf(stderr, "warning: %d trailing bytes had no re-key command\n",
			clen - off);
	if (outpath) {
		f = fopen(outpath, "wb");
		if (!f) {
			fprintf(stderr, "cannot write %s\n", outpath);
			free(ct);
			free(out);
			return -1;
		}
		fwrite(out, 1, (size_t)off, f);
		fclose(f);
		printf("wrote %d/%d bytes to %s\n", off, clen, outpath);
	}
	if (finish_open_image(out, off, pgm_out, deliver_sock) != 0) {
		free(ct);
		free(out);
		return -1;
	}
	free(ct);
	free(out);
	return 0;
}

/* If a previous run left bytes unread on an IN endpoint the sensor's command
 * engine stalls every later OUT with LIBUSB_ERROR_TIMEOUT.  Drain anything
 * stale on the two IN endpoints so the tool recovers without a replug. */
static void drain(libusb_device_handle *h)
{
	unsigned char tmp[8192];
	unsigned char eps[2] = {EP_CMD_IN, EP_IMAGE_IN};
	int e, i;

	for (e = 0; e < 2; e++) {
		for (i = 0; i < 16; i++) {
			int got = 0;
			int r = libusb_bulk_transfer(h, eps[e], tmp, sizeof(tmp),
						     &got, 100);
			if (r < 0 || got == 0)
				break;
		}
	}
}

/* Drain EP 0x82 without decrypting it and return the byte count.  The
 * vendor's control commands (the ones without a security-params blob) can
 * leave short replies on the image endpoint; if they are not consumed the
 * next command stalls.  A halt is cleared so the pipe stays usable. */
static int drain_image_ms(libusb_device_handle *h, unsigned first_ms)
{
	unsigned char tmp[8192];
	int total = 0, i;

	for (i = 0; i < 32; i++) {
		int got = 0;
		int r = libusb_bulk_transfer(h, EP_IMAGE_IN, tmp, sizeof(tmp),
					     &got, i ? 10 : first_ms);
		if (r == LIBUSB_ERROR_PIPE) {
			libusb_clear_halt(h, EP_IMAGE_IN);
			break;
		}
		if (r < 0 || got == 0)
			break;
		total += got;
	}
	return total;
}

static int drain_image(libusb_device_handle *h)
{
	return drain_image_ms(h, 50);
}

/* A rejected handshake leaves the sensor's bulk-OUT endpoint halted, so the
 * next transfer returns LIBUSB_ERROR_PIPE.  Clear the halts and drain so a
 * second attempt gets a fair, clean try. */
static void reset_pipe(libusb_device_handle *h)
{
	libusb_clear_halt(h, EP_CMD_OUT);
	libusb_clear_halt(h, EP_CMD_IN);
	libusb_clear_halt(h, EP_IMAGE_IN);
	drain(h);
}

/* Patch flag from the last successful GET_VERSION: nonzero means the sensor
 * still holds the RAM patches (USB re-enumeration does not clear them). */
static int g_patch_flag = -1;

static int cmd_get_version(libusb_device_handle *h)
{
	unsigned char cmd[1] = {CMD_GET_VERSION};
	unsigned char r[4096];
	int n = send_cmd(h, cmd, 1, r, sizeof(r));

	printf("GET_VERSION (0x01)\n");
	if (n < 31) {
		printf("  no/short reply (%d bytes)\n", n);
		return n;
	}
	g_patch_flag = r[17];
	printf("  version %u.%u build %u, patch flag 0x%02x, patch signature 0x%08x%s\n",
	       r[10], r[11],
	       r[6] | (r[7] << 8) | (r[8] << 16) | ((unsigned)r[9] << 24),
	       r[17], r[26] | (r[27] << 8) | (r[28] << 16) | ((unsigned)r[29] << 24),
	       r[17] ? "  (patches loaded)" : "  (no patch loaded)");
	return n;
}

static const unsigned char spi_read_1[] = {
	0x1f, 0x01, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x9f,
};
static const unsigned char spi_read_2[] = {	0x1f, 0x05, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0b, 0x00, 0x10, 0x00, 0x00,
};

static const char *g_spi_dump = NULL;   /* --spi-dump PREFIX: save the 0x1f reads */

static void dump_to_file(const char *suffix, const unsigned char *buf, int len)
{
	char path[512];
	FILE *f;

	if (!g_spi_dump || len <= 0)
		return;
	snprintf(path, sizeof(path), "%s%s.bin", g_spi_dump, suffix);
	f = fopen(path, "wb");
	if (!f) {
		fprintf(stderr, "  cannot write %s\n", path);
		return;
	}
	fwrite(buf, 1, (size_t)len, f);
	fclose(f);
	printf("   saved %d bytes to %s\n", len, path);
}

static void do_patch(libusb_device_handle *h, const char *label, const char *path)
{
	unsigned char r[4096];
	unsigned char *cmd;
	int len = 0, n;
	unsigned char *buf;

	cmd = read_file(path, &len);
	if (!cmd)
		return;
	buf = malloc((size_t)len + 1);
	if (!buf) {
		free(cmd);
		return;
	}
	buf[0] = CMD_DOWNLOAD_PATCH;
	memcpy(buf + 1, cmd, (size_t)len);
	n = send_cmd(h, buf, len + 1, r, sizeof(r));
	free(buf);
	free(cmd);
	printf("%s DOWNLOAD_PATCH (%d bytes): ", label, len);
	if (n >= 2)
		printf("status 0x%04x\n", r[0] | (r[1] << 8));
	else
		printf("no reply (%d)\n", n);
}

static int unlock(libusb_device_handle *h, const char *p1, const char *p2, int spi,
		  int repatch)
{
	unsigned char r[4096];      /* GET_START_INFO replies are 68 bytes! */
	unsigned char data[8192];
	int n;

	/* After a vendor/gdb run the command pipe is often left halted: the first
	 * GET_VERSION returns nothing and every later OUT gets LIBUSB_ERROR_PIPE.
	 * Clear the halts, drain stale bytes, and retry once before giving up. */
	if (cmd_get_version(h) < 31) {
		printf("  command pipe looks dead; clearing halts and retrying\n");
		reset_pipe(h);
		usleep(200 * 1000);
		cmd_get_version(h);
	}

	n = send_cmd(h, (const unsigned char[]){CMD_GET_START_INFO}, 1, r, sizeof(r));
	printf("GET_START_INFO (0x19)\n");
	if (n >= 2) {
		printf("  status 0x%04x, %d bytes\n", r[0] | (r[1] << 8), n);
		hexdump("   ", r, n);
	} else {
		printf("  no/short reply (%d bytes)\n", n);
	}

	/* The patches live in sensor RAM, not flash.  A USB re-enumeration (or a
	 * previous vendor run) leaves them resident, and the sensor then rejects a
	 * second upload by halting the command endpoint.  Trust GET_VERSION: if it
	 * reports a patch flag, skip both the upload and the 0x1f reads that feed
	 * the runtime-assembled patch.  --repatch forces the old behaviour. */
	if (!repatch && g_patch_flag > 0) {
		printf("patches already resident (flag 0x%02x): "
		       "skipping patch upload and SPI reads\n", g_patch_flag);
		printf("  (use --repatch to force a fresh upload)\n");
		return 0;
	}

	do_patch(h, "patch #1", p1);
	cmd_get_version(h);
	if (spi) {
		n = send_cmd(h, spi_read_1, sizeof(spi_read_1), r, sizeof(r));
		printf("1f read #1: status 0x%04x, ", n >= 2 ? r[0] | (r[1] << 8) : 0);
		n = read_all(h, EP_IMAGE_IN, data, 128, 1500);
		printf("%d bytes on 0x82\n", n);
		dump_to_file("1", data, n);
		/* The sensor needs ~12 ms between the two reads (it is finishing the
		 * flash op for #1); sending #2 too early yields status 0x0000 but no
		 * data and then stalls the command pipe. */
		usleep(30000);
		n = send_cmd(h, spi_read_2, sizeof(spi_read_2), r, sizeof(r));
		printf("1f read #2: status 0x%04x, ", n >= 2 ? r[0] | (r[1] << 8) : 0);
		n = read_all(h, EP_IMAGE_IN, data, 4096, 1500);
		printf("%d bytes on 0x82\n", n);
		dump_to_file("2", data, n);
		/* Recover if the sensor halted the command pipe (e.g. it streamed
		 * data we did not drain); the handshake must still be able to run. */
		libusb_clear_halt(h, EP_CMD_OUT);
		libusb_clear_halt(h, EP_CMD_IN);
	}
	do_patch(h, "patch #2", p2);
	cmd_get_version(h);
	return 0;
}

/* ------------------------------------------------------------------ handshake */

static int build_clienthello(unsigned char *rec, const unsigned char random[32])
{
	unsigned char body[64];
	int n = 0, m = 0;

	body[n++] = 0x03; body[n++] = 0x00;
	memcpy(body + n, random, 32); n += 32;
	body[n++] = 7;
	memset(body + n, 0, 7); n += 7;      /* 7 zero bytes, as the vendor sends */
	body[n++] = 0x00; body[n++] = 0x06;
	body[n++] = 0x00; body[n++] = 0x44;
	body[n++] = 0x00; body[n++] = 0x43;
	body[n++] = 0x00; body[n++] = 0x42;
	body[n++] = 0x00;

	rec[m++] = 0x16; rec[m++] = 0x03; rec[m++] = 0x00;
	rec[m++] = (unsigned char)((4 + n) >> 8);
	rec[m++] = (unsigned char)(4 + n);
	rec[m++] = 0x01; rec[m++] = 0x00; rec[m++] = 0x00;
	rec[m++] = (unsigned char)n;
	memcpy(rec + m, body, (size_t)n); m += n;
	return m;
}

struct hs_opt {
	int modle;          /* modulus buffer is little-endian */
	const unsigned char *cv;   /* NULL => 256 zero bytes */
	int have_cert;
	int have_cv;
	int do_app;
	const char *app_hex;  /* --cmd HEX: VCSFW command sent as encrypted AppData */
	const char *app_file; /* --cmd-file FILE: binary VCSFW command (e.g. capture) */
	const char *replay_dir; /* --replay-dir DIR: replay cmd*.bin, one segment each */
	int replay_all;       /* --replay-all: also send non-capture control commands */
	int replay_pair;      /* --replay-pair: only the first and last rekey command */
	const char *ssl_app;  /* --ssl-app FILE: replay the vendor's ordered AppData stream */
	int ssl_start;        /* --ssl-start N: first record index in --ssl-app (default 0) */
	int ssl_end;          /* --ssl-end N: last record index (default -1 = all) */
	/* --ssl-skip-patch: do not replay the 0x06 patch/DB uploads and the 0x1a
	 * unloads that surround them (useful when the patches are already
	 * resident and a second upload would halt the command endpoint). */
	int ssl_skip_patch;
	/* --ssl-patch: deprecated no-op; patch/DB records are replayed by default
	 * because the vendor re-uploads them inside the session. */
	int ssl_force_patch;
	/* --ssl-commands-only: replay only 0x02 command records and the 0x12
	 * scan-config record, skipping SPI reads, patch/DB uploads and unloads. */
	int ssl_only;
	/* --ssl-skip-list LIST: comma-separated record indices/ranges to skip. */
	const char *ssl_skip_list;
	/* --reply-ms MS: how long to wait for a command's ACK reply (0 = 250). */
	int reply_ms;
	/* --sync-ack: block for every record's EP 0x81 ACK before continuing.
	 * By default only capture records wait synchronously; uploads/control
	 * records are drained by pump_replies() while pacing to the next
	 * record, matching the vendor's asynchronous scsSend(). */
	int sync_ack;
	/* --spi-wait MS: pause after an in-session 0x1f SPI read (0 = 500). */
	int spi_wait_ms;
	/* --ssl-frag N: split each AppData write into <=N-byte TLS records. */
	int ssl_frag;
	int swipe_wait;       /* --swipe-wait SEC: prompt + pause BEFORE the final
			       * "all remaining" read, which streams the live swipe */
	int capture_delay;    /* --capture-delay SEC: pause after the first capture
			       * command, before the remaining setup commands */
	int cmd_gap_ms;       /* --cmd-gap MS: pause between replayed commands */
	int stream_seconds;   /* --stream-seconds SEC: poll the finger state this long */
	int poll_ms;          /* --poll-ms MS: GetFingerState (0x17) cadence */
	int do_decrypt;       /* --decrypt: decrypt EP 0x82 using the command's blob */
	const char *dec_key_file; /* --dec-key FILE: explicit key[32] (else auto) */
	int do_image;         /* --image: after --cmd, read plaintext frames from EP 0x82 */
	const char *image_out;/* --image-out FILE: where to save the EP 0x82 stream */
	const char *pgm_out;  /* --pgm-out FILE: reconstruct 200x300 PGM via open 2-band IR */
	const char *deliver_sock; /* --deliver-sock PATH: send reconstructed image to virtual_image */
	int keep_dump_keys;   /* --keep-dump-keys: do not replace 0x02 blob key/IV with fresh RNG */
	int cv_mode;   /* 0 zeros | 1 file(o->cv) | 2 RSA(premaster) | 3 RSA(random)
			* | 4 sign transcript with a fresh key we present
			* | 5 vendor CertificateVerify: master-keyed SSLv3 hash,
			*     raw PKCS#1, signed with o->cvkey (DataID 0x0d) */
	int cv_rev;    /* byte-reverse the signed 0x0f body (as the vendor does) */
	RSA *cvkey;    /* device-provisioned client private key (cv_mode 5) */
	/* The sensor uses TWO distinct RSA keys: the Certificate carries the
	 * client key (storage DataID 0xc) while the ClientKeyExchange is
	 * encrypted to the server key (DataID 0xa).  When ckemod is NULL the
	 * Certificate key is reused for the CKE (the old, wrong behaviour). */
	const unsigned char *ckemod;
	int ckemodle;
};

struct app_rec {
	const unsigned char *p;
	int len;
};

/* Parse the vendor's ssl_app.bin: repeated 4-byte little-endian length followed
 * by that many plaintext AppData bytes. */
static int parse_app_records(const unsigned char *d, int total,
			     struct app_rec *r, int max)
{
	int off = 0, n = 0;

	while (off + 4 <= total && n < max) {
		unsigned long ln = (unsigned long)d[off] |
				   ((unsigned long)d[off + 1] << 8) |
				   ((unsigned long)d[off + 2] << 16) |
				   ((unsigned long)d[off + 3] << 24);
		off += 4;
		if (ln > (unsigned long)(total - off))
			break;
		r[n].p = d + off;
		r[n].len = (int)ln;
		n++;
		off += (int)ln;
	}
	return n;
}

/* Offline: list the records in an ssl_app.bin so a replay range can be chosen
 * without a sensor. */
static int ssl_app_info(const char *path)
{
	static struct app_rec rec[8192];
	int total = 0, nrec, i;
	unsigned char *data = read_file(path, &total);

	if (!data) {
		fprintf(stderr, "cannot read %s\n", path);
		return 1;
	}
	nrec = parse_app_records(data, total, rec, 8192);
	printf("%s: %d bytes, %d record(s)\n", path, total, nrec);
	for (i = 0; i < nrec; i++) {
		const unsigned char *p = rec[i].p;
		int n = rec[i].len;
		char kind[24] = "";

		if (n >= 5 && p[0] == 0x02 && p[1] == 0x10 &&
		    p[2] == 0x01 && p[3] == 0x00 && p[4] == 0x00)
			snprintf(kind, sizeof(kind), "live capture");
		else if (n >= 1 && p[0] == 0x02)
			snprintf(kind, sizeof(kind), "command");
		else if (n >= 1 && p[0] == 0x06)
			snprintf(kind, sizeof(kind), "patch/DB");
		else if (n == 1 && p[0] == 0x1a)
			snprintf(kind, sizeof(kind), "unload patch");
		else if (n >= 1 && p[0] == 0x17)
			snprintf(kind, sizeof(kind), "finger state poll");
		else if (n >= 1 && p[0] == 0x12)
			snprintf(kind, sizeof(kind), "0x12 config");
		else if (n >= 1 && p[0] == 0x1f)
			snprintf(kind, sizeof(kind), "SPI read");
		printf("%3d  %5d  %-18s %02x %02x %02x %02x\n", i, n, kind,
		       n > 0 ? p[0] : 0, n > 1 ? p[1] : 0,
		       n > 2 ? p[2] : 0, n > 3 ? p[3] : 0);
	}
	free(data);
	return 0;
}

/* EP 0x81 carries a stream of TLS records.  A USB bulk IN transfer shorter
 * than the device packet makes the host controller discard the rest of that
 * packet, so never ask for just a 5-byte header: read large chunks and
 * reassemble records here.  Leftover bytes survive across commands because a
 * reply can legitimately arrive after more than one read timeout. */
struct cmd_in_stream {
	unsigned char buf[65536];
	int len;
};
static struct cmd_in_stream g_cmd_in;

/* Last hard libusb error seen while filling g_cmd_in, so a failed reply read
 * can report why instead of just "failed". */
static int g_cmd_in_err;

static void cmd_in_reset(void)
{
	g_cmd_in.len = 0;
	g_cmd_in_err = 0;
}

/* Append one bulk chunk to the stream.  Returns bytes added, 0 on timeout,
 * or -1 on a hard endpoint error. */
static int cmd_in_fill(libusb_device_handle *h, unsigned timeout_ms)
{
	int got = 0;
	int room = (int)sizeof(g_cmd_in.buf) - g_cmd_in.len;
	int r;

	if (room <= 0)
		return -1;
	r = libusb_bulk_transfer(h, EP_CMD_IN, g_cmd_in.buf + g_cmd_in.len,
				 room, &got, timeout_ms ? timeout_ms : 1);
	if (r == LIBUSB_ERROR_TIMEOUT)
		return 0;
	if (r == LIBUSB_ERROR_PIPE) {
		g_cmd_in_err = r;
		libusb_clear_halt(h, EP_CMD_IN);
		return -1;
	}
	if (r < 0) {
		g_cmd_in_err = r;
		return -1;
	}
	g_cmd_in.len += got;
	return got;
}

static int tls_header_ok(const unsigned char *p)
{
	int type = p[0];
	int len = (p[3] << 8) | p[4];

	return p[1] == 0x03 && p[2] == 0x00 &&
	       (type == 0x14 || type == 0x15 || type == 0x16 ||
		type == 0x17) && len >= 1 && len <= 0x4800;
}

/* Drop bytes until a plausible TLS record header is at the front, so a
 * misaligned or truncated record cannot poison every later read. */
static void cmd_in_resync(int dbg)
{
	int i;

	if (g_cmd_in.len < 5)
		return;
	for (i = 0; i <= g_cmd_in.len - 5; i++) {
		if (tls_header_ok(g_cmd_in.buf + i)) {
			if (i) {
				if (dbg)
					printf("       ep81: resync dropped %d "
					       "stale byte(s)\n", i);
				memmove(g_cmd_in.buf, g_cmd_in.buf + i,
					(size_t)(g_cmd_in.len - i));
				g_cmd_in.len -= i;
			}
			return;
		}
	}
	if (dbg)
		printf("       ep81: no record header in %d buffered byte(s): "
		       "%02x %02x %02x %02x %02x\n", g_cmd_in.len,
		       g_cmd_in.len > 0 ? g_cmd_in.buf[0] : 0,
		       g_cmd_in.len > 1 ? g_cmd_in.buf[1] : 0,
		       g_cmd_in.len > 2 ? g_cmd_in.buf[2] : 0,
		       g_cmd_in.len > 3 ? g_cmd_in.buf[3] : 0,
		       g_cmd_in.len > 4 ? g_cmd_in.buf[4] : 0);
	g_cmd_in.len = 0;
}

/* Read one complete TLS record from EP 0x81 into rec (5-byte header + body).
 * Returns the record size, 0 if no complete record arrived within first_ms
 * (partial data stays buffered for the next call), or <0 on endpoint error. */
static int read_tls_record(libusb_device_handle *h, unsigned char *rec, int cap,
			   unsigned first_ms, int dbg)
{
	int len, r;

	while (g_cmd_in.len < 5) {
		r = cmd_in_fill(h, g_cmd_in.len ? 25 : first_ms);
		if (r < 0)
			return -1;
		if (r == 0)
			return 0;   /* nothing yet; keep any partial header */
	}
	if (!tls_header_ok(g_cmd_in.buf)) {
		cmd_in_resync(dbg);
		if (g_cmd_in.len < 5)
			return 0;
	}
	len = (g_cmd_in.buf[3] << 8) | g_cmd_in.buf[4];
	if (5 + len > cap) {
		fprintf(stderr, "  reply record too large (%d bytes)\n", len);
		cmd_in_resync(dbg);
		return -1;
	}
	while (g_cmd_in.len < 5 + len) {
		r = cmd_in_fill(h, 25);
		if (r < 0)
			return -1;
		if (r == 0)
			return 0;   /* keep the partial record */
	}
	memcpy(rec, g_cmd_in.buf, (size_t)(5 + len));
	if (g_cmd_in.len > 5 + len)
		memmove(g_cmd_in.buf, g_cmd_in.buf + 5 + len,
			(size_t)(g_cmd_in.len - 5 - len));
	g_cmd_in.len -= 5 + len;
	return 5 + len;
}

/* Consume the sensor's TLS reply records, decrypting each one so recv_seq and
 * the receive IV stay in step with the sensor.  Reading on record boundaries
 * keeps a batched or delayed reply from desynchronising the session. */
static int read_replies(libusb_device_handle *h, struct conn *c,
			unsigned first_ms, unsigned inter_ms,
			int maxrec, int dbg)
{
	static unsigned char rec[TBUFSZ];
	static unsigned char plain[TBUFSZ];
	int n, total = 0;

	for (n = 0; n < maxrec; n++) {
		int rl = read_tls_record(h, rec, sizeof(rec),
					 n ? inter_ms : first_ms, dbg);

		if (rl == 0)
			break;
		if (rl < 0) {
			int j, show = g_cmd_in.len < 16 ? g_cmd_in.len : 16;

			printf("       reply read failed");
			if (g_cmd_in_err)
				printf(" (%s)", libusb_error_name(g_cmd_in_err));
			if (g_cmd_in.len > 0) {
				printf(" (%d buffered: ", g_cmd_in.len);
				for (j = 0; j < show; j++)
					printf("%02x ", g_cmd_in.buf[j]);
				printf(")");
			}
			printf("\n");
			return -1;
		}
		total += rl;
		{
			int type = rec[0];
			int bl = (rec[3] << 8) | rec[4];

			if (type == 0x14) {
				if (dbg)
					printf("       reply CCS (%d bytes)\n",
					       bl);
			} else {
				int pl = open_record(c, (unsigned char)type,
						     rec + 5, bl, plain);

				if (pl < 0) {
					printf("       reply 0x%02x %d B: decrypt "
					       "FAILED (recv_seq=%llu)\n", type,
					       bl, (unsigned long long)c->recv_seq);
				} else if (dbg) {
					printf("       reply 0x%02x %d B -> %d B: ",
					       type, bl, pl);
					hexdump("", plain, pl > 32 ? 32 : pl);
				}
			}
		}
	}
	return total;
}

/* Send one sealed buffer on EP 0x01 without reading a reply. */
static int send_bulk(libusb_device_handle *h, const unsigned char *buf, int len)
{
	int xfer = 0;
	int r = libusb_bulk_transfer(h, EP_CMD_OUT, (unsigned char *)buf, len,
				     &xfer, TIMEOUT_MS);

	if (r < 0) {
		fprintf(stderr, "  bulk OUT failed: %s\n", libusb_error_name(r));
		return -1;
	}
	return 0;
}

/* Does --ssl-skip-list LIST cover record index i?  Accepts "3" and "6-12". */
static int ssl_index_skipped(const char *list, int i)
{
	char buf[512], *tok, *save = NULL;

	if (!list || !*list)
		return 0;
	snprintf(buf, sizeof(buf), "%s", list);
	for (tok = strtok_r(buf, ", ", &save); tok;
	     tok = strtok_r(NULL, ", ", &save)) {
		char *dash = strchr(tok, '-');
		long a, b;

		if (dash) {
			*dash = '\0';
			a = strtol(tok, NULL, 0);
			b = strtol(dash + 1, NULL, 0);
		} else {
			a = b = strtol(tok, NULL, 0);
		}
		if (i >= a && i <= b)
			return 1;
	}
	return 0;
}

/* Concurrent reader threads for EP 0x81 (TLS command replies) and EP 0x82
 * (image / SPI bulk data).  Disassembly of HP's validity-sensor shows that
 * callers block synchronously for each command's EP 0x81 reply
 * (scsSensorWaitForCommandReply, 15 s timeout) while dedicated USB reader
 * threads keep bulk-IN URBs posted on BOTH EP 0x81 and EP 0x82 concurrently.
 * Running two reader threads here eliminates endpoint starvation and ordering
 * races (e.g. 0x1f SPI reads emitting EP 0x82 data and EP 0x81 status
 * simultaneously, or 0x17 GetFingerState polls streaming alongside EP 0x82). */
struct usb_pipes {
	libusb_device_handle *h;
	pthread_mutex_t mu;
	pthread_cond_t cv81;
	pthread_cond_t cv82;
	pthread_t th81;
	pthread_t th82;
	int stop;
	int err81;
	unsigned char *buf81;
	size_t len81;
	size_t cap81;
	unsigned char *buf82;
	size_t len82;
	size_t cap82;
	long long last82_ms;
};

static long long mono_ms_now(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (long long)ts.tv_sec * 1000LL + (long long)(ts.tv_nsec / 1000000L);
}

static void cond_wait_ms(pthread_cond_t *cv, pthread_mutex_t *mu, unsigned ms)
{
	struct timespec ts;
	long add_ns = (long)(ms % 1000U) * 1000000L;

	clock_gettime(CLOCK_REALTIME, &ts);
	ts.tv_sec += (time_t)(ms / 1000U);
	ts.tv_nsec += add_ns;
	if (ts.tv_nsec >= 1000000000L) {
		ts.tv_sec += 1;
		ts.tv_nsec -= 1000000000L;
	}
	pthread_cond_timedwait(cv, mu, &ts);
}

static void *ep81_reader_main(void *arg)
{
	struct usb_pipes *p = (struct usb_pipes *)arg;
	unsigned char chunk[16384];

	for (;;) {
		int got = 0, r;

		pthread_mutex_lock(&p->mu);
		if (p->stop) {
			pthread_mutex_unlock(&p->mu);
			break;
		}
		pthread_mutex_unlock(&p->mu);

		r = libusb_bulk_transfer(p->h, EP_CMD_IN, chunk,
					 (int)sizeof(chunk), &got, 40);
		if (r == LIBUSB_ERROR_TIMEOUT)
			continue;
		pthread_mutex_lock(&p->mu);
		if (r == LIBUSB_ERROR_PIPE) {
			p->err81 = r;
			libusb_clear_halt(p->h, EP_CMD_IN);
			pthread_cond_broadcast(&p->cv81);
			pthread_mutex_unlock(&p->mu);
			usleep(5000);
			continue;
		}
		if (r < 0) {
			p->err81 = r;
			pthread_cond_broadcast(&p->cv81);
			pthread_mutex_unlock(&p->mu);
			if (r == LIBUSB_ERROR_NO_DEVICE)
				break;
			usleep(5000);
			continue;
		}
		if (got > 0 && p->len81 + (size_t)got <= p->cap81) {
			memcpy(p->buf81 + p->len81, chunk, (size_t)got);
			p->len81 += (size_t)got;
			pthread_cond_broadcast(&p->cv81);
		}
		pthread_mutex_unlock(&p->mu);
	}
	return NULL;
}

static void *ep82_reader_main(void *arg)
{
	struct usb_pipes *p = (struct usb_pipes *)arg;
	unsigned char chunk[16384];

	for (;;) {
		int got = 0, r;

		pthread_mutex_lock(&p->mu);
		if (p->stop) {
			pthread_mutex_unlock(&p->mu);
			break;
		}
		pthread_mutex_unlock(&p->mu);

		r = libusb_bulk_transfer(p->h, EP_IMAGE_IN, chunk,
					 (int)sizeof(chunk), &got, 40);
		if (r == LIBUSB_ERROR_TIMEOUT)
			continue;
		if (r == LIBUSB_ERROR_PIPE) {
			libusb_clear_halt(p->h, EP_IMAGE_IN);
			usleep(5000);
			continue;
		}
		if (r < 0) {
			if (r == LIBUSB_ERROR_NO_DEVICE)
				break;
			usleep(5000);
			continue;
		}
		if (got > 0) {
			pthread_mutex_lock(&p->mu);
			if (p->len82 + (size_t)got <= p->cap82) {
				memcpy(p->buf82 + p->len82, chunk, (size_t)got);
				p->len82 += (size_t)got;
				p->last82_ms = mono_ms_now();
				pthread_cond_broadcast(&p->cv82);
			}
			pthread_mutex_unlock(&p->mu);
		}
	}
	return NULL;
}

static int pipes_start(struct usb_pipes *p, libusb_device_handle *h,
		       size_t cap82)
{
	memset(p, 0, sizeof(*p));
	p->h = h;
	p->cap81 = 262144;
	p->cap82 = cap82;
	p->buf81 = malloc(p->cap81);
	p->buf82 = malloc(p->cap82);
	if (!p->buf81 || !p->buf82) {
		free(p->buf81);
		free(p->buf82);
		return -1;
	}
	pthread_mutex_init(&p->mu, NULL);
	pthread_cond_init(&p->cv81, NULL);
	pthread_cond_init(&p->cv82, NULL);
	if (pthread_create(&p->th81, NULL, ep81_reader_main, p) != 0) {
		free(p->buf81);
		free(p->buf82);
		return -1;
	}
	if (pthread_create(&p->th82, NULL, ep82_reader_main, p) != 0) {
		pthread_mutex_lock(&p->mu);
		p->stop = 1;
		pthread_mutex_unlock(&p->mu);
		pthread_join(p->th81, NULL);
		free(p->buf81);
		free(p->buf82);
		return -1;
	}
	return 0;
}

static void pipes_stop(struct usb_pipes *p)
{
	pthread_mutex_lock(&p->mu);
	p->stop = 1;
	pthread_cond_broadcast(&p->cv81);
	pthread_cond_broadcast(&p->cv82);
	pthread_mutex_unlock(&p->mu);
	pthread_join(p->th81, NULL);
	pthread_join(p->th82, NULL);
	pthread_cond_destroy(&p->cv81);
	pthread_cond_destroy(&p->cv82);
	pthread_mutex_destroy(&p->mu);
	free(p->buf81);
	free(p->buf82);
}

/* Wait up to timeout_ms for at least one complete TLS record on EP 0x81,
 * decrypting every complete record currently buffered so recv_seq and the CBC
 * receive IV stay synchronized.  Returns total record bytes consumed (>0),
 * 0 on timeout, or -1 on endpoint error. */
static int pipes_wait_reply(struct usb_pipes *p, struct conn *c,
			    unsigned timeout_ms, int *status_out, int dbg)
{
	static unsigned char rec[TBUFSZ];
	static unsigned char plain[TBUFSZ];
	long long deadline = mono_ms_now() + (long long)timeout_ms;
	int consumed = 0;

	if (status_out)
		*status_out = -1;

	for (;;) {
		int have_rec = 0;
		int hard_err = 0;

		pthread_mutex_lock(&p->mu);
		for (;;) {
			/* Resync to a valid TLS record header if needed. */
			while (p->len81 >= 5 && !tls_header_ok(p->buf81)) {
				memmove(p->buf81, p->buf81 + 1, --p->len81);
			}
			if (p->len81 >= 5) {
				size_t rlen = 5U + (((size_t)p->buf81[3] << 8) |
						    (size_t)p->buf81[4]);
				if (p->len81 >= rlen && rlen <= sizeof(rec)) {
					memcpy(rec, p->buf81, rlen);
					p->len81 -= rlen;
					if (p->len81 > 0)
						memmove(p->buf81,
							p->buf81 + rlen,
							p->len81);
					have_rec = (int)rlen;
					break;
				}
			}
			if (consumed > 0) {
				/* Already got at least one record; drain only
				 * what is already buffered. */
				break;
			}
			if (p->err81 != 0) {
				hard_err = p->err81;
				p->err81 = 0;
				break;
			}
			long long rem = deadline - mono_ms_now();
			if (rem <= 0)
				break;
			cond_wait_ms(&p->cv81, &p->mu,
				     rem > 50 ? 50U : (unsigned)rem);
		}
		pthread_mutex_unlock(&p->mu);

		if (have_rec > 0) {
			int type = rec[0];
			int bl = (rec[3] << 8) | rec[4];

			consumed += have_rec;
			if (type != 0x14) {
				int pl = open_record(c, (unsigned char)type,
						     rec + 5, bl, plain);
				if (pl < 0) {
					printf("       reply 0x%02x %d B: "
					       "decrypt FAILED\n", type, bl);
				} else {
					if (pl >= 2 && status_out &&
					    *status_out < 0)
						*status_out = plain[0] |
							      (plain[1] << 8);
					if (dbg) {
						printf("       reply 0x%02x "
						       "%d B -> %d B: ",
						       type, bl, pl);
						hexdump("", plain,
							pl > 32 ? 32 : pl);
					}
				}
			}
			continue;
		}
		if (hard_err != 0 && consumed == 0) {
			printf("       reply read failed (%s)\n",
			       libusb_error_name(hard_err));
			return -1;
		}
		break;
	}
	return consumed;
}

/* Discard non-image EP 0x82 data (such as an in-session 0x1f SPI read). */
static size_t pipes_discard_ep82(struct usb_pipes *p, unsigned wait_first_ms,
				 unsigned quiet_ms)
{
	long long start = mono_ms_now();
	size_t dropped = 0;

	pthread_mutex_lock(&p->mu);
	for (;;) {
		long long now = mono_ms_now();
		if (p->len82 == 0) {
			if (dropped > 0 ||
			    now - start >= (long long)wait_first_ms)
				break;
			cond_wait_ms(&p->cv82, &p->mu, 20);
		} else {
			dropped += p->len82;
			p->len82 = 0;
			cond_wait_ms(&p->cv82, &p->mu, quiet_ms);
			if (p->len82 == 0)
				break;
		}
	}
	pthread_mutex_unlock(&p->mu);
	return dropped;
}

/* Pop one capture command's EP 0x82 ciphertext segment. */
static int pipes_take_ep82_segment(struct usb_pipes *p, unsigned char *out,
				   size_t cap, long want_bytes,
				   unsigned first_ms, unsigned idle_ms)
{
	long long start = mono_ms_now();
	size_t take = 0;

	pthread_mutex_lock(&p->mu);
	for (;;) {
		long long now = mono_ms_now();
		if (want_bytes > 0 && p->len82 >= (size_t)want_bytes)
			break;
		if (p->len82 == 0) {
			if (now - start >= (long long)first_ms)
				break;
			cond_wait_ms(&p->cv82, &p->mu, 25);
		} else {
			if (now - p->last82_ms >= (long long)idle_ms)
				break;
			cond_wait_ms(&p->cv82, &p->mu, 25);
		}
	}
	take = p->len82;
	if (want_bytes > 0 && take > (size_t)want_bytes)
		take = (size_t)want_bytes;
	if (take > cap)
		take = cap;
	if (take > 0) {
		memcpy(out, p->buf82, take);
		p->len82 -= take;
		if (p->len82 > 0)
			memmove(p->buf82, p->buf82 + take, p->len82);
	}
	pthread_mutex_unlock(&p->mu);
	return (int)take;
}

/* Poll GetFingerState (0x17) while the EP 0x82 reader thread streams the live
 * swipe concurrently in the background.
 *
 * Two-phase timing (grounded in hardware ep82.pt / timeline.log measurements):
 *   1. Immediately on `02 10 01 00`, the sensor sends a single 272-byte arming
 *      frame (`01 01 00 00 7f 7f...`) and then waits silently until a finger
 *      touches the array.  Wait up to `touch_wait_s` (default >= 12 s) while
 *      fewer than 4,096 bytes (~15 scanlines) have arrived.
 *   2. Once >= 4,096 bytes have arrived (finger is swiping), keep polling 0x17
 *      until either `window_s` (if > 0) elapses or EP 0x82 goes quiet for
 *      `idle_stop_ms` (finger lifted), capped at 8 s post-contact. */
static int pipes_poll_live_swipe(struct usb_pipes *p, libusb_device_handle *h,
				 struct conn *c, unsigned char *out,
				 size_t cap, int touch_wait_s, int window_s,
				 int poll_ms, unsigned idle_stop_ms,
				 int *polls_out)
{
	unsigned char cmd17[1] = { CMD_GET_FINGER_STATE };
	unsigned char sealed[128];
	long long t0 = mono_ms_now();
	long long touch_deadline_ms = ((touch_wait_s >= 12) ? touch_wait_s : 15)
				      * 1000LL;
	long long contact_t0 = -1;
	long long post_cap_ms = (window_s > 0) ? ((long long)window_s * 1000LL)
					       : 8000LL;
	int polls = 0;
	size_t take = 0;

	if (poll_ms <= 0)
		poll_ms = 50;

	for (;;) {
		long long now = mono_ms_now();
		size_t cur_len;
		long long last_rx;

		pthread_mutex_lock(&p->mu);
		cur_len = p->len82;
		last_rx = p->last82_ms;
		pthread_mutex_unlock(&p->mu);

		if (cur_len >= 4096) {
			if (contact_t0 < 0)
				contact_t0 = now;
			if (now - contact_t0 >= post_cap_ms)
				break;
			if (window_s <= 0 &&
			    now - last_rx >= (long long)idle_stop_ms)
				break;
		} else {
			if (now - t0 >= touch_deadline_ms)
				break;
		}

		int sl = seal_record(c, 0x17, cmd17, 1, sealed);
		if (sl < 0 || send_bulk(h, sealed, sl) < 0)
			break;
		polls++;
		pipes_wait_reply(p, c, (unsigned)poll_ms, NULL, g_poll_debug);

		long long elapsed_step = mono_ms_now() - now;
		if (elapsed_step < (long long)poll_ms)
			usleep((unsigned)((long long)poll_ms - elapsed_step) *
			       1000U);
	}

	pthread_mutex_lock(&p->mu);
	take = p->len82 < cap ? p->len82 : cap;
	if (take > 0) {
		memcpy(out, p->buf82, take);
		p->len82 -= take;
		if (p->len82 > 0)
			memmove(p->buf82, p->buf82 + take, p->len82);
	}
	pthread_mutex_unlock(&p->mu);

	if (polls_out)
		*polls_out = polls;
	return (int)take;
}

/* Replay the vendor's complete ordered AppData stream (ssl_app.bin) inside the
 * established SSL session using concurrent EP 0x81 / EP 0x82 reader threads,
 * synchronous command ACKs (matching scsSensorWaitForCommandReply), automatic
 * 0x1a UnloadPatch protection before any 0x06 upload, and fresh per-session
 * CSPRNG AES-256 keys for every capture segment. */
static int replay_ssl_app(libusb_device_handle *h, struct conn *c,
			  struct hs_opt *o)
{
	static struct app_rec rec[8192];
	struct usb_pipes pipes;
	unsigned char *data, *seg, *all;
	size_t cap = 16 * 1024 * 1024;
	int total = 0, nrec, i, start, end, final = -1;
	int alllen = 0, skip_patch;
	int prev_baseline_off = 0, live_start_off = 0;
	int gap = o->cmd_gap_ms;
	int skipped_polls = 0;
	int patch_loaded = (g_patch_flag > 0);
	unsigned ack_timeout = o->reply_ms > 0 ? (unsigned)o->reply_ms : 2500U;

	data = read_file(o->ssl_app, &total);
	if (!data) {
		fprintf(stderr, "cannot read %s\n", o->ssl_app);
		return -1;
	}
	nrec = parse_app_records(data, total, rec, 8192);
	if (nrec <= 0) {
		fprintf(stderr, "%s: no length-prefixed records\n", o->ssl_app);
		free(data);
		return -1;
	}
	start = o->ssl_start;
	end = o->ssl_end >= 0 ? o->ssl_end : nrec - 1;
	if (start < 0)
		start = 0;
	if (end >= nrec)
		end = nrec - 1;
	if (start > end) {
		fprintf(stderr, "%s: empty record range %d..%d\n",
			o->ssl_app, start, end);
		free(data);
		return -1;
	}

	seg = malloc(cap);
	all = malloc(cap);
	if (!seg || !all) {
		fprintf(stderr, "out of memory for the ssl-app buffers\n");
		free(seg);
		free(all);
		free(data);
		return -1;
	}

	for (i = start; i <= end; i++)
		if (rec[i].len >= 5 && rec[i].p[0] == 0x02 &&
		    rec[i].p[1] == 0x10 && rec[i].p[2] == 0x01 &&
		    rec[i].p[3] == 0x00 && rec[i].p[4] == 0x00)
			final = i;

	printf("-> replaying %d AppData record(s) from %s (records %d..%d)\n",
	       end - start + 1, o->ssl_app, start, end);
	if (final >= 0) {
		printf("   live capture command: record %d\n", final);
		printf("   (calibrating & sampling empty baseline -- keep "
		       "finger OFF the sensor until SWIPE NOW)\n");
	}
	skip_patch = o->ssl_skip_patch;
	if (skip_patch)
		printf("   skipping 0x06/0x1a/0x1f records (--ssl-skip-patch)\n");
	fflush(stdout);

	drain(h);
	cmd_in_reset();
	if (pipes_start(&pipes, h, cap) != 0) {
		fprintf(stderr, "cannot start concurrent USB reader threads\n");
		free(seg);
		free(all);
		free(data);
		return -1;
	}

	for (i = start; i <= end; i++) {
		const unsigned char *orig_cmd = rec[i].p;
		int cl = rec[i].len;
		unsigned char *mcmd = NULL;
		const unsigned char *cmd = orig_cmd;
		const unsigned char *key = NULL, *iv = NULL;
		unsigned char fresh_key[32], fresh_iv[32];
		int has, kb = 256, is_final;
		unsigned char *apprec;
		int al, n, st_code = -1;

		if (cl <= 0)
			continue;
		if (ssl_index_skipped(o->ssl_skip_list, i)) {
			printf("   [rec %d] %d bytes  (skip-list)\n", i, cl);
			continue;
		}
		if (cmd[0] == CMD_GET_FINGER_STATE) {
			skipped_polls++;
			continue;
		}
		if (o->ssl_only && cmd[0] != 0x02 && cmd[0] != 0x12) {
			printf("   [rec %d] %d bytes  (non-command, skipped)\n",
			       i, cl);
			continue;
		}
		if (skip_patch &&
		    (cmd[0] == CMD_DOWNLOAD_PATCH ||
		     cmd[0] == CMD_UNLOAD_PATCH ||
		     cmd[0] == CMD_SPI_READ)) {
			printf("   [rec %d] %d bytes  (patch/DB/SPI, skipped)\n",
			       i, cl);
			continue;
		}

		/* Guard against uploading a 0x06 patch/DB while a previous
		 * patch is still resident in sensor RAM (e.g. when --ssl-start
		 * skipped the preceding 0x1a UnloadPatch): the Falcon firmware
		 * otherwise rejects 0x06 by halting the bulk pipes. */
		if (cmd[0] == CMD_DOWNLOAD_PATCH && patch_loaded) {
			unsigned char ucmd[1] = { CMD_UNLOAD_PATCH };
			unsigned char urec[128];
			int ul = seal_record(c, 0x17, ucmd, 1, urec);
			int ust = -1;

			if (g_ssl_debug)
				printf("   [auto] sending 0x1a UnloadPatch "
				       "before 0x06 upload\n");
			if (ul > 0 && send_bulk(h, urec, ul) == 0) {
				pipes_wait_reply(&pipes, c, ack_timeout,
						 &ust, g_ssl_debug);
				patch_loaded = 0;
			}
		}

		has = find_security_params(orig_cmd, cl, &key, &iv, &kb) == 0;
		is_final = (i == final);

		/* Inject fresh CSPRNG AES key + IV per capture segment on live
		 * USB runs instead of reusing static keys from the dump. */
		if (has && !o->keep_dump_keys &&
		    randbytes(fresh_key, 32) == 0 &&
		    randbytes(fresh_iv, 32) == 0) {
			mcmd = malloc((size_t)cl);
			if (mcmd) {
				ptrdiff_t koff = key - orig_cmd;
				ptrdiff_t ivoff = iv - orig_cmd;

				memcpy(mcmd, orig_cmd, (size_t)cl);
				memcpy(mcmd + koff, fresh_key, 32);
				memcpy(mcmd + ivoff, fresh_iv, 32);
				cmd = mcmd;
				key = mcmd + koff;
				iv = mcmd + ivoff;
			}
		}

		/* Ensure no stale EP 0x82 control bytes precede a capture. */
		if (has || cmd[0] == 0x02)
			pipes_discard_ep82(&pipes, 0, 5);

		apprec = malloc((size_t)cl + 8192);
		if (!apprec) {
			fprintf(stderr, "out of memory for an AppData record\n");
			free(mcmd);
			break;
		}
		if (o->ssl_frag > 0 && cl > o->ssl_frag) {
			int off = 0;

			al = 0;
			while (off < cl) {
				int chunk = cl - off;
				int l;

				if (chunk > o->ssl_frag)
					chunk = o->ssl_frag;
				l = seal_record(c, 0x17, cmd + off, chunk,
						apprec + al);
				if (l < 0) {
					al = -1;
					break;
				}
				al += l;
				off += chunk;
			}
		} else {
			al = seal_record(c, 0x17, cmd, cl, apprec);
		}
		printf("   [rec %d] %d bytes (cmd 0x%02x)%s%s\n",
		       i, cl, cmd[0],
		       has ? "  (rekey)" : "",
		       is_final ? "  (live capture)" : "");
		fflush(stdout);

		n = al < 0 ? -1 : send_bulk(h, apprec, al);
		if (n < 0) {
			printf("       command STALLed; clearing halt\n");
			libusb_clear_halt(h, EP_CMD_OUT);
			usleep(100 * 1000);
			n = al < 0 ? -1 : send_bulk(h, apprec, al);
		}
		free(apprec);
		if (n < 0) {
			printf("       command failed after retry; stopping replay\n");
			free(mcmd);
			break;
		}

		/* Wait synchronously for every command's EP 0x81 TLS reply
		 * (while EP 0x82 streams in parallel on its own thread). */
		{
			int rb = pipes_wait_reply(&pipes, c,
						  is_final ? 500U : ack_timeout,
						  &st_code, g_ssl_debug);
			if (rb < 0) {
				printf("       (reply read error)\n");
			} else if (g_ssl_debug && rb > 0) {
				printf("       [rec %d] ACK %d B (status 0x%04x)\n",
				       i, rb, st_code >= 0 ? st_code : 0xffff);
			}
		}

		if (cmd[0] == CMD_UNLOAD_PATCH)
			patch_loaded = 0;
		else if (cmd[0] == CMD_DOWNLOAD_PATCH && st_code == 0)
			patch_loaded = 1;

		if (has) {
			int dl, pl;

			if (is_final) {
				int polls = 0, sl;

				live_start_off = prev_baseline_off;
				printf("\n   *** GO - swipe now (sensor armed; "
				       "swipe slowly, full length) ***\n");
				fflush(stdout);
				sl = pipes_poll_live_swipe(&pipes, h, c, seg,
							   cap, o->swipe_wait,
							   o->stream_seconds,
							   o->poll_ms, 450,
							   &polls);
				dl = sl > 0 ? (sl & ~15) : 0;
				pl = dl > 0 ? aes_cbc_decrypt(key, kb, iv,
							      seg, dl,
							      all + alllen) : -1;
				printf("       capture: %d poll(s), %d bytes "
				       "-> ", polls, sl);
			} else {
				long want = segment_size(cmd, cl);
				int sl = pipes_take_ep82_segment(&pipes, seg,
								 cap, want,
								 2000, 120);

				prev_baseline_off = alllen;
				dl = sl > 0 ? (sl & ~15) : 0;
				pl = dl > 0 ? aes_cbc_decrypt(key, kb, iv,
							      seg, dl,
							      all + alllen) : -1;
				printf("       segment %d bytes -> ", sl);
			}
			if (pl > 0) {
				alllen += pl;
				printf("%d plaintext\n", pl);
			} else {
				printf("no data\n");
			}
		} else if (cmd[0] == 0x02) {
			/* Plaintext calibration scan (e.g. 02 d0 00 <u16 nlines>
			 * or 02 10 01 0c): the sensor scans `nlines` rows and
			 * streams them unencrypted on EP 0x82 over ~60-180 ms.
			 * Sending the next 0x02 command before EP 0x82 finishes
			 * halts EP 0x01 with LIBUSB_ERROR_PIPE! */
			int ncal = (cl >= 5) ? (cmd[3] | (cmd[4] << 8)) : 0;
			size_t cal_bytes = pipes_discard_ep82(&pipes, 2500, 80);

			printf("       calibration (%d lines): drained %zu B "
			       "on EP 0x82\n", ncal, cal_bytes);
		} else if (cmd[0] == CMD_SPI_READ) {
			size_t dropped = pipes_discard_ep82(&pipes, 1500, 30);

			if (g_ssl_debug && dropped > 0)
				printf("       [rec %d] drained %zu SPI EP82 "
				       "byte(s)\n", i, dropped);
			if (o->spi_wait_ms > 0)
				usleep((unsigned)o->spi_wait_ms * 1000U);
		} else {
			size_t dropped = pipes_discard_ep82(&pipes, 5, 10);

			if (g_ssl_debug && dropped > 0)
				printf("       [rec %d] drained %zu stale EP82 "
				       "byte(s)\n", i, dropped);
		}

		if (!is_final && gap > 0)
			usleep((unsigned)gap * 1000U);
		free(mcmd);
		fflush(stdout);
	}

	pipes_stop(&pipes);

	if (skipped_polls)
		printf("   skipped %d file GetFingerState record(s); polled live\n",
		       skipped_polls);
	if (o->image_out && alllen > 0) {
		FILE *ofp = fopen(o->image_out, "wb");

		if (ofp) {
			fwrite(all, 1, (size_t)alllen, ofp);
			fclose(ofp);
			printf("-> wrote %d plaintext bytes to %s\n",
			       alllen, o->image_out);
		} else {
			fprintf(stderr, "cannot write %s\n", o->image_out);
		}
	} else if (alllen == 0) {
		printf("-> no image data captured\n");
	}
	printf("   ssl-app replay: %d plaintext bytes total\n", alllen);
	if (alllen > 0) {
		int recon_off = (live_start_off > 0 && live_start_off < alllen)
				? live_start_off : 0;

		summarize_image(all + recon_off, alllen - recon_off);
		finish_open_image(all + recon_off, alllen - recon_off,
				  o->pgm_out, o->deliver_sock);
	}
	free(seg);
	free(all);
	free(data);
	return alllen;
}

static int handshake(libusb_device_handle *h, const unsigned char *mod, int modlen,
		     struct hs_opt *o)
{
	unsigned char random[32], srandom[32], premaster[48];
	unsigned char ch_rec[128], ch_hs[128], tunnel[TBUFSZ];
	unsigned char resp[TBUFSZ];
	unsigned char enc[MODLEN];
	unsigned char cert_hs[MODLEN + 32], cke_hs[256 + 4], cv_hs[256 + 4];
	unsigned char rec1[TBUFSZ], flight[TBUFSZ];
	unsigned char master[48], keyblock[136];
	unsigned char hs[4096], fin_body[36];
	unsigned char ccs[6] = {0x14, 0x03, 0x00, 0x00, 0x01, 0x01};
	struct conn c;
	int ch_reclen, sh_reclen, ch_hslen, sh_hslen, p, n, len, hslen;
	int cert_len, cke_len, cv_len, r1, fin, verified = 0;
	unsigned char ownmod[MODLEN];
	RSA *ownrsa = NULL;
	const unsigned char *cm = o->ckemod ? o->ckemod : mod;
	int cmle = o->ckemod ? o->ckemodle : o->modle;

	if (randbytes(random, 32) < 0 || randbytes(premaster, 48) < 0)
		return -1;
	premaster[0] = 0x03;
	premaster[1] = 0x00;

	if (o->cv_mode == 4) {
		ownrsa = gen_rsa(ownmod, MODLEN);
		if (!ownrsa) {
			printf("RSA key generation failed\n");
			return -1;
		}
		/* The vendor copies the modulus into the Certificate verbatim
		 * from flash, which our model reads little-endian; emit ours the
		 * same way so the sensor parses the number we actually signed. */
		if (o->modle)
			reverse_buf(ownmod, MODLEN);
		printf("   Certificate carries our own fresh RSA-2048 key (%s endian)\n",
		       o->modle ? "little" : "big");
	}

	/* --- ClientHello --- */
	ch_reclen = build_clienthello(ch_rec, random);
	ch_hslen = ch_reclen - 5;
	memcpy(ch_hs, ch_rec + 5, (size_t)ch_hslen);
	tunnel[0] = CMD_SSL_TUNNEL;
	tunnel[1] = (unsigned char)(ch_reclen & 0xff);
	tunnel[2] = (unsigned char)((ch_reclen >> 8) & 0xff);
	memcpy(tunnel + 3, ch_rec, (size_t)ch_reclen);
	printf("-> ClientHello (%d-byte record)\n", ch_reclen);
	n = send_cmd(h, tunnel, 3 + ch_reclen, resp, sizeof(resp));
	if (n < 5 || resp[0] != 0x16 || resp[5] != 0x02) {
		printf("<- no ServerHello (n=%d, first=0x%02x)\n", n, n > 0 ? resp[0] : 0);
		if (n >= 7 && resp[0] == 0x15)
			printf("   ALERT level %u desc 0x%02x\n", resp[5], resp[6]);
		return -1;
	}
	sh_reclen = (resp[3] << 8) | resp[4];
	sh_hslen = sh_reclen;
	/* Raw TLS record layout on ep 0x81:
	 *   [0] type [1..2] ver [3..4] rec len [5] hs type [6..8] hs len
	 *   [9..10] ver [11..42] server_random ...
	 * The random is at offset 11.  (An earlier version read resp+6, i.e.
	 * the handshake length + version bytes, producing a garbage
	 * server_random -- hence a master secret the sensor could never match
	 * (it has the real one), hence the fatal alert 0x2f.) */
	if (sh_reclen < 43) {
		printf("<- ServerHello too short (%d)\n", sh_reclen);
		return -1;
	}
	memcpy(srandom, resp + 11, 32);
	printf("<- ServerHello record=%d bytes\n", sh_reclen);
	{
		int sidlen = resp[43];
		printf("   suite=0x%02x%02x compression=0x%02x sid=",
		       resp[51], resp[52], resp[53]);
		if (sidlen > 0 && sidlen < 32)
			fwrite(resp + 44, 1, (size_t)sidlen, stdout);
		printf("\n");
	}
	printf("   server_random=");
	for (p = 0; p < 32; p++)
		printf("%02x", srandom[p]);
	printf("\n   client_random=");
	for (p = 0; p < 32; p++)
		printf("%02x", random[p]);
	printf("\n");
	if (sh_reclen + 5 > n) {
		printf("   (short server flight)\n");
		return -1;
	}

	/* --- client flight messages --- */
	len = 0;
	if (o->have_cert) {
		/* Certificate: 00 01 15 00 01 08 00 01 00 00 01 00 01 00 || modulus */
		cert_hs[0] = 0x0b; cert_hs[1] = 0x00; cert_hs[2] = 0x01; cert_hs[3] = 0x0e;
		memcpy(cert_hs + 4, (const unsigned char[]){0x00,0x01,0x15,0x00,0x01,0x08,
			0x00,0x01,0x00,0x00,0x01,0x00,0x01,0x00}, 14);
		memcpy(cert_hs + 18, ownrsa ? ownmod : mod, (size_t)modlen);
		cert_len = 18 + modlen;
		len += cert_len;
	} else {
		cert_len = 0;
	}

	if (rsa_pkcs1_encrypt(cm, modlen, cmle, premaster, 48, enc) < 0) {
		printf("RSA encrypt failed\n");
		return -1;
	}
	cke_hs[0] = 0x10; cke_hs[1] = 0x00; cke_hs[2] = 0x01; cke_hs[3] = 0x00;
	memcpy(cke_hs + 4, enc, (size_t)modlen);
	cke_len = 4 + modlen;
	len += cke_len;

	if (o->have_cv) {
		cv_hs[0] = 0x0f; cv_hs[1] = 0x00; cv_hs[2] = 0x01; cv_hs[3] = 0x00;
		if (o->cv_mode == 2) {
			/* Second RSA blob = the premaster again: tests whether the
			 * 0x0f must decrypt to the same premaster as the CKE. */
			if (rsa_pkcs1_encrypt(mod, modlen, o->modle, premaster, 48,
					      cv_hs + 4) < 0)
				return -1;
		} else if (o->cv_mode == 3) {
			/* A well-formed PKCS#1 block of unrelated content: tests
			 * whether the sensor validates only the block form. */
			unsigned char rnd[48];
			if (randbytes(rnd, 48) < 0)
				return -1;
			rnd[0] = 0x03; rnd[1] = 0x00;
			if (rsa_pkcs1_encrypt(mod, modlen, o->modle, rnd, 48,
					      cv_hs + 4) < 0)
				return -1;
		} else if (o->cv_mode == 4) {
			/* Sign the transcript with the fresh key whose modulus we
			 * just put in the Certificate: proves whether the sensor
			 * trusts the client certificate we present. */
			unsigned char dig[36], sig[512];
			unsigned int sl = 0;
			int tl = 0;

			memcpy(hs + tl, ch_hs, (size_t)ch_hslen); tl += ch_hslen;
			memcpy(hs + tl, resp + 5, (size_t)sh_hslen); tl += sh_hslen;
			if (cert_len) {
				memcpy(hs + tl, cert_hs, (size_t)cert_len);
				tl += cert_len;
			}
			memcpy(hs + tl, cke_hs, (size_t)cke_len); tl += cke_len;
			md5_sha1(hs, tl, dig);
			if (!ownrsa ||
			    RSA_sign(NID_md5_sha1, dig, 36, sig, &sl, ownrsa) != 1) {
				printf("CertificateVerify signing failed\n");
				return -1;
			}
			if (o->cv_rev)
				reverse_buf(sig, (int)sl);
			memcpy(cv_hs + 4, sig, 256);
			RSA_free(ownrsa);
			ownrsa = NULL;
		} else if (o->cv_mode == 5) {
			/* Faithful vendor CertificateVerify.  The sensor's
			 * scsSSLHsHashFinish runs the SSLv3 Finished
			 * construction keyed by the master secret, but with an
			 * EMPTY sender label for the 0x0f.  The 36-byte digest is
			 * then signed raw (PKCS#1 type 1, NO DigestInfo) by the
			 * device-provisioned client key (storage DataID 0x0d),
			 * whose modulus the sensor knows independently -- the
			 * Certificate still carries DataID 0xc, exactly as the
			 * vendor presents it. */
			unsigned char dig[36], sig[512], m2[48];
			int tl = 0;

			if (!o->cvkey) {
				printf("CertificateVerify: no --cv-key loaded\n");
				return -1;
			}
			ssl3_prf(premaster, 48, random, 32, srandom, 32, m2, 48);
			memcpy(hs + tl, ch_hs, (size_t)ch_hslen); tl += ch_hslen;
			memcpy(hs + tl, resp + 5, (size_t)sh_hslen); tl += sh_hslen;
			if (cert_len) {
				memcpy(hs + tl, cert_hs, (size_t)cert_len);
				tl += cert_len;
			}
			memcpy(hs + tl, cke_hs, (size_t)cke_len); tl += cke_len;
			ssl3_finished_ex(m2, hs, tl, NULL, 0, dig);
			printf("   CertificateVerify digest (MD5||SHA1): ");
			for (tl = 0; tl < 36; tl++)
				printf("%02x", dig[tl]);
			printf("\n");
			if (raw_pkcs1_sign(o->cvkey, dig, 36, sig) < 0) {
				printf("CertificateVerify signing failed\n");
				return -1;
			}
			if (o->cv_rev)
				reverse_buf(sig, 256);
			memcpy(cv_hs + 4, sig, 256);
		} else if (o->cv) {
			memcpy(cv_hs + 4, o->cv, 256);
		} else {
			memset(cv_hs + 4, 0, 256);
		}
		cv_len = 4 + 256;
		len += cv_len;
	} else {
		cv_len = 0;
	}

	/* one 16 record carrying all three messages */
	r1 = 0;
	rec1[r1++] = 0x16; rec1[r1++] = 0x03; rec1[r1++] = 0x00;
	rec1[r1++] = (unsigned char)(len >> 8); rec1[r1++] = (unsigned char)len;
	if (cert_len) { memcpy(rec1 + r1, cert_hs, (size_t)cert_len); r1 += cert_len; }
	memcpy(rec1 + r1, cke_hs, (size_t)cke_len); r1 += cke_len;
	if (cv_len) { memcpy(rec1 + r1, cv_hs, (size_t)cv_len); r1 += cv_len; }

	/* --- keys --- */
	ssl3_prf(premaster, 48, random, 32, srandom, 32, master, 48);
	ssl3_prf(master, 48, srandom, 32, random, 32, keyblock, 136);
	memcpy(c.cmac, keyblock + 0, 20);
	memcpy(c.smac, keyblock + 20, 20);
	memcpy(c.ckey, keyblock + 40, 32);
	memcpy(c.skey, keyblock + 72, 32);
	memcpy(c.civ, keyblock + 104, 16);
	memcpy(c.siv, keyblock + 120, 16);
	c.send_seq = c.recv_seq = 0;

	/* transcript so far: ClientHello, server flight (SH+CertReq+SHDone) */
	hslen = 0;
	memcpy(hs + hslen, ch_hs, (size_t)ch_hslen); hslen += ch_hslen;
	memcpy(hs + hslen, resp + 5, (size_t)sh_hslen); hslen += sh_hslen;
	if (cert_len) { memcpy(hs + hslen, cert_hs, (size_t)cert_len); hslen += cert_len; }
	memcpy(hs + hslen, cke_hs, (size_t)cke_len); hslen += cke_len;
	if (cv_len) { memcpy(hs + hslen, cv_hs, (size_t)cv_len); hslen += cv_len; }

	ssl3_finished(master, hs, hslen, (const unsigned char[]){0x54,0x4e,0x4c,0x43},
		      fin_body);

	/* --- Finished record (sealed now: it is the first record under the new
	 *     cipher spec, so its MAC sequence number is 0) --- */
	{
		unsigned char fin_hs[40];
		unsigned char finrec[256];
		fin_hs[0] = 0x14; fin_hs[1] = 0x00; fin_hs[2] = 0x00; fin_hs[3] = 0x24;
		memcpy(fin_hs + 4, fin_body, 36);
		fin = seal_record(&c, 0x16, fin_hs, 40, finrec);
		if (fin < 0) {
			printf("record seal failed\n");
			return -1;
		}
		/* second tunnel, exactly like the vendor: record1 || CCS || Finished */
		memcpy(flight, rec1, (size_t)r1);
		len = r1;
		memcpy(flight + len, ccs, 6); len += 6;
		memcpy(flight + len, finrec, (size_t)fin); len += fin;
	}

	{
		unsigned char *t = malloc((size_t)len + 3);
		t[0] = CMD_SSL_TUNNEL;
		t[1] = (unsigned char)(len & 0xff);
		t[2] = (unsigned char)((len >> 8) & 0xff);
		memcpy(t + 3, flight, (size_t)len);
		printf("-> client flight: Certificate=%d CKE=%d CV=%d + CCS + Finished"
		       "  (tunnel %d bytes)\n", cert_len, cke_len, cv_len, len);
		n = send_cmd(h, t, len + 3, resp, sizeof(resp));
		free(t);
	}
	printf("<- reply: %d bytes\n", n);
	if (n <= 0)
		return -1;
	hexdump("   ", resp, n > 160 ? 160 : n);

	if (resp[0] == 0x15) {
		printf("   ALERT level %u desc 0x%02x  -> handshake rejected\n",
		       n > 5 ? resp[5] : 0, n > 6 ? resp[6] : 0);
		return -1;
	}
	if (resp[0] != 0x14 && resp[0] != 0x16 && resp[0] != 0x17) {
		printf("   not a TLS record (0x%02x)\n", resp[0]);
		return -1;
	}

	/* --- parse the server flight: CCS + Finished (+ appdata) --- */
	p = 0;
	while (p + 5 <= n) {
		unsigned char rt = resp[p];
		int rl = (resp[p + 3] << 8) | resp[p + 4];
		unsigned char *body = resp + p + 5;

		if (p + 5 + rl > n)
			break;
		if (rt == 0x14) {
			printf("   [CCS] change_cipher_spec\n");
		} else if (rt == 0x16) {
			unsigned char plain[TBUFSZ];
			int pl = open_record(&c, rt, body, rl, plain);
			if (pl >= 4 && plain[0] == 0x14) {
				unsigned char expect[36];
				/*
				 * Server Finished: same SSLv3 Finished construction as
				 * the client's, keyed by the master secret, with the
				 * server sender label.  Crucially the vendor's
				 * scsSSLHandshakeHeaderWrite (0x513320) skips
				 * scsSSLHsHashUpdate for handshake type 0x14, so NO
				 * Finished message is ever folded into the transcript:
				 * the digest covers the handshake through the
				 * CertificateVerify only (client Finished excluded).
				 */
				printf("   [Finished] decrypted %d bytes, verify=", pl);
				ssl3_finished(master, hs, hslen,
					      (const unsigned char[]){0x52,0x56,0x52,0x53},
					      expect);
				if (pl == 40 && memcmp(plain + 4, expect, 36) == 0) {
					verified = 1;
					printf("OK (keys agree!)\n");
				} else {
					printf("MISMATCH\n");
				}
			} else {
				printf("   [0x16] decrypt failed or unexpected\n");
			}
		} else if (rt == 0x17) {
			unsigned char plain[TBUFSZ];
			int pl = open_record(&c, rt, body, rl, plain);
			printf("   [AppData] %d ciphertext -> %d plaintext\n", rl, pl);
			if (pl > 0)
				hexdump("      ", plain, pl > 64 ? 64 : pl);
		} else {
			printf("   [0x%02x] %d bytes\n", rt, rl);
		}
		p += 5 + rl;
	}

	/* --- optionally send an encrypted VCSFW command as AppData --- */
	unsigned char *capture_cmd = NULL;   /* kept for --decrypt key/iv */
	int capture_cmd_len = 0;
	if (o->do_app || o->app_hex || o->app_file) {
		unsigned char payload[512];
		unsigned char *big = NULL;
		int plen = 0;
		if (o->app_file) {
			big = read_file(o->app_file, &plen);
			if (!big) {
				fprintf(stderr, "cannot read --cmd-file %s\n",
					o->app_file);
				return -1;
			}
			if (plen > 0x4000) {
				fprintf(stderr, "--cmd-file too large (%d; max 16384)\n",
					plen);
				free(big);
				return -1;
			}
		} else if (o->app_hex) {
			const char *s = o->app_hex;
			while (*s && plen < (int)sizeof(payload)) {
				while (*s == ' ' || *s == ':') s++;
				if (!*s) break;
				unsigned int b;
				if (sscanf(s, "%2x", &b) != 1) {
					fprintf(stderr, "bad --cmd hex near '%s'\n", s);
					return -1;
				}
				payload[plen++] = (unsigned char)b;
				s += 2;
			}
		} else {
			payload[plen++] = 0x01;  /* GET_VERSION */
		}
		/* Keep a heap copy of a file-supplied command so --decrypt can pull
		 * the security-params key/iv out of it later. */
		capture_cmd = big;
		capture_cmd_len = big ? plen : 0;
		{
			const unsigned char *cmd = big ? big : payload;
			unsigned char apprec[TBUFSZ];
			int al = seal_record(&c, 0x17, cmd, plen, apprec);
			printf("-> AppData cmd (%d bytes plaintext):\n", plen);
			hexdump("      ", cmd, plen > 64 ? 64 : plen);
			n = send_cmd(h, apprec, al, resp, sizeof(resp));
			printf("<- %d bytes\n", n);
			if (n > 5 && resp[0] == 0x17) {
				unsigned char plain[TBUFSZ];
				int pl = open_record(&c, 0x17, resp + 5,
						     (resp[3] << 8) | resp[4], plain);
				printf("   decrypted %d bytes:\n", pl);
				if (pl > 0)
					hexdump("      ", plain, pl > 256 ? 256 : pl);
			}
			/* one short drain for any trailing control reply */
			{
				unsigned char extra[TBUFSZ];
				int en = read_all(h, EP_CMD_IN, extra, sizeof(extra), 300);
				if (en > 5 && extra[0] == 0x17) {
					unsigned char plain[TBUFSZ];
					int pl = open_record(&c, 0x17, extra + 5,
							     (extra[3] << 8) | extra[4], plain);
					printf("   [extra control] %d bytes:\n", en);
					if (pl > 0)
						hexdump("      ", plain, pl > 256 ? 256 : pl);
				}
			}
		}
	}

	/* --- replay the vendor's complete ordered AppData stream --- */
	if (o->ssl_app)
		replay_ssl_app(h, &c, o);

	/* --- replay a captured command directory, one image segment each --- */
	else if (o->replay_dir) {
		DIR *dp;
		struct dirent *de;
		char names[64][256];
		int nf = 0, fi, j;
		size_t cap = 8 * 1024 * 1024 + 4096;
		unsigned char *seg = malloc(cap);
		unsigned char *all = malloc(cap);
		int alllen = 0;

		if (!seg || !all) {
			fprintf(stderr, "out of memory for the replay buffers\n");
			free(seg);
			free(all);
			return -1;
		}
		dp = opendir(o->replay_dir);
		if (!dp) {
			perror(o->replay_dir);
			free(seg);
			free(all);
			return -1;
		}
		while ((de = readdir(dp)) != NULL && nf < 64) {
			if (strncmp(de->d_name, "cmd", 3) == 0 &&
			    strstr(de->d_name, ".bin") != NULL)
				snprintf(names[nf++], sizeof(names[0]), "%s",
					 de->d_name);
		}
		closedir(dp);
		for (fi = 1; fi < nf; fi++) {
			char t[256];
			snprintf(t, sizeof(t), "%s", names[fi]);
			for (j = fi - 1;
			     j >= 0 && strcmp(names[j], t) > 0; j--)
				snprintf(names[j + 1], sizeof(names[0]), "%s",
					 names[j]);
			snprintf(names[j + 1], sizeof(names[0]), "%s", t);
		}
		printf("-> replaying %d commands from %s\n", nf, o->replay_dir);
		/* Clear anything a previous session left on EP 0x82, otherwise the
		 * first segment read starts mid-stream. */
		drain(h);

		/* Pre-pass: mark the commands that carry a security-params blob.
		 * Those are the only ones that produce a re-keyed image segment;
		 * the vendor's interleaved control reads (cmd002-008) return no
		 * EP 0x82 data and some of them STALL the pipe on replay. */
		{
			int hasblob[64];
			int nrekey = 0, rk = 0, prompted = 0, last_rekey_fi = -1;
			int capture_delayed = 0;

			for (fi = 0; fi < nf; fi++) {
				char path[512];
				unsigned char *cmd;
				const unsigned char *k, *v;
				int cl = 0, kb = 256;

				snprintf(path, sizeof(path), "%s/%s",
					 o->replay_dir, names[fi]);
				cmd = read_file(path, &cl);
				hasblob[fi] = cmd && find_security_params(
						cmd, cl, &k, &v, &kb) == 0;
				if (hasblob[fi]) {
					nrekey++;
					last_rekey_fi = fi;
				}
				free(cmd);
			}

			for (fi = 0; fi < nf; fi++) {
				char path[512];
				unsigned char *cmd;
				const unsigned char *key = NULL, *iv = NULL;
				int cl = 0, keybits = 256, has, is_all;
				unsigned char *apprec;
				int al;

				snprintf(path, sizeof(path), "%s/%s",
					 o->replay_dir, names[fi]);
				cmd = read_file(path, &cl);
				if (!cmd)
					continue;
				has = find_security_params(cmd, cl, &key, &iv,
							   &keybits) == 0;
				is_all = cl > 4 && cmd[1] == 0x10 &&
					 cmd[3] == 0x00;
				if (!has && !o->replay_all) {
					printf("   [%s] skip (not a capture "
					       "command)\n", names[fi]);
					free(cmd);
					continue;
				}
				if (has && o->replay_pair) {
					int thisrk = rk++;
					if (thisrk != 0 && thisrk != nrekey - 1) {
						printf("   [%s] skip (pair "
						       "mode)\n", names[fi]);
						free(cmd);
						continue;
					}
				} else if (has) {
					rk++;
				}

				/* The vendor arms/configures the sensor with the
				 * earlier commands, then issues the final
				 * "all remaining" read while the finger is on
				 * the sensor: that read streams the live swipe.
				 * Prompt once, just before that command. */
				if (is_all && !prompted) {
					printf("   *** SWIPE NOW: place your finger "
					       "on the sensor, swipe at GO "
					       "(%d s) ***\n",
					       o->swipe_wait);
					fflush(stdout);
					if (o->swipe_wait > 0)
						sleep((unsigned)o->swipe_wait);
					printf("   *** GO - swipe now ***\n");
					fflush(stdout);
					prompted = 1;
				}

				apprec = malloc((size_t)cl + 256);
				if (!apprec) {
					free(cmd);
					continue;
				}
				al = seal_record(&c, 0x17, cmd, cl, apprec);
				printf("   [%s] %d bytes%s\n", names[fi], cl,
				       has ? "  (rekey)" : "");
				n = send_cmd_timed(h, apprec, al, resp,
						   sizeof(resp),
						   is_all ? 40 : TIMEOUT_MS);
				if (n < 0) {
					/* A STALL would cascade to every later
					 * command; clear the halt and retry once. */
					printf("       command STALLed; resetting "
					       "the pipe and retrying\n");
					reset_pipe(h);
					usleep(200 * 1000);
					n = send_cmd_timed(h, apprec, al, resp,
							   sizeof(resp),
							   is_all ? 40 :
							   TIMEOUT_MS);
				}
				if (n < 0) {
					printf("       command failed after "
					       "retry; resetting the pipe\n");
					reset_pipe(h);
				}
				/* A control reply may arrive as its own SSL record;
				 * it is not part of the image stream, so drain it.
				 * The final live read is handled by the poll loop,
				 * so do not spend 100 ms on EP 0x81 here. */
				if (!is_all) {
					unsigned char extra[4096];
					read_all(h, EP_CMD_IN, extra,
						 sizeof(extra), 100);
				}
				/* The vendor's control commands may also leave
				 * short, unkeyed replies on EP 0x82.  Consume and
				 * report them so a later re-key starts on an empty
				 * endpoint. */
				if (!has && o->replay_all && n >= 0) {
					int id = drain_image(h);
					printf("       drained %d byte(s) "
					       "from EP 0x82\n", id);
				}
				if (has && n >= 0) {
					if (is_all) {
						/* Live swipe: the vendor keeps
						 * polling GetFingerState (0x17)
						 * while EP 0x82 streams. */
						int polls = 0, sl, dl, pl;
						int win = o->stream_seconds;

						printf("       polling "
						       "GetFingerState (0x17) while "
						       "the swipe streams%s\n",
						       win > 0 ? "" : " (auto)");
						fflush(stdout);
						sl = poll_capture(h, &c, seg,
								  (int)cap, win,
								  o->poll_ms,
								  600, &polls);
						if (sl < 0) {
							printf("       capture "
							       "failed after %d "
							       "poll(s)\n", polls);
							reset_pipe(h);
						} else {
							dl = sl & ~15;
							if (dl > (int)cap - alllen)
								dl = ((int)cap -
								      alllen) & ~15;
							pl = dl > 0 ?
							     aes_cbc_decrypt(
								key, keybits, iv,
								seg, dl,
								all + alllen) : -1;
							printf("       capture: %d "
							       "poll(s), %d bytes "
							       "-> ", polls, sl);
							if (pl > 0) {
								alllen += pl;
								printf("%d "
								       "plaintext\n",
								       pl);
							} else {
								printf("no data\n");
							}
						}
					} else {
						/* Preamble reads (cmd001/009/
						 * 010) return a self-contained
						 * block under their own key. */
						int sl, dl, pl;

						sl = read_image_segment(
							h, seg, (int)cap,
							!alllen ? 4000 : 1500,
							400);
						dl = sl & ~15;
						if (dl > (int)cap - alllen)
							dl = ((int)cap - alllen)
							     & ~15;
						pl = dl > 0 ?
						     aes_cbc_decrypt(key,
							keybits, iv, seg, dl,
							all + alllen) : -1;
						printf("       segment %d bytes "
						       "-> ", sl);
						if (pl > 0) {
							alllen += pl;
							printf("%d "
							       "plaintext\n",
							       pl);
						} else {
							printf("no data\n");
						}
					}
				} else if (has) {
					printf("       command failed; skipping "
					       "its segment\n");
				}

				/* Stand-in for the vendor's cmd002-008 window:
				 * after the first capture command, give the finger
				 * time to finish the swipe before the bulk read. */
				if (has && !capture_delayed) {
					capture_delayed = 1;
					if (fi != last_rekey_fi &&
					    o->capture_delay > 0) {
						printf("   wait %d s for the swipe "
						       "to finish ...\n",
						       o->capture_delay);
						fflush(stdout);
						sleep((unsigned)
						      o->capture_delay);
					}
				}

				/* Pace the state-machine commands: the vendor
				 * does not send them back-to-back either. */
				if (o->cmd_gap_ms > 0 && fi + 1 < nf) {
					usleep((unsigned)o->cmd_gap_ms * 1000);
				}
				free(apprec);
				free(cmd);
			}
		}

		if (o->image_out && alllen > 0) {
			FILE *ofp = fopen(o->image_out, "wb");
			if (ofp) {
				fwrite(all, 1, (size_t)alllen, ofp);
				fclose(ofp);
				printf("-> wrote %d plaintext bytes to %s\n",
				       alllen, o->image_out);
			} else {
				fprintf(stderr, "cannot write %s\n", o->image_out);
			}
		}
		printf("   replay: %d plaintext bytes total\n", alllen);
		if (alllen > 0)
			summarize_image(all, alllen);
		free(seg);
		free(all);
	}

	/* --- optionally read the image stream from EP 0x82 --- */
	if (!o->replay_dir && !o->ssl_app && o->do_image) {
		struct timespec t0, tn;
		long waited_ms;
		int total = 0, chunks = 0;
		size_t cap = 8 * 1024 * 1024 + 4096;
		unsigned char *stream = malloc(cap);
		FILE *ifp = NULL;

		if (!stream) {
			fprintf(stderr, "out of memory for image stream\n");
			return -1;
		}
		printf("-> reading image frames from EP 0x82 "
		       "(30 s window; swipe the sensor now) ...\n");
		clock_gettime(CLOCK_MONOTONIC, &t0);
		for (;;) {
			unsigned char img[16384];
			int r = 0;
			int ret = libusb_bulk_transfer(h, EP_IMAGE_IN, img, sizeof(img),
						       &r, 1000);
			if (ret == 0 && r > 0) {
				if ((size_t)total + (size_t)r > cap) {
					printf("   stream cap reached (%d bytes)\n", total);
					break;
				}
				memcpy(stream + total, img, (size_t)r);
				total += r;
				chunks++;
				if (chunks <= 8)
					hexdump("      img ", img, r > 64 ? 64 : r);
				continue;
			}
			/* a timeout just means "no frame yet": keep waiting */
			if (ret != 0 && ret != LIBUSB_ERROR_TIMEOUT)
				break;
			clock_gettime(CLOCK_MONOTONIC, &tn);
			waited_ms = (tn.tv_sec - t0.tv_sec) * 1000L +
				    (tn.tv_nsec - t0.tv_nsec) / 1000000L;
			if (waited_ms > 30000)
				break;
		}

		if (o->do_decrypt && total > 0) {
			const unsigned char *key = NULL, *iv = NULL;
			int keybits = 256;
			unsigned char keybuf[32], ivbuf[32];
			unsigned char *plain;

			if (o->dec_key_file) {
				int kl = 0;
				unsigned char *kb = read_file(o->dec_key_file, &kl);
				if (!kb) {
					fprintf(stderr, "cannot read --dec-key %s\n",
						o->dec_key_file);
					free(stream);
					return -1;
				}
				if (kl == 48) {
					memcpy(keybuf, kb, 32);
					memcpy(ivbuf, kb + 32, 16);
					memset(ivbuf + 16, 0, 16);
				} else if (kl >= 64) {
					memcpy(keybuf, kb, 32);
					memcpy(ivbuf, kb + 32, 32);
				} else {
					fprintf(stderr, "--dec-key needs 48 or 64 bytes\n");
					free(kb);
					free(stream);
					return -1;
				}
				free(kb);
				key = keybuf;
				iv = ivbuf;
				keybits = 256;
			} else if (capture_cmd &&
				   find_security_params(capture_cmd, capture_cmd_len,
							&key, &iv, &keybits) == 0) {
				printf("   security params: key %p iv %p, AES-%d\n",
				       (const void *)key, (const void *)iv, keybits);
			} else {
				fprintf(stderr,
					"--decrypt needs a --cmd-file carrying the "
					"security-params blob, or --dec-key FILE\n");
				free(stream);
				return -1;
			}

			plain = malloc((size_t)total);
			if (!plain) {
				free(stream);
				return -1;
			}
			{
				int pl = aes_cbc_decrypt(key, keybits, iv,
							 stream, total, plain);
				if (pl < 0) {
					fprintf(stderr, "AES-CBC decrypt failed\n");
					free(plain);
					free(stream);
					return -1;
				}
				printf("   decrypted %d/%d bytes, %d frames\n",
				       pl, total, count_frames(plain, pl));
				ifp = o->image_out ? fopen(o->image_out, "wb") : NULL;
				if (ifp) {
					fwrite(plain, 1, (size_t)pl, ifp);
					fclose(ifp);
					printf("-> wrote plaintext to %s\n",
					       o->image_out);
				} else if (pl > 0) {
					hexdump("      pt ", plain, pl > 256 ? 256 : pl);
				}
			}
			free(plain);
		} else {
			ifp = o->image_out ? fopen(o->image_out, "wb") : NULL;
			if (ifp) {
				fwrite(stream, 1, (size_t)total, ifp);
				fclose(ifp);
				printf("-> wrote %d raw bytes to %s\n",
				       total, o->image_out);
			}
		}

		printf("   image: %d chunks, %d bytes total\n", chunks, total);
		free(stream);
	}
	free(capture_cmd);
	return verified ? 1 : 0;
}

/* ------------------------------------------------------------------ main */

static void selftest(void)
{
	unsigned char pm[48], cr[32], sr[32], master[48], kb[136], fin[36];
	unsigned char hs[64], fin_hs[40], rec[256];
	struct conn c;
	int i, rl;

	for (i = 0; i < 48; i++) pm[i] = (unsigned char)i;
	pm[0] = 0x03; pm[1] = 0x00;
	for (i = 0; i < 32; i++) { cr[i] = (unsigned char)(0x10 + i); sr[i] = (unsigned char)(0x80 + i); }
	for (i = 0; i < 64; i++) hs[i] = (unsigned char)i;

	ssl3_prf(pm, 48, cr, 32, sr, 32, master, 48);
	ssl3_prf(master, 48, sr, 32, cr, 32, kb, 136);
	ssl3_finished(master, hs, 64, (const unsigned char[]){0x54,0x4e,0x4c,0x43}, fin);

	memcpy(c.cmac, kb + 0, 20); memcpy(c.smac, kb + 20, 20);
	memcpy(c.ckey, kb + 40, 32); memcpy(c.skey, kb + 72, 32);
	memcpy(c.civ, kb + 104, 16); memcpy(c.siv, kb + 120, 16);
	c.send_seq = c.recv_seq = 0;
	fin_hs[0] = 0x14; fin_hs[1] = 0; fin_hs[2] = 0; fin_hs[3] = 0x24;
	memcpy(fin_hs + 4, fin, 36);
	rl = seal_record(&c, 0x16, fin_hs, 40, rec);

	printf("master=");
	for (i = 0; i < 48; i++) printf("%02x", master[i]);
	printf("\nkeyblock=");
	for (i = 0; i < 136; i++) printf("%02x", kb[i]);
	printf("\nfinished=");
	for (i = 0; i < 36; i++) printf("%02x", fin[i]);
	printf("\nrecord=");
	for (i = 0; i < rl; i++) printf("%02x", rec[i]);
	printf("\n");
}

static void rsa_selftest(const char *path)
{
	int len = 0, i, le;
	unsigned char *m = read_file(path, &len);
	unsigned char msg[48], out[512];

	if (!m || len != MODLEN) {
		fprintf(stderr, "rsatest needs a %d-byte modulus\n", MODLEN);
		return;
	}
	for (i = 0; i < 48; i++) msg[i] = (unsigned char)i;
	msg[0] = 0x03; msg[1] = 0x00;
	for (le = 1; le >= 0; le--) {
		if (rsa_pkcs1_encrypt(m, len, le, msg, 48, out) < 0) {
			printf("le=%d failed\n", le);
			continue;
		}
		printf("rsa le=%d c=", le);
		for (i = 0; i < len; i++) printf("%02x", out[i]);
		printf("\n");
	}
	free(m);
}

static void cv_selftest(void)
{
	static const unsigned char trans[] = "VFS491 handshake transcript";
	unsigned char ownmod[MODLEN], dig[36], sig[512], chk[512];
	unsigned int sl = 0;
	unsigned i;
	RSA *r;

	md5_sha1(trans, (int)sizeof(trans) - 1, dig);
	printf("md5_sha1(transcript) = ");
	for (i = 0; i < 36; i++)
		printf("%02x", dig[i]);
	printf("\n");

	r = gen_rsa(ownmod, MODLEN);
	if (!r) {
		printf("gen_rsa: FAIL\n");
		return;
	}
	printf("gen_rsa modulus[0..3] = %02x%02x%02x%02x\n",
	       ownmod[0], ownmod[1], ownmod[2], ownmod[3]);

	if (RSA_sign(NID_md5_sha1, dig, 36, sig, &sl, r) != 1) {
		printf("RSA_sign(md5_sha1): FAIL\n");
		RSA_free(r);
		return;
	}
	printf("RSA_sign ok (%u bytes)\n", sl);

	/* Standard (big-endian) signature must verify as produced. */
	if (RSA_verify(NID_md5_sha1, dig, 36, sig, sl, r) != 1) {
		printf("RSA_verify(as-is): FAIL\n");
		RSA_free(r);
		return;
	}
	printf("RSA_verify(as-is, big-endian wire form): ok\n");

	/* --cv-rev sends the byte-reversed body; it must NOT verify. */
	memcpy(chk, sig, sl);
	reverse_buf(chk, (int)sl);
	if (RSA_verify(NID_md5_sha1, dig, 36, chk, sl, r) != 1)
		printf("RSA_verify(byte-reversed): as expected, does not verify\n");

	RSA_free(r);
	printf("cv_selftest: PASS\n");
}

static void cap_selftest(void)
{
	unsigned char cmd[512], plain[1024], ct[1024], out[1024];
	unsigned char key[32], iv[32];
	const unsigned char *fk, *fi;
	int fkl = 0, i, ok, n;
	EVP_CIPHER_CTX *c;
	int ol = 0, fl = 0;

	memset(cmd, 0xAA, sizeof(cmd));
	for (i = 0; i < 32; i++) {
		key[i] = (unsigned char)(0x10 + i);
		iv[i] = (unsigned char)(0x40 + i);
	}
	/* build the 110-byte security-params blob at offset 37 */
	cmd[37 + 0] = 0x06; cmd[37 + 1] = 0x00;
	cmd[37 + 2] = 0x6a; cmd[37 + 3] = 0x00;
	memcpy(cmd + 37 + 4, key, 32);
	memcpy(cmd + 37 + 4 + 32, iv, 32);
	memset(cmd + 37 + 4 + 64, 0, 32);
	cmd[37 + 0x68] = 0x00; cmd[37 + 0x69] = 0x03; cmd[37 + 0x6a] = 0x00;
	cmd[37 + 0x6b] = 0x00; cmd[37 + 0x6c] = 0x04; cmd[37 + 0x6d] = 0x01;

	ok = find_security_params(cmd, sizeof(cmd), &fk, &fi, &fkl) == 0 &&
	     fkl == 256 && memcmp(fk, key, 32) == 0 && memcmp(fi, iv, 32) == 0;
	/* len_code maps 1/2/4 -> 128/192/256 bits, not lc*64. */
	for (i = 0; i < 3; i++) {
		static const int lc[3] = {1, 2, 4};
		static const int bits[3] = {128, 192, 256};
		cmd[37 + 0x6c] = (unsigned char)lc[i];
		if (find_security_params(cmd, sizeof(cmd), &fk, &fi, &fkl) != 0 ||
		    fkl != bits[i])
			ok = 0;
	}
	cmd[37 + 0x6c] = 4;
	printf("find_security_params: %s\n", ok ? "ok" : "FAIL");
	if (!ok) {
		printf("cap_selftest: FAIL\n");
		return;
	}
	/* a buffer without the blob must not match */
	if (find_security_params(cmd, 40, &fk, &fi, &fkl) == 0) {
		printf("find_security_params(short): FAIL\n");
		printf("cap_selftest: FAIL\n");
		return;
	}

	/* segment sizing from the request header */
	{
		unsigned char sc[8] = {0x02, 0x20, 0x01, 0x01, 0x00, 0x03, 0, 0};
		int okseg = segment_size(sc, sizeof(sc)) == 288;
		sc[1] = 0x10; sc[3] = 0x15;
		okseg = okseg && segment_size(sc, sizeof(sc)) == 21 * 272;
		sc[1] = 0xd0; sc[2] = 0x00; sc[3] = 0x00; sc[4] = 0x01;
		okseg = okseg && segment_size(sc, sizeof(sc)) == 256 * 272;
		sc[1] = 0x10; sc[2] = 0x01; sc[3] = 0x00; sc[4] = 0x00;
		okseg = okseg && segment_size(sc, sizeof(sc)) == -1;
		printf("segment_size: %s\n", okseg ? "ok" : "FAIL");
		if (!okseg) {
			printf("cap_selftest: FAIL\n");
			return;
		}
	}

	/* one special 288-byte first line, then two 272-byte rows */
	memset(plain, 0x55, sizeof(plain));
	plain[0] = 0x01; plain[1] = 0x01; plain[2] = 0x00; plain[3] = 0x00;
	plain[4] = 0x04; plain[5] = 0x0f; plain[6] = 0x08; plain[7] = 0x00;
	for (n = 0; n < 2; n++) {
		unsigned char *f = plain + 288 + n * 272;
		f[0] = 0x01; f[1] = 0xfe; f[2] = (unsigned char)(n + 1);
		f[3] = 0x00; f[4] = 0x0a; f[5] = 0x0a; f[6] = 0x08; f[7] = 0x00;
		for (i = 8; i < 272; i++)
			f[i] = (unsigned char)(i * 7 + n);
	}

	c = EVP_CIPHER_CTX_new();
	if (!c ||
	    EVP_EncryptInit_ex(c, EVP_aes_256_cbc(), NULL, key, iv) != 1 ||
	    EVP_EncryptUpdate(c, ct, &ol, plain, sizeof(plain)) != 1 ||
	    EVP_EncryptFinal_ex(c, ct + ol, &fl) != 1) {
		printf("encrypt: FAIL\n");
		EVP_CIPHER_CTX_free(c);
		printf("cap_selftest: FAIL\n");
		return;
	}
	EVP_CIPHER_CTX_free(c);

	if (aes_cbc_decrypt(key, 256, iv, ct, sizeof(ct), out) != (int)sizeof(out) ||
	    memcmp(out, plain, sizeof(plain)) != 0) {
		printf("aes_cbc_decrypt: FAIL\n");
		printf("cap_selftest: FAIL\n");
		return;
	}
	printf("aes_cbc_decrypt: ok\n");

	if (count_frames(out, sizeof(out)) != 2) {
		printf("count_frames: FAIL (%d)\n", count_frames(out, sizeof(out)));
		printf("cap_selftest: FAIL\n");
		return;
	}
	printf("count_frames: ok\n");
	printf("cap_selftest: PASS\n");
}

static void usage(const char *a)
{
	fprintf(stderr,
		"usage: %s P1 P2 --pubkey MOD.bin [options]\n"
		"\n"
		"  P1 P2              the two 0x06 patch payload files (vendor IP, you supply)\n"
		"  --pubkey FILE      client cert RSA-2048 modulus (DataID 0xc, flash 0x15b6)\n"
		"  --cke-key FILE     server RSA-2048 modulus used to encrypt the CKE (DataID 0xa, flash 0x16b6)\n"
		"  --modle | --modbe  modulus byte order (default: le, as in reference/vfs495-linux)\n"
		"  --cke-modle | --cke-modbe  byte order for --cke-key (default: follows --modle)\n"
		"  --cv FILE          CertificateVerify(0x0f) body bytes (256)\n"
		"  --cv-zeros         send a zero 0x0f body (default)\n"
		"  --cv-premaster     make the 0x0f an RSA encryption of the premaster\n"
		"  --cv-rsa           make the 0x0f a well-formed RSA block, random content\n"
		"  --cv-key FILE      sign the 0x0f exactly as the vendor does: master-keyed\n"
		"                     SSLv3 hash (empty sender label), raw PKCS#1, with the\n"
		"                     client private key from the decrypted DataID 0x0d blob\n"
		"  --own-key          present a fresh client key and sign the 0x0f with it\n"
		"  --cv-rev           byte-reverse the signed 0x0f body (as the vendor does)\n"
		"  --no-cert          omit the Certificate message\n"
		"  --no-cv            omit the CertificateVerify message\n"
		"  --no-spi           skip the two 0x1f flash reads\n"
		"  --repatch          upload the patches even if GET_VERSION says they are resident\n"
		"  --spi-dump PREFIX  save the two 0x1f reads to PREFIX1.bin / PREFIX2.bin\n"
		"  --app              after the handshake, send an encrypted GET_VERSION\n"
		"  --cmd HEX          send this VCSFW command (hex bytes) as encrypted AppData\n"
		"  --cmd-file FILE    send this binary VCSFW command (e.g. a replayed capture)\n"
		"  --replay-dir DIR   replay cmd*.bin in order, decrypting one EP 0x82 segment per\n"
		"                     rekey command (use with --image-out)\n"
		"  --replay-all       also replay non-capture control commands (default: skip)\n"
		"  --replay-pair      replay only cmd001 + the final 'all remaining' request\n"
		"  --ssl-app FILE     replay the vendor's complete ordered AppData stream\n"
		"                     (ssl_app.bin: 4-byte LE length + plaintext record)\n"
		"  --ssl-start N      first --ssl-app record to replay (default 0)\n"
		"  --ssl-end N        last --ssl-app record to replay (default: all)\n"
		"  --ssl-skip-patch   skip the file's 0x06 patch/DB uploads, 0x1a unloads and 0x1f SPI reads\n"
		"                     (default: replay them, as the vendor re-uploads them in-session)\n"
		"  --ssl-patch        deprecated: patch/DB records are now replayed by default\n"
		"  --ssl-commands-only  replay only 0x02 command records and the 0x12 config record\n"
		"  --ssl-skip-list L  skip these --ssl-app record indices/ranges (e.g. 0-2,5,9)\n"
		"  --reply-ms MS      how long to wait for each command's ACK reply (default 250)\n"
		"  --sync-ack         block for every record's ACK before continuing (default:\n"
		"                     only capture records wait; control replies are pumped)\n"
		"  --spi-wait MS      pause after an in-session 0x1f SPI read (default 500)\n"
		"  --ssl-frag N       split each AppData write into <=N-byte TLS records\n"
		"  --ssl-debug        print every decrypted command reply during --ssl-app\n"
		"  --ssl-app-info FILE  offline: list the records in an ssl_app.bin\n"
		"  --poll-debug       print the first few decrypted 0x17 state replies\n"
		"  --swipe-wait SEC   show SWIPE NOW and wait SEC s before the final\n"
		"                     'all remaining' read, which streams the live swipe\n"
		"                     (default 2; 0 = send immediately)\n"
		"  --capture-delay SEC  after the first capture command, wait SEC s before\n"
		"                     continuing with the setup commands (default 0)\n"
		"  --cmd-gap MS       pause MS milliseconds between replayed commands\n"
		"  --stream-seconds N poll GetFingerState (0x17) for N seconds after the\n"
		"                     final capture read; with 0 (default) poll until the\n"
		"                     stream has been quiet for 0.6 s (max 4 s)\n"
		"  --poll-ms MS       GetFingerState poll cadence (default 50, vendor ~52)\n"
		"  --in-file FILE     offline: decrypt a saved EP 0x82 dump using --replay-dir's\n"
		"                     per-command keys (use with --image-out)\n"
		"  --image            after --cmd, read the EP 0x82 stream\n"
		"  --decrypt          AES-CBC-decrypt EP 0x82 using the key/iv in --cmd-file\n"
		"  --dec-key FILE     explicit key+iv (48 or 64 bytes) for --decrypt\n"
		"  --image-out FILE   save the EP 0x82 stream (plaintext when --decrypt)\n"
		"  --pgm-out FILE     reconstruct 200x300 PGM via open 2-band motion model\n"
		"  --deliver-sock S   send reconstructed image to libfprint virtual_image socket S\n"
		"  --keep-dump-keys   keep static 0x02 key/IV from ssl_app.bin instead of fresh RNG\n"
		"\n"
		"Unlocks and completes the SSLv3 handshake.  Patches land in sensor RAM only.\n", a);
}

int main(int argc, char **argv)
{
	const char *p1 = NULL, *p2 = NULL, *pk = NULL, *cvf = NULL, *ckek = NULL;
	const char *cvkeyf = NULL;
	const char *signrawf = NULL;
	const char *in_file = NULL;
	struct hs_opt o = { .modle = 1, .cv = NULL, .have_cert = 1, .have_cv = 1,
			    .do_app = 0, .ckemod = NULL, .ckemodle = 1,
			    .swipe_wait = 2, .capture_delay = 0,
			    .poll_ms = 50, .ssl_end = -1, .reply_ms = 0,
			    .spi_wait_ms = 500 };
	int spi = 1, repatch = 0;
	int i, modlen = 0, order_forced = 0, r, best = 0, ckeforce = -1;
	unsigned char *mod = NULL;
	unsigned char *cvbuf = NULL;
	unsigned char *ckebuf = NULL;
	libusb_device **list = NULL;
	libusb_device *found = NULL;
	libusb_device_handle *handle = NULL;
	ssize_t nd;

	for (i = 1; i < argc; i++)
		if (!strcmp(argv[i], "--selftest")) {
			selftest();
			return 0;
		} else if (!strcmp(argv[i], "--rsatest") && i + 1 < argc) {
			rsa_selftest(argv[++i]);
			return 0;
		} else if (!strcmp(argv[i], "--cvselftest")) {
			cv_selftest();
			return 0;
		} else if (!strcmp(argv[i], "--capselftest")) {
			cap_selftest();
			return 0;
		} else if (!strcmp(argv[i], "--ssl-app-info") && i + 1 < argc) {
			return ssl_app_info(argv[++i]);
		}

	for (i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "--pubkey") && i + 1 < argc)
			pk = argv[++i];
		else if (!strcmp(argv[i], "--cv") && i + 1 < argc) {
			cvf = argv[++i];
			o.cv_mode = 1;
		} else if (!strcmp(argv[i], "--cv-zeros")) {
			cvf = NULL;
			o.cv_mode = 0;
		} else if (!strcmp(argv[i], "--cv-premaster"))
			o.cv_mode = 2;
		else if (!strcmp(argv[i], "--cv-rsa"))
			o.cv_mode = 3;
		else if (!strcmp(argv[i], "--own-key"))
			o.cv_mode = 4;
		else if (!strcmp(argv[i], "--cv-key") && i + 1 < argc) {
			cvkeyf = argv[++i];
			o.cv_mode = 5;
		}
		else if (!strcmp(argv[i], "--signraw") && i + 1 < argc)
			signrawf = argv[++i];
		else if (!strcmp(argv[i], "--cv-rev"))
			o.cv_rev = 1;
		else if (!strcmp(argv[i], "--modle")) {
			o.modle = 1;
			order_forced = 1;
		} else if (!strcmp(argv[i], "--modbe")) {
			o.modle = 0;
			order_forced = 1;
		}
		else if (!strcmp(argv[i], "--cke-key") && i + 1 < argc)
			ckek = argv[++i];
		else if (!strcmp(argv[i], "--cke-modle"))
			ckeforce = 1;
		else if (!strcmp(argv[i], "--cke-modbe"))
			ckeforce = 0;
		else if (!strcmp(argv[i], "--no-cert"))
			o.have_cert = 0;
		else if (!strcmp(argv[i], "--no-cv"))
			o.have_cv = 0;
		else if (!strcmp(argv[i], "--no-spi"))
			spi = 0;
		else if (!strcmp(argv[i], "--repatch"))
			repatch = 1;
		else if (!strcmp(argv[i], "--spi-dump") && i + 1 < argc)
			g_spi_dump = argv[++i];
		else if (!strcmp(argv[i], "--app"))
			o.do_app = 1;
		else if (!strcmp(argv[i], "--cmd") && i + 1 < argc)
			o.app_hex = argv[++i];
		else if (!strcmp(argv[i], "--cmd-file") && i + 1 < argc)
			o.app_file = argv[++i];
		else if (!strcmp(argv[i], "--replay-dir") && i + 1 < argc)
			o.replay_dir = argv[++i];
		else if (!strcmp(argv[i], "--in-file") && i + 1 < argc)
			in_file = argv[++i];
		else if (!strcmp(argv[i], "--swipe-wait") && i + 1 < argc)
			o.swipe_wait = atoi(argv[++i]);
		else if (!strcmp(argv[i], "--capture-delay") && i + 1 < argc)
			o.capture_delay = atoi(argv[++i]);
		else if (!strcmp(argv[i], "--cmd-gap") && i + 1 < argc)
			o.cmd_gap_ms = atoi(argv[++i]);
		else if (!strcmp(argv[i], "--stream-seconds") && i + 1 < argc)
			o.stream_seconds = atoi(argv[++i]);
		else if (!strcmp(argv[i], "--poll-ms") && i + 1 < argc)
			o.poll_ms = atoi(argv[++i]);
		else if (!strcmp(argv[i], "--replay-all"))
			o.replay_all = 1;
		else if (!strcmp(argv[i], "--replay-pair"))
			o.replay_pair = 1;
		else if (!strcmp(argv[i], "--ssl-app") && i + 1 < argc)
			o.ssl_app = argv[++i];
		else if (!strcmp(argv[i], "--ssl-start") && i + 1 < argc)
			o.ssl_start = atoi(argv[++i]);
		else if (!strcmp(argv[i], "--ssl-end") && i + 1 < argc)
			o.ssl_end = atoi(argv[++i]);
		else if (!strcmp(argv[i], "--ssl-skip-patch"))
			o.ssl_skip_patch = 1;
		else if (!strcmp(argv[i], "--ssl-patch"))
			o.ssl_force_patch = 1;
		else if (!strcmp(argv[i], "--ssl-commands-only"))
			o.ssl_only = 1;
		else if (!strcmp(argv[i], "--ssl-skip-list") && i + 1 < argc)
			o.ssl_skip_list = argv[++i];
		else if (!strcmp(argv[i], "--reply-ms") && i + 1 < argc)
			o.reply_ms = atoi(argv[++i]);
		else if (!strcmp(argv[i], "--sync-ack"))
			o.sync_ack = 1;
		else if (!strcmp(argv[i], "--spi-wait") && i + 1 < argc)
			o.spi_wait_ms = atoi(argv[++i]);
		else if (!strcmp(argv[i], "--ssl-frag") && i + 1 < argc)
			o.ssl_frag = atoi(argv[++i]);
		else if (!strcmp(argv[i], "--ssl-debug"))
			g_ssl_debug = 1;
		else if (!strcmp(argv[i], "--poll-debug"))
			g_poll_debug = 1;
		else if (!strcmp(argv[i], "--decrypt")) {
			o.do_decrypt = 1;
			o.do_image = 1;   /* decrypting implies reading the stream */
		}
		else if (!strcmp(argv[i], "--dec-key") && i + 1 < argc)
			o.dec_key_file = argv[++i];
		else if (!strcmp(argv[i], "--image"))
			o.do_image = 1;
		else if (!strcmp(argv[i], "--image-out") && i + 1 < argc)
			o.image_out = argv[++i];
		else if (!strcmp(argv[i], "--pgm-out") && i + 1 < argc)
			o.pgm_out = argv[++i];
		else if (!strcmp(argv[i], "--deliver-sock") && i + 1 < argc)
			o.deliver_sock = argv[++i];
		else if (!strcmp(argv[i], "--keep-dump-keys"))
			o.keep_dump_keys = 1;
		else if (argv[i][0] == '-') {
			usage(argv[0]);
			return 2;
		} else if (!p1)
			p1 = argv[i];
		else if (!p2)
			p2 = argv[i];
		else {
			usage(argv[0]);
			return 2;
		}
	}
	if (in_file) {
		if (!o.replay_dir ||
		    (!o.image_out && !o.pgm_out && !o.deliver_sock)) {
			fprintf(stderr, "--in-file needs --replay-dir DIR and "
					"at least one of --image-out / "
					"--pgm-out / --deliver-sock\n");
			return 2;
		}
		return decrypt_dir_file(in_file, o.replay_dir,
					o.image_out, o.pgm_out,
					o.deliver_sock) == 0 ? 0 : 1;
	}
	if (signrawf) {
		/* Offline: sign a 36-byte digest with --cv-key exactly as the
		 * handshake does (raw PKCS#1, big-endian) and print it.  Used to
		 * confirm the path against a vendor-captured CertificateVerify. */
		RSA *k;
		unsigned char *dg, sig[512];
		int dl = 0, sl;

		if (!cvkeyf) {
			fprintf(stderr, "--signraw needs --cv-key\n");
			return 2;
		}
		k = load_cv_key(cvkeyf);
		dg = read_file(signrawf, &dl);
		if (!k || !dg) {
			fprintf(stderr, "--signraw: cannot load key or digest\n");
			return 2;
		}
		printf("key: %d-bit, self-check %s\n", RSA_bits(k),
		       RSA_check_key(k) == 1 ? "ok" : "FAILED");
		sl = raw_pkcs1_sign(k, dg, dl, sig);
		if (sl < 0) {
			fprintf(stderr, "--signraw: signing failed\n");
			return 2;
		}
		for (int j = 0; j < sl; j++)
			printf("%02x", sig[j]);
		printf("\n");
		return 0;
	}
	if (!p1 || !p2 || !pk) {
		usage(argv[0]);
		return 2;
	}

	mod = read_file(pk, &modlen);
	if (!mod || modlen != MODLEN) {
		fprintf(stderr, "pubkey must be %d bytes (got %d)\n", MODLEN, modlen);
		return 2;
	}
	if (cvkeyf) {
		o.cvkey = load_cv_key(cvkeyf);
		if (!o.cvkey) {
			fprintf(stderr, "--cv-key: cannot load an RSA key from %s\n",
				cvkeyf);
			return 2;
		}
		printf("CV key   (client, DataID 0x0d): %s (%d-bit)\n",
		       cvkeyf, RSA_bits(o.cvkey));
	}
	if (ckek) {
		int cl = 0;
		ckebuf = read_file(ckek, &cl);
		if (!ckebuf || cl != MODLEN) {
			fprintf(stderr, "--cke-key must be %d bytes (got %d)\n",
				MODLEN, cl);
			return 2;
		}
		o.ckemod = ckebuf;
		printf("CKE key  (server, DataID 0xa): %s\n", ckek);
		printf("cert key (client, DataID 0xc): %s\n", pk);
	}
	if (cvf) {
		int cl = 0;
		cvbuf = read_file(cvf, &cl);
		if (!cvbuf || cl != 256) {
			fprintf(stderr, "--cv file must be 256 bytes\n");
			return 2;
		}
		o.cv = cvbuf;
	}

	if (libusb_init(NULL) < 0) {
		fprintf(stderr, "libusb_init failed\n");
		return 2;
	}
	nd = libusb_get_device_list(NULL, &list);
	for (ssize_t k = 0; k < nd; k++) {
		struct libusb_device_descriptor dd;
		if (libusb_get_device_descriptor(list[k], &dd) < 0)
			continue;
		if (dd.idVendor == VID && dd.idProduct == PID) {
			found = list[k];
			break;
		}
	}
	if (!found) {
		fprintf(stderr, "VFS491 (138a:003d) not found\n");
		goto out;
	}
	if (libusb_open(found, &handle) < 0) {
		fprintf(stderr, "cannot open the device\n");
		goto out;
	}
#if LIBUSB_API_VERSION >= 0x01000102
	libusb_set_auto_detach_kernel_driver(handle, 1);
#endif
	if (libusb_claim_interface(handle, 0) < 0) {
		fprintf(stderr, "cannot claim interface 0\n");
		goto close;
	}
	libusb_set_interface_alt_setting(handle, 0, 0);
	reset_pipe(handle);

	printf("VFS491 at bus %u device %u\n\n", libusb_get_bus_number(found),
	       libusb_get_device_address(found));

	printf("== unlock ==\n");
	unlock(handle, p1, p2, spi, repatch);

	/* The sensor modulus byte order is device/firmware specific: the VFS495
	 * work found little-endian, but confirm on hardware.  Unless the caller
	 * pinned an order, try little-endian then big-endian in one run. */
	{
		int orders[2], no = 0, k;
		if (order_forced) {
			orders[no++] = o.modle;
		} else {
			/* Single attempt by default: a rejected handshake makes the
			 * sensor re-enumerate, so a second attempt in the same
			 * process can only ever fail.  Run with --modbe for the
			 * other modulus byte order. */
			orders[no++] = 1;
		}
		for (k = 0; k < no; k++) {
			if (k > 0) {
				reset_pipe(handle);
				usleep(200 * 1000);
			}
			o.modle = orders[k];
			o.ckemodle = (ckeforce < 0) ? o.modle : ckeforce;
			printf("\n== SSLv3 handshake (modulus %s-endian) ==\n",
			       o.modle ? "little" : "big");
			r = handshake(handle, mod, modlen, &o);
			if (r > best)
				best = r;
			if (r == 1)
				break;
		}
		printf("\n== result: %s ==\n",
		       best == 1 ? "handshake COMPLETE (keys agree)"
				 : "handshake not completed - see the trace above");
		if (best != 1 && !order_forced)
			printf("   (retry with --modbe, in a fresh run, for the other modulus byte order)\n");
	}

	libusb_release_interface(handle, 0);
close:
	libusb_close(handle);
out:
	free(mod);
	free(cvbuf);
	free(ckebuf);
	if (o.cvkey)
		RSA_free(o.cvkey);
	libusb_free_device_list(list, 1);
	libusb_exit(NULL);
	return 0;
}
