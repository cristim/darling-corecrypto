/*
 * ccchacha20 and the ChaCha20-Poly1305 oneshots against the public vectors of
 * RFC 8439 (sections 2.4.2 and 2.8.2; the Poly1305 key derivation of 2.6 and the
 * Poly1305 MAC of 2.5 are covered by the tag of 2.8.2). The arrays below were
 * extracted from the RFC text by a script, not typed.
 *
 * The prototypes are the ones in include/corecrypto/ccchacha20poly1305.h, which
 * are guesses (not in the public documentation); a wrong argument order shows up
 * here as a failing vector.
 *
 * Direct build from the repository root (aarch64 host: add -D__arm64__):
 *   clang -fsanitize=address,undefined -fno-sanitize-recover=all -w \
 *     -Iinclude $(sed -n '/set(corecrypto_sources/,/^)/p' CMakeLists.txt \
 *     | grep 'src/' | tr -d '\t ' | sort -u) tests/standalone/ccchacha20poly1305.c \
 *     -o /tmp/ccchacha20poly1305 && /tmp/ccchacha20poly1305
 * Guest build: see cc_test_shim.h (-DCC_TEST_DLSYM, no library sources).
 */
#include <stdint.h>
#include <stdlib.h>
#include <corecrypto/ccchacha20poly1305.h>
#include "cc_test_shim.h"

typedef int (*chacha20_fn)(const void *key, const void *nonce, uint32_t counter, size_t n, const void *in, void *out);
typedef const void *(*info_fn)(void);
typedef int (*seal_fn)(const void *info, const void *key, const void *nonce, size_t aad_n, const void *aad, size_t n, const void *in, void *out, void *tag);
typedef int (*open_fn)(const void *info, const void *key, const void *nonce, size_t aad_n, const void *aad, size_t n, const void *in, void *out, const void *tag);

/* RFC 8439 section 2.4.2: key 00..1f, nonce 00 00 00 00 00 00 00 4a 00 00 00 00, counter 1 */
static const uint8_t rfc8439_plaintext[114] = {
	0x4c, 0x61, 0x64, 0x69, 0x65, 0x73, 0x20, 0x61, 0x6e, 0x64, 0x20, 0x47, 0x65, 0x6e, 0x74, 0x6c,
	0x65, 0x6d, 0x65, 0x6e, 0x20, 0x6f, 0x66, 0x20, 0x74, 0x68, 0x65, 0x20, 0x63, 0x6c, 0x61, 0x73,
	0x73, 0x20, 0x6f, 0x66, 0x20, 0x27, 0x39, 0x39, 0x3a, 0x20, 0x49, 0x66, 0x20, 0x49, 0x20, 0x63,
	0x6f, 0x75, 0x6c, 0x64, 0x20, 0x6f, 0x66, 0x66, 0x65, 0x72, 0x20, 0x79, 0x6f, 0x75, 0x20, 0x6f,
	0x6e, 0x6c, 0x79, 0x20, 0x6f, 0x6e, 0x65, 0x20, 0x74, 0x69, 0x70, 0x20, 0x66, 0x6f, 0x72, 0x20,
	0x74, 0x68, 0x65, 0x20, 0x66, 0x75, 0x74, 0x75, 0x72, 0x65, 0x2c, 0x20, 0x73, 0x75, 0x6e, 0x73,
	0x63, 0x72, 0x65, 0x65, 0x6e, 0x20, 0x77, 0x6f, 0x75, 0x6c, 0x64, 0x20, 0x62, 0x65, 0x20, 0x69,
	0x74, 0x2e,
};

static const uint8_t rfc8439_s242_ciphertext[114] = {
	0x6e, 0x2e, 0x35, 0x9a, 0x25, 0x68, 0xf9, 0x80, 0x41, 0xba, 0x07, 0x28, 0xdd, 0x0d, 0x69, 0x81,
	0xe9, 0x7e, 0x7a, 0xec, 0x1d, 0x43, 0x60, 0xc2, 0x0a, 0x27, 0xaf, 0xcc, 0xfd, 0x9f, 0xae, 0x0b,
	0xf9, 0x1b, 0x65, 0xc5, 0x52, 0x47, 0x33, 0xab, 0x8f, 0x59, 0x3d, 0xab, 0xcd, 0x62, 0xb3, 0x57,
	0x16, 0x39, 0xd6, 0x24, 0xe6, 0x51, 0x52, 0xab, 0x8f, 0x53, 0x0c, 0x35, 0x9f, 0x08, 0x61, 0xd8,
	0x07, 0xca, 0x0d, 0xbf, 0x50, 0x0d, 0x6a, 0x61, 0x56, 0xa3, 0x8e, 0x08, 0x8a, 0x22, 0xb6, 0x5e,
	0x52, 0xbc, 0x51, 0x4d, 0x16, 0xcc, 0xf8, 0x06, 0x81, 0x8c, 0xe9, 0x1a, 0xb7, 0x79, 0x37, 0x36,
	0x5a, 0xf9, 0x0b, 0xbf, 0x74, 0xa3, 0x5b, 0xe6, 0xb4, 0x0b, 0x8e, 0xed, 0xf2, 0x78, 0x5e, 0x42,
	0x87, 0x4d,
};

/* RFC 8439 section 2.8.2: nonce = fixed part 07 00 00 00 followed by the IV */
static const uint8_t rfc8439_aad[12] = {
	0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
};

static const uint8_t rfc8439_key[32] = {
	0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
	0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f,
};

static const uint8_t rfc8439_iv[8] = {
	0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
};

static const uint8_t rfc8439_s282_ciphertext[114] = {
	0xd3, 0x1a, 0x8d, 0x34, 0x64, 0x8e, 0x60, 0xdb, 0x7b, 0x86, 0xaf, 0xbc, 0x53, 0xef, 0x7e, 0xc2,
	0xa4, 0xad, 0xed, 0x51, 0x29, 0x6e, 0x08, 0xfe, 0xa9, 0xe2, 0xb5, 0xa7, 0x36, 0xee, 0x62, 0xd6,
	0x3d, 0xbe, 0xa4, 0x5e, 0x8c, 0xa9, 0x67, 0x12, 0x82, 0xfa, 0xfb, 0x69, 0xda, 0x92, 0x72, 0x8b,
	0x1a, 0x71, 0xde, 0x0a, 0x9e, 0x06, 0x0b, 0x29, 0x05, 0xd6, 0xa5, 0xb6, 0x7e, 0xcd, 0x3b, 0x36,
	0x92, 0xdd, 0xbd, 0x7f, 0x2d, 0x77, 0x8b, 0x8c, 0x98, 0x03, 0xae, 0xe3, 0x28, 0x09, 0x1b, 0x58,
	0xfa, 0xb3, 0x24, 0xe4, 0xfa, 0xd6, 0x75, 0x94, 0x55, 0x85, 0x80, 0x8b, 0x48, 0x31, 0xd7, 0xbc,
	0x3f, 0xf4, 0xde, 0xf0, 0x8e, 0x4b, 0x7a, 0x9d, 0xe5, 0x76, 0xd2, 0x65, 0x86, 0xce, 0xc6, 0x4b,
	0x61, 0x16,
};

static const uint8_t rfc8439_s282_tag[16] = {
	0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a, 0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60, 0x06, 0x91,
};


static uint8_t s242_key[32];
static uint8_t s242_nonce[12] = {0, 0, 0, 0, 0, 0, 0, 0x4a, 0, 0, 0, 0};
static uint8_t s282_nonce[12] = {0x07, 0, 0, 0, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47};

#define PT_N sizeof rfc8439_plaintext

static void test_ccchacha20(void) {
	chacha20_fn chacha20;
	CC_NEED(chacha20, ccchacha20);
	uint8_t out[PT_N], buf[PT_N];

	int rc = chacha20(s242_key, s242_nonce, 1, PT_N, rfc8439_plaintext, out);
	CC_CHECK("ccchacha20 RFC 8439 2.4.2", rc == 0 && !memcmp(out, rfc8439_s242_ciphertext, PT_N), "rc=%d or ciphertext differs", rc);

	memcpy(buf, rfc8439_plaintext, PT_N);
	rc = chacha20(s242_key, s242_nonce, 1, PT_N, buf, buf);
	CC_CHECK("ccchacha20 in place", rc == 0 && !memcmp(buf, rfc8439_s242_ciphertext, PT_N), "rc=%d or in-place output differs", rc);

	rc = chacha20(s242_key, s242_nonce, 1, PT_N, out, buf);
	CC_CHECK("ccchacha20 decrypts what it encrypted", rc == 0 && !memcmp(buf, rfc8439_plaintext, PT_N), "round trip differs");

	/* Block 2 starts at byte 64: the tail encrypted with counter 2 matches the one-call ciphertext. */
	rc = chacha20(s242_key, s242_nonce, 2, PT_N - 64, rfc8439_plaintext + 64, buf);
	CC_CHECK("ccchacha20 counter advances per 64 bytes", rc == 0 && !memcmp(buf, rfc8439_s242_ciphertext + 64, PT_N - 64), "rc=%d or tail differs", rc);

	rc = chacha20(s242_key, s242_nonce, 1, 0, NULL, NULL);
	CC_CHECK("ccchacha20 zero length", rc == 0, "rc=%d", rc);

	/* The 32-bit block counter must not carry into the nonce: one block at 0xffffffff is fine, two are not. */
	uint8_t big[128] = {0}, res[128];
	rc = chacha20(s242_key, s242_nonce, 0xffffffffu, 64, big, res);
	CC_CHECK("ccchacha20 last block counter", rc == 0, "rc=%d", rc);
	rc = chacha20(s242_key, s242_nonce, 0xffffffffu, 65, big, res);
	CC_CHECK("ccchacha20 counter overflow refused", rc != 0, "accepted a counter wrap");
}

static void test_info(void) {
	info_fn info;
	CC_NEED(info, ccchacha20poly1305_info);
	const void *a = info(), *b = info();
	CC_CHECK("ccchacha20poly1305_info stable and non-NULL", a != NULL && a == b, "info %p then %p", a, b);
}

static void test_aead(void) {
	info_fn info;
	seal_fn seal;
	open_fn open;
	CC_NEED(info, ccchacha20poly1305_info);
	CC_NEED(seal, ccchacha20poly1305_encrypt_oneshot);
	CC_NEED(open, ccchacha20poly1305_decrypt_oneshot);
	const void *inf = info();
	uint8_t ct[PT_N], pt[PT_N], tag[16];

	int rc = seal(inf, rfc8439_key, s282_nonce, sizeof rfc8439_aad, rfc8439_aad, PT_N, rfc8439_plaintext, ct, tag);
	CC_CHECK("encrypt_oneshot RFC 8439 2.8.2 ciphertext", rc == 0 && !memcmp(ct, rfc8439_s282_ciphertext, PT_N), "rc=%d or ciphertext differs", rc);
	CC_CHECK("encrypt_oneshot RFC 8439 2.8.2 tag", !memcmp(tag, rfc8439_s282_tag, 16), "tag differs");

	memset(pt, 0, sizeof pt);
	rc = open(inf, rfc8439_key, s282_nonce, sizeof rfc8439_aad, rfc8439_aad, PT_N, rfc8439_s282_ciphertext, pt, rfc8439_s282_tag);
	CC_CHECK("decrypt_oneshot RFC 8439 2.8.2", rc == 0 && !memcmp(pt, rfc8439_plaintext, PT_N), "rc=%d or plaintext differs", rc);

	uint8_t buf[PT_N], tag2[16];
	memcpy(buf, rfc8439_plaintext, PT_N);
	rc = seal(inf, rfc8439_key, s282_nonce, sizeof rfc8439_aad, rfc8439_aad, PT_N, buf, buf, tag2);
	CC_CHECK("encrypt_oneshot in place", rc == 0 && !memcmp(buf, rfc8439_s282_ciphertext, PT_N) && !memcmp(tag2, rfc8439_s282_tag, 16), "rc=%d or output differs", rc);
	rc = open(inf, rfc8439_key, s282_nonce, sizeof rfc8439_aad, rfc8439_aad, PT_N, buf, buf, tag2);
	CC_CHECK("decrypt_oneshot in place", rc == 0 && !memcmp(buf, rfc8439_plaintext, PT_N), "rc=%d or output differs", rc);

	/* Forgeries are rejected and no plaintext is written. */
	uint8_t sentinel[PT_N];
	uint8_t bad_tag[16], bad_ct[PT_N], bad_aad[12], bad_nonce[12];
	memcpy(bad_tag, rfc8439_s282_tag, 16); bad_tag[15] ^= 1;
	memcpy(bad_ct, rfc8439_s282_ciphertext, PT_N); bad_ct[PT_N - 1] ^= 0x80;
	memcpy(bad_aad, rfc8439_aad, 12); bad_aad[0] ^= 1;
	memcpy(bad_nonce, s282_nonce, 12); bad_nonce[11] ^= 1;
	memset(sentinel, 0xaa, sizeof sentinel);

	memset(pt, 0xaa, sizeof pt);
	rc = open(inf, rfc8439_key, s282_nonce, 12, rfc8439_aad, PT_N, rfc8439_s282_ciphertext, pt, bad_tag);
	CC_CHECK("decrypt_oneshot rejects a flipped tag bit", rc != 0 && !memcmp(pt, sentinel, PT_N), "rc=%d or plaintext released", rc);
	memset(pt, 0xaa, sizeof pt);
	rc = open(inf, rfc8439_key, s282_nonce, 12, rfc8439_aad, PT_N, bad_ct, pt, rfc8439_s282_tag);
	CC_CHECK("decrypt_oneshot rejects a flipped ciphertext bit", rc != 0 && !memcmp(pt, sentinel, PT_N), "rc=%d or plaintext released", rc);
	memset(pt, 0xaa, sizeof pt);
	rc = open(inf, rfc8439_key, s282_nonce, 12, bad_aad, PT_N, rfc8439_s282_ciphertext, pt, rfc8439_s282_tag);
	CC_CHECK("decrypt_oneshot rejects a flipped aad bit", rc != 0 && !memcmp(pt, sentinel, PT_N), "rc=%d or plaintext released", rc);
	memset(pt, 0xaa, sizeof pt);
	rc = open(inf, rfc8439_key, bad_nonce, 12, rfc8439_aad, PT_N, rfc8439_s282_ciphertext, pt, rfc8439_s282_tag);
	CC_CHECK("decrypt_oneshot rejects a flipped nonce bit", rc != 0 && !memcmp(pt, sentinel, PT_N), "rc=%d or plaintext released", rc);
	memset(pt, 0xaa, sizeof pt);
	rc = open(inf, rfc8439_key, s282_nonce, 11, rfc8439_aad, PT_N, rfc8439_s282_ciphertext, pt, rfc8439_s282_tag);
	CC_CHECK("decrypt_oneshot rejects a shortened aad", rc != 0 && !memcmp(pt, sentinel, PT_N), "rc=%d or plaintext released", rc);

	/* Empty plaintext: the tag still authenticates the aad; no aad and no plaintext is allowed. */
	uint8_t t1[16], t2[16];
	rc = seal(inf, rfc8439_key, s282_nonce, 12, rfc8439_aad, 0, NULL, NULL, t1);
	int rc2 = open(inf, rfc8439_key, s282_nonce, 12, rfc8439_aad, 0, NULL, NULL, t1);
	CC_CHECK("empty plaintext with aad round trips", rc == 0 && rc2 == 0, "seal rc=%d open rc=%d", rc, rc2);
	rc = open(inf, rfc8439_key, s282_nonce, 11, rfc8439_aad, 0, NULL, NULL, t1);
	CC_CHECK("empty plaintext binds the aad", rc != 0, "accepted a different aad");
	rc = seal(inf, rfc8439_key, s282_nonce, 0, NULL, 0, NULL, NULL, t2);
	rc2 = open(inf, rfc8439_key, s282_nonce, 0, NULL, 0, NULL, NULL, t2);
	CC_CHECK("empty message and aad round trips", rc == 0 && rc2 == 0 && memcmp(t1, t2, 16), "seal rc=%d open rc=%d or same tag as the aad case", rc, rc2);

	/* Arguments: the info pointer must be the one ccchacha20poly1305_info() returned. */
	rc = seal(NULL, rfc8439_key, s282_nonce, 12, rfc8439_aad, PT_N, rfc8439_plaintext, ct, tag);
	CC_CHECK("encrypt_oneshot rejects a NULL info", rc != 0, "accepted");
	static const char foreign;
	rc = open(&foreign, rfc8439_key, s282_nonce, 12, rfc8439_aad, PT_N, rfc8439_s282_ciphertext, pt, rfc8439_s282_tag);
	CC_CHECK("decrypt_oneshot rejects a foreign info", rc != 0, "accepted");
}

int main(void) {
	for (int i = 0; i < 32; i++)
		s242_key[i] = (uint8_t)i;
	test_info();
	test_ccchacha20();
	test_aead();
	CC_TEST_MAIN_END();
}
