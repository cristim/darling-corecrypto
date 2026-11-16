/*
 * Names that libcorecrypto must export and that need no new algorithm:
 *  - cczp_prime, ccrsa_ctx_private_zp, ccdh_gp_prime, ccdh_gp_g are
 *    implemented but were missing from scripts/exported-symbols.exp;
 *  - cccmac_cbc, ccec_blind, ccec_unblind, ccec_generate_blinding_keys and
 *    cch2c have no sound implementation yet and must fail loudly: an error
 *    return (NULL for the accessor), no output written, no crash.
 *
 * The RFC 3526 group 5 (1536-bit MODP) prime is derived from its defining
 * formula in section 2,
 *   p = 2^1536 - 2^1472 - 1 + 2^64 * ( floor(2^1406 * pi) + 741804 ),
 * with pi computed by Machin's formula over Python integers (leading limbs
 * FFFFFFFFFFFFFFFF C90FDAA22168C234 ..., trailing limbs CA237327 FFFFFFFF
 * FFFFFFFFFFFFFFFF), least significant limb first below. Generator g = 2.
 *
 * Needs 64-bit cc_unit. Direct build from the repository root (aarch64 host:
 * add -D__arm64__):
 *   clang -fsanitize=address,undefined -fno-sanitize=function -fno-sanitize-recover=all -w \
 *     -Iinclude $(sed -n '/set(corecrypto_sources/,/^)/p' CMakeLists.txt \
 *     | grep 'src/' | tr -d '\t ' | sort -u) tests/standalone/exported_names.c \
 *     -o /tmp/exported_names && /tmp/exported_names
 * (-fno-sanitize=function: the tests call through void-typed function pointers.)
 * Guest build: see cc_test_shim.h (-DCC_TEST_DLSYM, no library sources).
 */
#include <corecrypto/ccdh.h>
#include <corecrypto/cccmac.h>
#include <corecrypto/ccec.h>
#include <corecrypto/cch2c.h>
#include <corecrypto/ccrsa.h>
#include <corecrypto/cczp.h>
#include "cc_test_shim.h"

#if CCN_UNIT_SIZE == 8

#define N 24 /* 1536 bits */

static const unsigned long long rfc3526_group5_p[N] = {
	0xffffffffffffffffULL,
	0xf1746c08ca237327ULL,
	0x670c354e4abc9804ULL,
	0x9ed529077096966dULL,
	0x1c62f356208552bbULL,
	0x83655d23dca3ad96ULL,
	0x69163fa8fd24cf5fULL,
	0x98da48361c55d39aULL,
	0xc2007cb8a163bf05ULL,
	0x49286651ece45b3dULL,
	0xae9f24117c4b1fe6ULL,
	0xee386bfb5a899fa5ULL,
	0x0bff5cb6f406b7edULL,
	0xf44c42e9a637ed6bULL,
	0xe485b576625e7ec6ULL,
	0x4fe1356d6d51c245ULL,
	0x302b0a6df25f1437ULL,
	0xef9519b3cd3a431bULL,
	0x514a08798e3404ddULL,
	0x020bbea63b139b22ULL,
	0x29024e088a67cc74ULL,
	0xc4c6628b80dc1cd1ULL,
	0xc90fdaa22168c234ULL,
	0xffffffffffffffffULL
};

typedef const cc_unit *(*unit_ptr_fn)(const void *);

static void test_cczp_prime(void) {
	unit_ptr_fn cczp_prime_p;
	CC_NEED(cczp_prime_p, cczp_prime);

	/* struct cczp is {n, options, mod_prime}: three units, then the modulus. */
	cc_unit zp[3 + N];
	memset(zp, 0, sizeof zp);
	zp[0] = N;
	memcpy(zp + 3, rfc3526_group5_p, sizeof rfc3526_group5_p);

	const cc_unit *p = cczp_prime_p(zp);
	CC_CHECK("cczp_prime pointer", p == zp + 3, "returned %p, expected %p", (const void *)p, (const void *)(zp + 3));
	CC_CHECK("cczp_prime limbs", p == zp + 3 && !memcmp(p, rfc3526_group5_p, sizeof rfc3526_group5_p), "limbs differ");
}

static void test_ccdh_gp(void) {
	unit_ptr_fn gp_prime, gp_g;
	CC_NEED(gp_prime, ccdh_gp_prime);

	/* ccdh_gp_size(n): zp header (3 units), prime (n), reciprocal (n + 1), g (n), q (n), l (1). */
	cc_unit gp[3 + N + (N + 1) + N + N + 1];
	memset(gp, 0, sizeof gp);
	gp[0] = N;
	memcpy(gp + 3, rfc3526_group5_p, sizeof rfc3526_group5_p);
	gp[3 + N + (N + 1)] = 2; /* g = 2, least significant limb */

	const cc_unit *p = gp_prime(gp);
	CC_CHECK("ccdh_gp_prime RFC 3526 group 5", p == gp + 3 && !memcmp(p, rfc3526_group5_p, sizeof rfc3526_group5_p), "prime differs");

	CC_NEED(gp_g, ccdh_gp_g);
	const cc_unit *g = gp_g(gp);
	int ok = g == gp + 3 + N + (N + 1) && g[0] == 2;
	for (int i = 1; ok && i < N; i++)
		ok = g[i] == 0;
	CC_CHECK("ccdh_gp_g generator 2", ok, "generator limbs wrong (pointer %p, expected %p)", (const void *)g, (const void *)(gp + 3 + N + (N + 1)));
}

static void test_ccrsa_ctx_private_zp(void) {
	const void *(*private_zp)(const void *);
	CC_NEED(private_zp, ccrsa_ctx_private_zp);

	/* The function returns its argument as the zp: that is what the header macros ccrsa_ctx_private_zq/dp/...
	 * assume when they pass a private context. Whether a full context should yield the private part instead is
	 * unproven (no real-Mac evidence), so only this identity is pinned. */
	cc_unit ctx[64];
	memset(ctx, 0, sizeof ctx);
	const void *zp = private_zp(ctx);
	CC_CHECK("ccrsa_ctx_private_zp returns its argument", zp == (const void *)ctx, "returned %p, context at %p", zp, (const void *)ctx);
}

/* One function per name where the test has a single name to look up. */
static void test_cccmac_cbc(void) {
	const void *(*cmac_cbc)(void *);
	CC_NEED(cmac_cbc, cccmac_cbc);
	CC_CHECK("cccmac_cbc fails loud (NULL)", cmac_cbc(NULL) == NULL, "returned a mode pointer");
}

static void test_ccec_blind(void) {
	int (*blind)(void *, void *, void *, void *);
	CC_NEED(blind, ccec_blind);
	CC_CHECK("ccec_blind fails loud", blind(NULL, NULL, NULL, NULL) != 0, "reported success");
}

static void test_ccec_unblind(void) {
	int (*unblind)(void *, void *, void *, void *);
	CC_NEED(unblind, ccec_unblind);
	CC_CHECK("ccec_unblind fails loud", unblind(NULL, NULL, NULL, NULL) != 0, "reported success");
}

static void test_ccec_generate_blinding_keys(void) {
	int (*gen_keys)(const void *, void *, void *, void *);
	CC_NEED(gen_keys, ccec_generate_blinding_keys);
	CC_CHECK("ccec_generate_blinding_keys fails loud", gen_keys(NULL, NULL, NULL, NULL) != 0, "reported success");
}

static void test_cch2c(void) {
	int (*h2c)(const void *, size_t, const void *, size_t, const void *, void *);
	CC_NEED(h2c, cch2c);
	CC_CHECK("cch2c fails loud", h2c(NULL, 0, NULL, 0, NULL, NULL) != 0, "reported success");
}

int main(void) {
	test_cczp_prime();
	test_ccdh_gp();
	test_ccrsa_ctx_private_zp();
	test_cccmac_cbc();
	test_ccec_blind();
	test_ccec_unblind();
	test_ccec_generate_blinding_keys();
	test_cch2c();
	CC_TEST_MAIN_END();
}

#else
int main(void) { puts("SKIP: needs 64-bit cc_unit"); return 0; }
#endif
