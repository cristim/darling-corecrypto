/*
 * ccec_import_pub must accept points on the curve and reject everything else:
 * off-curve points (invalid-curve attacks) and coordinates that are not below p,
 * including ones that would satisfy the curve equation after reduction
 * (SEC 1 v2 3.2.3.1, NIST SP 800-56A rev 3 5.6.2.3). A refused point must not
 * stay in the key context.
 *
 * CMake runs it with ENABLE_TESTS. To run it by hand from the repository root
 * (on an aarch64 host add -D__arm64__ so cc_unit is 64-bit; or, for 32-bit
 * limbs on a 64-bit host, which is not a 32-bit ABI, add instead
 * -DCCN_UNIT_SIZE=4 -D__builtin_clzl=__builtin_clz):
 *   clang -fsanitize=address,undefined -fno-sanitize-recover=all -w \
 *     -Iinclude $(find src/pqc -type d | sed 's/^/-I/') \
 *     $(sed -n '/set(corecrypto_sources/,/^)/p' CMakeLists.txt | grep 'src/' \
 *     | tr -d '\t ' | sort -u) $(find src/pqc -name '*.c') \
 *     tests/standalone/ccec_import_pub.c -o /tmp/ccec_import_pub && /tmp/ccec_import_pub
 */
#include <corecrypto/ccec.h>
#include <stdlib.h>
#include "cc_test_shim.h"
#include "ccec_import_pub_vectors.h"

struct curve {
	const char* name;
	ccec_const_cp_t (*cp)(void);
	size_t size;
	const uint8_t *qx, *qy, *x0, *x0y, *y0x, *y0, *x0p, *y0p;
};

#define CURVE(bits) { "P-" #bits, ccec_cp_##bits, sizeof qx_##bits, \
	qx_##bits, qy_##bits, x0_##bits, x0y_##bits, y0x_##bits, y0_##bits, x0p_##bits, y0p_##bits }
static const struct curve curves[] = { CURVE(192), CURVE(224), CURVE(256), CURVE(384), CURVE(521) };

static void check(const struct curve* c, const char* what, const uint8_t* x, const uint8_t* y, int want_ok) {
	const size_t len = 1 + 2 * c->size;
	// an exact-size heap block so AddressSanitizer sees any over-read
	uint8_t* pub = malloc(len);
	pub[0] = 0x04;
	memcpy(pub + 1, x, c->size);
	memcpy(pub + 1 + c->size, y, c->size);

	ccec_const_cp_t cp = c->cp();
	ccec_pub_ctx_decl_cp(cp, key);
	const int ok = ccec_import_pub(cp, len, pub, key) == 0;
	free(pub);

	cc_unit left = 0;
	for (cc_size i = 0; !ok && i < ccec_cp_n(cp); i++)
		left |= ccec_ctx_x(key)[i] | ccec_ctx_y(key)[i];

	char name[64];
	snprintf(name, sizeof name, "%s %s", c->name, what);
	CC_CHECK(name, ok == want_ok && left == 0, "%s", ok ? "accepted" : left ? "rejected but kept" : "rejected");
}

int main(void) {
	for (size_t i = 0; i < sizeof curves / sizeof curves[0]; i++) {
		const struct curve* c = &curves[i];
		uint8_t zero[66] = {0}, ones[66], off[66];
		memset(ones, 0xff, sizeof ones);
		memcpy(off, c->qy, c->size);
		off[c->size - 1] ^= 1;

		check(c, "CAVP public key", c->qx, c->qy, 1);
		check(c, "smallest x", c->x0, c->x0y, 1);
		check(c, "smallest y", c->y0x, c->y0, 1);
		check(c, "off the curve", c->qx, off, 0);
		check(c, "(0, 0)", zero, zero, 0);
		check(c, "x not below p", c->x0p, c->x0y, 0);
		check(c, "y not below p", c->y0x, c->y0p, 0);
		check(c, "all-ones coordinates", ones, ones, 0);
	}
	CC_TEST_MAIN_END();
}
