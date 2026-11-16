/*
 * Exported stubs must not fall off the end of a function with a result (undefined
 * behaviour: callers would use a garbage pointer or error code). They fail loudly:
 *  - returning stubs print ONE line naming the function (stderr, once per process,
 *    even when called twice) and return an error value: non-zero for an error code,
 *    NULL for a pointer, false for a verifier, 0 for a ccder *_n size decoder. Never a success value.
 *  - stubs whose result has no in-band error value (a size, a limb, a checksum, a
 *    predicate, a comparison) print the same line and abort.
 * Each name is called in a forked child with no arguments (a stub reads none). The
 * lists below are scripts/audit-missing-returns.py --classify; the script's default
 * mode must print nothing.
 *
 * Direct build from the repository root (aarch64 host: add -D__arm64__):
 *   clang -fsanitize=address,undefined -fno-sanitize=function -fno-sanitize-recover=all -w -rdynamic \
 *     -Iinclude $(sed -n '/set(corecrypto_sources/,/^)/p' CMakeLists.txt \
 *     | grep 'src/' | tr -d '\t ' | sort -u) tests/standalone/stubs_fail_loud.c \
 *     -o /tmp/stubs_fail_loud && /tmp/stubs_fail_loud
 * Guest build: see cc_test_shim.h (-DCC_TEST_DLSYM, no library sources).
 */
#include <signal.h>
#include <stdbool.h>
#include <stdlib.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>
#include "cc_test_shim.h"

/* int error codes: must return non-zero */
static const char *const error_stubs[] = {
	"cccmac_init", "ccdes_key_is_weak", "ccdh_compute_key", "ccdh_generate_key", "ccdh_import_pub",
	"ccdh_init_gp", "ccec_compact_generate_key", "ccec_compact_import_pub", "ccec_compute_key",
	"ccec_der_import_priv", "ccec_der_import_priv_keytype", "ccec_generate_key_fips",
	"ccec_generate_key_legacy", "ccec_get_fullkey_components", "ccec_get_pubkey_components", "ccec_make_priv",
	"ccec_make_pub", "ccec_sign", "ccec_sign_composite", "ccec_verify_composite", "ccec_x963_import_priv",
	"ccec_x963_import_pub", "ccgcm_set_iv_legacy", "ccrsa_export_pub", "ccrsa_generate_fips186_key",
	"ccrsa_generate_key", "ccrsa_make_fips186_key", "ccrsa_priv_crypt", "ccrsa_sign_pkcs1v15",
	"ccsrp_client_process_challenge", "ccsrp_client_start_authentication", "ccsrp_generate_verifier",
	"ccz_random_bits", "ccz_read_radix",
	NULL,
};

/* pointers callers can check (mode accessors, group constructors, ccder codecs): must return NULL */
static const char *const null_stubs[] = {
	"ccblowfish_cbc_decrypt_mode", "ccblowfish_cbc_encrypt_mode", "ccblowfish_cfb8_decrypt_mode",
	"ccblowfish_cfb8_encrypt_mode", "ccblowfish_cfb_decrypt_mode", "ccblowfish_cfb_encrypt_mode",
	"ccblowfish_ctr_crypt_mode", "ccblowfish_ecb_decrypt_mode", "ccblowfish_ecb_encrypt_mode",
	"ccblowfish_ofb_crypt_mode", "cccast_cbc_decrypt_mode", "cccast_cbc_encrypt_mode",
	"cccast_cfb8_decrypt_mode", "cccast_cfb8_encrypt_mode", "cccast_cfb_decrypt_mode",
	"cccast_cfb_encrypt_mode", "cccast_ctr_crypt_mode", "cccast_ecb_decrypt_mode", "cccast_ecb_encrypt_mode",
	"cccast_ofb_crypt_mode", "ccder_decode_dhparams", "ccder_decode_eckey", "ccder_decode_rsa_priv",
	"ccder_encode_eckey", "ccder_encode_rsa_priv", "ccdh_gp_rfc2409group02", "ccdh_gp_rfc3526group05",
	"ccdh_gp_rfc3526group14", "ccdh_gp_rfc3526group15", "ccdh_gp_rfc3526group16", "ccdh_gp_rfc3526group17",
	"ccdh_gp_rfc3526group18", "ccdh_gp_rfc5114_MODP_1024_160", "ccdh_gp_rfc5114_MODP_2048_224",
	"ccdh_gp_rfc5114_MODP_2048_256", "ccec_curve_for_length_lookup", "ccrc2_cbc_decrypt_mode",
	"ccrc2_cbc_encrypt_mode", "ccrc2_cfb8_decrypt_mode", "ccrc2_cfb8_encrypt_mode", "ccrc2_cfb_decrypt_mode",
	"ccrc2_cfb_encrypt_mode", "ccrc2_ctr_crypt_mode", "ccrc2_ecb_decrypt_mode", "ccrc2_ecb_encrypt_mode",
	"ccrc2_ofb_crypt_mode", "ccsrp_gp_rfc5054_1024", "ccsrp_gp_rfc5054_2048", "ccsrp_gp_rfc5054_3072",
	"ccsrp_gp_rfc5054_4096", "ccsrp_gp_rfc5054_8192",
	NULL,
};

/* verifiers: must return false */
static const char *const false_stubs[] = {
	"ccsrp_client_verify_session",
	NULL,
};

/* ccder *_n size decoders: 0 is the failure value */
static const char *const zero_stubs[] = {
	"ccder_decode_dhparam_n", "ccder_decode_rsa_priv_n", "ccder_decode_rsa_pub_n",
	NULL,
};

/* no in-band error value: must abort */
static const char *const abort_stubs[] = {
	"ccder_encode_eckey_size", "ccder_encode_rsa_priv_size", "ccder_encode_rsa_pub_size", "ccdes_cbc_cksum",
	"ccec_compact_import_pub_size", "ccec_rfc6637_wrap_key_size", "ccec_signature_r_s_size", "ccn_addmul1",
	"ccn_mul1", "ccz_bit", "ccz_bitlen", "ccz_cmp", "ccz_cmpi", "ccz_is_negative", "ccz_is_one", "ccz_is_prime",
	"ccz_is_zero", "ccz_size", "ccz_trailing_zeros", "ccz_write_int_size", "ccz_write_radix_size",
	"ccz_write_uint_size",
	NULL,
};

enum kind { ERROR_CODE, NULL_POINTER, FALSE_BOOL, ZERO_SIZE, ABORTS };

/* Child: call twice, exit 0 only if both results are the failure value. */
static void child_calls(void *sym, enum kind kind) {
	int ok = 1;
	for (int i = 0; i < 2; i++) {
		if (kind == ERROR_CODE)
			ok &= ((int (*)(void))sym)() != 0;
		else if (kind == NULL_POINTER)
			ok &= ((void *(*)(void))sym)() == NULL;
		else if (kind == FALSE_BOOL)
			ok &= !((bool (*)(void))sym)();
		else if (kind == ZERO_SIZE)
			ok &= ((size_t (*)(void))sym)() == 0;
		else
			((void (*)(void))sym)();
	}
	_exit(ok ? 0 : 3);
}

static size_t count_of(const char *haystack, const char *needle) {
	size_t n = 0;
	for (const char *p = haystack; (p = strstr(p, needle)); p += strlen(needle))
		n++;
	return n;
}

static void test_stub(const char *name, enum kind kind) {
	void *sym = cc_test_sym(name);
	if (!sym) {
		CC_FAIL(name, "symbol missing");
		return;
	}
	int fds[2];
	if (pipe(fds)) {
		CC_FAIL(name, "pipe failed");
		return;
	}
	fflush(stdout); /* abort() flushes stdio on some systems: the child must not inherit unwritten lines */
	pid_t pid = fork();
	if (pid == 0) {
		struct rlimit no_core = {0, 0};
		setrlimit(RLIMIT_CORE, &no_core);
		dup2(fds[1], 2);
		close(fds[0]);
		close(fds[1]);
		child_calls(sym, kind);
	}
	close(fds[1]);
	char msg[1024];
	size_t len = 0;
	ssize_t r;
	while (len < sizeof msg - 1 && (r = read(fds[0], msg + len, sizeof msg - 1 - len)) > 0)
		len += (size_t)r;
	msg[len] = 0;
	close(fds[0]);
	int status = 0;
	waitpid(pid, &status, 0);

	if (kind == ABORTS) {
		int aborted = WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT;
		CC_CHECK(name, aborted && count_of(msg, name) == 1, "%s, message \"%s\"", aborted ? "aborted" : "did not abort", msg);
	} else {
		int returned_failure = WIFEXITED(status) && WEXITSTATUS(status) == 0;
		CC_CHECK(name, returned_failure && count_of(msg, name) == 1, "%s, %zu message(s): \"%s\"",
		    returned_failure ? "returned the failure value" : "did not return the failure value", count_of(msg, name), msg);
	}
}

int main(void) {
	for (const char *const *p = error_stubs; *p; p++)
		test_stub(*p, ERROR_CODE);
	for (const char *const *p = null_stubs; *p; p++)
		test_stub(*p, NULL_POINTER);
	for (const char *const *p = false_stubs; *p; p++)
		test_stub(*p, FALSE_BOOL);
	for (const char *const *p = zero_stubs; *p; p++)
		test_stub(*p, ZERO_SIZE);
	for (const char *const *p = abort_stubs; *p; p++)
		test_stub(*p, ABORTS);
	CC_TEST_MAIN_END();
}
