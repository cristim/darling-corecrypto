/*
 * Exported stubs must not fall off the end of a function with a result (undefined
 * behaviour: callers would use a garbage pointer or error code). They fail loudly:
 *  - returning stubs print ONE line naming the function (stderr, once per process,
 *    even when called twice) and return an error value: non-zero for an error code,
 *    NULL for a pointer, false for a verifier. Never a success value.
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
	NULL,
};

/* pointers callers can check (mode accessors, group constructors, ccder codecs): must return NULL */
static const char *const null_stubs[] = {
	"ccdh_gp_rfc2409group02", "ccdh_gp_rfc3526group05", "ccdh_gp_rfc3526group14", "ccdh_gp_rfc3526group15",
	"ccdh_gp_rfc3526group16", "ccdh_gp_rfc3526group17", "ccdh_gp_rfc3526group18",
	"ccdh_gp_rfc5114_MODP_1024_160", "ccdh_gp_rfc5114_MODP_2048_224", "ccdh_gp_rfc5114_MODP_2048_256",
	"ccsrp_gp_rfc5054_1024", "ccsrp_gp_rfc5054_2048", "ccsrp_gp_rfc5054_3072", "ccsrp_gp_rfc5054_4096",
	"ccsrp_gp_rfc5054_8192",
	NULL,
};

/* verifiers: must return false */
static const char *const false_stubs[] = {
	NULL,
};

/* no in-band error value: must abort */
static const char *const abort_stubs[] = {
	NULL,
};

enum kind { ERROR_CODE, NULL_POINTER, FALSE_BOOL, ABORTS };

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
	for (const char *const *p = abort_stubs; *p; p++)
		test_stub(*p, ABORTS);
	CC_TEST_MAIN_END();
}
