/*
 * Shared by the standalone tests that check names exported by libcorecrypto.
 *
 * Direct build (host, fast): CC_SYM(f) is &f, linked from the repository sources.
 * Guest build (-DCC_TEST_DLSYM): CC_SYM(f) is dlsym() into the installed
 * libcorecrypto, so a missing export is a "FAIL <name>: symbol missing" line
 * and not a launch failure (cc_test_sym("name") looks a name up by string in either build).
 * DYLD_LIBRARY_PATH in the guest selects a rebuilt
 * dylib in place of the installed one.
 */
#ifndef CC_TEST_SHIM_H
#define CC_TEST_SHIM_H

#include <stdio.h>
#include <string.h>

static int cc_test_failures;

#define CC_PASS(name) printf("PASS %s\n", (name))
#define CC_FAIL(name, ...) do { \
	printf("FAIL %s: ", (name)); printf(__VA_ARGS__); printf("\n"); \
	cc_test_failures++; \
} while (0)
#define CC_CHECK(name, cond, ...) do { \
	if (cond) CC_PASS(name); else CC_FAIL(name, __VA_ARGS__); \
} while (0)

#include <dlfcn.h>
#ifdef CC_TEST_DLSYM
#ifndef CC_TEST_LIB
#define CC_TEST_LIB "/usr/lib/system/libcorecrypto.dylib"
#endif
static void *cc_test_sym(const char *name) {
	static void *handle;
	if (!handle)
		handle = dlopen(CC_TEST_LIB, RTLD_NOW);
	return handle ? dlsym(handle, name) : NULL;
}
#define CC_SYM(name) cc_test_sym(#name)
#else
/* By-name lookup in a direct build needs the executable's symbols exported (-rdynamic). */
static void *cc_test_sym(const char *name) { return dlsym(RTLD_DEFAULT, name); }
#define CC_SYM(name) ((void *)&(name))
#endif

/* Resolve `name` into `var` or record "symbol missing" and return from the caller. */
#define CC_NEED(var, name) do { \
	*(void **)&(var) = CC_SYM(name); \
	if (!(var)) { CC_FAIL(#name, "symbol missing"); return; } \
} while (0)

#define CC_TEST_MAIN_END() do { \
	printf("%s: %d failure(s)\n", cc_test_failures ? "FAILED" : "OK", cc_test_failures); \
	return cc_test_failures != 0; \
} while (0)

#endif
