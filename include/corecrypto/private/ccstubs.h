#ifndef CC_PRIVATE_CCSTUBS_H
#define CC_PRIVATE_CCSTUBS_H

#include <stdio.h>
#include <stdlib.h>
#include <corecrypto/cc_error.h>

#define CC_STUB(return_value) \
	printf("DARLING CORECRYPTO STUB: %s\n", __FUNCTION__); \
	return return_value;

#define CC_STUB_VOID() CC_STUB(;)

#define CC_STUB_ERR() CC_STUB(CCERR_INTERNAL)

/*
 * Stubs that must not fall off the end of a function with a result. A stub never
 * reports success and never invents a value; what it does instead depends on the
 * result, and scripts/audit-missing-returns.py --suggest applies the same rule:
 *
 *  - an error code (int)             CC_STUB_RETURN(CCERR_INTERNAL): callers take their error path
 *  - a pointer callers may check     CC_STUB_RETURN(NULL), or a typed null for ccdh_const_gp_t
 *  - a bool verifier                 CC_STUB_RETURN(false)
 *  - a DER size decoder (ccder_*_n)  CC_STUB_RETURN(0): 0 is its failure value, callers test size == 0
 *  - a size, a limb, a checksum, a   CC_STUB_ABORT(): there is no in-band error value, and a made-up one
 *    predicate or comparison           would be taken as data
 *
 * A returning stub prints one line per process, on stderr, naming the function, so a
 * log shows which stub was hit without flooding a caller that retries in a loop.
 */
#define CC_STUB_RETURN(value) do { \
	static int cc_stub_reported; \
	if (!cc_stub_reported) { \
		cc_stub_reported = 1; \
		fprintf(stderr, "DARLING CRYPTO STUB: %s: not implemented, returning an error\n", __PRETTY_FUNCTION__); \
	} \
	return (value); \
} while (0)

#define CC_STUB_ABORT() do { \
	fprintf(stderr, "DARLING CRYPTO STUB: %s: not implemented, aborting\n", __PRETTY_FUNCTION__); \
	abort(); \
} while (0)

#endif // CC_PRIVATE_CCSTUBS_H
