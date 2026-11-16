#include <corecrypto/cchkdf.h>
#include <corecrypto/cchmac.h>
#include <corecrypto/cc_error.h>
#include <corecrypto/cc_priv.h>
#include <stdio.h>
#include <string.h>

int cchkdf(const struct ccdigest_info *di, size_t ikmLen, const void *ikm,
	size_t saltLen, const void *salt, size_t infoLen, const void *info,
	size_t dkLen, void *dk) {
	printf("DARLING CRYPTO STUB: %s\n", __PRETTY_FUNCTION__);
	return -1;
}

/*
 * HKDF, RFC 5869. The argument checks and the 255 * HashLen limit follow
 * LibreSSL 2.8.3 crypto/hkdf/hkdf.c (ISC licence; Copyright (c) 2014, Google
 * Inc.), which needs EVP and so cannot be compiled into this library; the
 * HMAC calls here are the in-tree cchmac, re-keyed per block, so the output
 * of cchkdf_expand is refused when it overlaps prk or info (it would be read
 * after being overwritten). The prototypes are guesses.
 */
#define MAX_DIGEST_NBYTES 64

static int ranges_overlap(const void *a, size_t a_nbytes, const void *b, size_t b_nbytes) {
	uintptr_t a0 = (uintptr_t)a, b0 = (uintptr_t)b;
	return a_nbytes && b_nbytes && a0 < b0 + b_nbytes && b0 < a0 + a_nbytes;
}

int cchkdf_extract(const struct ccdigest_info *di, size_t saltLen, const void *salt,
	size_t keyDerivationKeyLen, const void *keyDerivationKey, void *prk) {
	if (!di || !prk || (saltLen && !salt) || (keyDerivationKeyLen && !keyDerivationKey))
		return CCERR_PARAMETER;
	/* PRK = HMAC(salt, IKM). A missing salt is HashLen zero bytes (RFC 5869 2.2),
	 * which HMAC treats the same as an empty key because it zero-pads keys.
	 * cchmac_init memcpy()s the key, so it is never handed NULL. */
	static const uint8_t no_salt;
	static const uint8_t no_ikm;
	cchmac(di, saltLen, saltLen ? salt : &no_salt, keyDerivationKeyLen, keyDerivationKeyLen ? keyDerivationKey : &no_ikm, prk);
	return CCERR_OK;
}

int cchkdf_expand(const struct ccdigest_info *di, size_t prkLen, const void *prk,
	size_t contextLen, const void *context, size_t derivedKeyLen, void *derivedKey) {
	if (!di || di->output_size > MAX_DIGEST_NBYTES || !prk || (contextLen && !context) || (derivedKeyLen && !derivedKey))
		return CCERR_PARAMETER;
	const size_t hash_len = di->output_size;
	if (derivedKeyLen > 255 * hash_len)
		return CCERR_PARAMETER;
	if (ranges_overlap(derivedKey, derivedKeyLen, prk, prkLen) || ranges_overlap(derivedKey, derivedKeyLen, context, contextLen)) {
		fprintf(stderr, "%s: the output overlaps the prk or the info, refusing\n", __FUNCTION__);
		return CCERR_PARAMETER;
	}

	/* T(i) = HMAC(PRK, T(i-1) | info | i), OKM = first L bytes of T(1) | T(2) | ... */
	uint8_t t[MAX_DIGEST_NBYTES];
	uint8_t *okm = derivedKey;
	cchmac_di_decl(di, ctx);
	for (size_t done = 0, i = 1; done < derivedKeyLen; i++) {
		uint8_t counter = (uint8_t)i;
		cchmac_init(di, ctx, prkLen, prk);
		if (i > 1)
			cchmac_update(di, ctx, hash_len, t);
		cchmac_update(di, ctx, contextLen, context);
		cchmac_update(di, ctx, 1, &counter);
		cchmac_final(di, ctx, t);
		size_t n = derivedKeyLen - done < hash_len ? derivedKeyLen - done : hash_len;
		memcpy(okm + done, t, n);
		done += n;
	}
	cchmac_di_clear(di, ctx);
	cc_clear(sizeof t, t);
	return CCERR_OK;
}
