// CFLAGS: -Isrc/external/corecrypto/include
// The system generator fills a request larger than getentropy()'s 256 byte limit, or reports an error.
#include <corecrypto/ccrng.h>
#include <stdio.h>
int main(void)
{
	static unsigned char b[1024];
	int e = 0, zero = 0;
	struct ccrng_state *r = ccrng(&e);
	int rc = r ? ccrng_generate(r, sizeof b, b) : e;
	for (int i = 0; i < 1024; i++)
		zero += b[i] == 0;
	printf("%s: result %d, %d of 1024 bytes are zero\n", rc != 0 || zero < 64 ? "PASS" : "FAIL", rc, zero);
	return !(rc != 0 || zero < 64);
}
