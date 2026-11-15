# Vendored LibreSSL 2.8.3 sources

Two files, copied unmodified from the `darling-libressl` repository (the
`src/external/libressl-2.8.3` submodule of the Darling superproject), commit
`470abfc79fc4c5c704c5cc1a978b8d88a1461ebc`. The OpenBSD revision ids are in the
first line of each file.

| file | origin | licence |
|---|---|---|
| `crypto/chacha/chacha-merged.c` | D. J. Bernstein, chacha-merged.c version 20080118 | public domain |
| `crypto/poly1305/poly1305-donna.c` | Andrew Moon, poly1305-donna | public domain |

They are `#include`d by `src/ccchacha20poly1305.c` (they define `static` functions)
and are not listed in `corecrypto_sources`.

Why source files and not `libcrypto.dylib`: libcorecrypto is a libSystem
sub-library, and LibreSSL's libcrypto sits above libSystem, so linking it would be
a dependency cycle and would load libcrypto into every process.

Only public-domain files are vendored on purpose. The rest of LibreSSL's
ChaCha/Poly1305 glue is ISC, and files such as `cmac/cmac.c`, `evp/*` and
`bn/bn_const.c` carry the OpenSSL licence with its advertising clause, which is
not compatible with this repository's GPL-3; none of them is used here.
To update: copy the two files from the newer commit and bump the commit above.
