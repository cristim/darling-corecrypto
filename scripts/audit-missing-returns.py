#!/usr/bin/env python3
"""Audit exported functions that can fall off the end without returning a value.

Run from the repository root.

  (no option)  compile every source with clang -Wreturn-type (the build passes -Wno-return-type),
               map each warning to its function and keep those named in scripts/exported-symbols.exp;
               print "file:line name" per hit, exit 1 if there are any.
  --suggest    the same hits with their return type and the class a stub should take.
  --classify   every exported stub already converted, with the class it uses.

Classes (see include/corecrypto/private/ccstubs.h):
  error  an int error code: CC_STUB_RETURN(CCERR_INTERNAL). Also ccdes_key_is_weak, where non-zero
         means "weak" and so rejects the key.
  null   a pointer callers can check (mode accessors, ccder decoders, group constructors).
  false  a verifier returning bool.
  zero   the ccder *_n size decoders: 0 means "not parseable" (callers test size == 0).
  abort  a size, limb, checksum, predicate or comparison: no in-band error value exists.
"""
import re, subprocess, sys

mode = sys.argv[1] if len(sys.argv) > 1 else ''
cmake = open('CMakeLists.txt').read()
block = cmake[cmake.index('set(corecrypto_sources'):]
block = block[:block.index('\n)')]
sources = sorted(set(re.findall(r'src/\S+\.c', block)))
exported = {l[1:] for l in open('scripts/exported-symbols.exp').read().split('\n') if l.startswith('_')}
warn = re.compile(r'^(\S+?):(\d+):\d+: warning: (non-void function does not return a value|control reaches end)')
# a definition starts in column 0: "type name(args" on one line, or "name(args" under a lone return-type line
fndef = re.compile(r'^(?:[A-Za-z_][^;=]*?\b)?(\w+)\s*\([^;]*$')

# results where an error value would be mistaken for data
ABORT_INT = {'ccz_cmp', 'ccz_cmpi'}          # a comparison result
ZERO_SIZE = {"ccder_decode_dhparam_n", "ccder_decode_rsa_pub_n", "ccder_decode_rsa_priv_n"}  # DER size decoders: 0 = failure
FALSE_BOOL = {'ccsrp_client_verify_session'}  # a verifier: false = not verified


def classify(ret, name):
    r = re.sub(r'\bconst\b', '', ret).strip()
    if name in ABORT_INT:
        return 'abort'
    if name in ZERO_SIZE:
        return 'zero'
    if r == 'int':
        return 'error'
    if r == 'bool':
        return 'false' if name in FALSE_BOOL else 'abort'
    if '*' in r or r in ('ccdh_const_gp_t', 'ccec_const_cp_t'):
        return 'null'
    return 'abort'


def function_at(lines, i):
    """Return (start index, name, return type) of the function whose body contains line i."""
    while i >= 0 and not fndef.match(lines[i]):
        i -= 1
    if i < 0:
        return None
    name = fndef.match(lines[i]).group(1)
    k = i - 1 if re.match(r'^%s\s*\(' % name, lines[i]) else i   # type alone on the previous line
    head = ' '.join(x.strip() for x in lines[k:i + 1])
    return i, name, head.split(name)[0].strip()


if mode == '--classify':
    macro = re.compile(r'CC_STUB_(ABORT\(\)|RETURN\((.*)\))')
    for src in sources:
        lines = open(src).read().split('\n')
        for n, l in enumerate(lines):
            m = macro.search(l)
            if not m:
                continue
            f = function_at(lines, n)
            if not f or f[1] not in exported:
                continue
            arg = m.group(2)
            cls = 'abort' if arg is None else 'error' if 'CCERR' in arg else 'false' if arg == 'false' else 'zero' if arg == '0' else 'null'
            print('%s %s %s' % (src, f[1], cls))
    sys.exit(0)

hits = set()
for src in sources:
    r = subprocess.run(['clang', '-fsyntax-only', '-D__arm64__', '-Iinclude', '-Wreturn-type', src], capture_output=True, text=True)
    lines = open(src).read().split('\n')
    for l in r.stderr.split('\n'):
        m = warn.match(l)
        if not m or m.group(1) != src:
            continue
        f = function_at(lines, int(m.group(2)) - 1)
        if f and f[1] in exported:
            hits.add((src, int(m.group(2)), f[1], f[2]))
for src, line, name, ret in sorted(hits):
    if mode == '--suggest':
        print('%s:%d %s %s | %s' % (src, line, name, classify(ret, name), ret))
    else:
        print('%s:%d %s' % (src, line, name))
sys.exit(1 if hits and mode != '--suggest' else 0)
