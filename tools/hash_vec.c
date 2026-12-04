/* jhash conformance test: real upstream compile vs ks_repro replica */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

/* exact copy of ks_repro.c internals */
static uint32_t rol32r(uint32_t w, unsigned s) { s &= 31; return s ? (w << s) | (w >> (32 - s)) : w; }
#define M(a, b, c) { a -= c; a ^= rol32r(c, 4); c += b; b -= a; b ^= rol32r(a, 6); a += c; \
    c -= b; c ^= rol32r(b, 8); b += a; a -= c; a ^= rol32r(c, 16); c += b; b -= a; \
    b ^= rol32r(a, 19); a += c; c -= b; c ^= rol32r(b, 4); b += a; }
#define F(a, b, c) { c ^= b; c -= rol32r(b, 14); a ^= c; a -= rol32r(c, 11); b ^= a; \
    b -= rol32r(a, 25); c ^= b; c -= rol32r(b, 16); a ^= c; a -= rol32r(c, 4); \
    b ^= a; b -= rol32r(a, 14); c ^= b; c -= rol32r(b, 24); }
static uint32_t my_jhash2(const uint32_t *k, uint32_t length, uint32_t initval) {
    uint32_t a, b, c;
    a = b = c = 0xdeadbeef + (length << 2) + initval;
    while (length > 3) { a += k[0]; b += k[1]; c += k[2]; M(a, b, c); length -= 3; k += 3; }
    switch (length) {
    case 3: c += k[2];
    case 2: b += k[1];
    case 1: a += k[0]; F(a, b, c); break;
    case 0: break;
    }
    return c;
}
/* upstream reference from hash_test.c */
#include "hash_test_upstream.h"

int main(void) {
    srand(42);
    union futex_key k;
    for (int i = 0; i < 2000000; i++) {
        k.private.mm = ((uint64_t)rand() << 32) ^ rand();
        k.private.address = ((uint64_t)rand() << 20) ^ rand();
        k.private.offset = (rand() * 8) & 0xfff;
        uint32_t mine = my_jhash2((uint32_t *)&k, 4, k.both.offset);
        uint32_t ref = hash_futex(&k);
        if (mine != ref) {
            printf("MISMATCH at i=%d mm=%016llx addr=%016llx off=%x mine=%08x ref=%08x\n",
                   i, (unsigned long long)k.private.mm,
                   (unsigned long long)k.private.address, k.both.offset, mine, ref);
            return 1;
        }
    }
    printf("ALL MATCH (2M random keys)\n");
    return 0;
}
