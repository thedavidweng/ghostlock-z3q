/* Upstream 4.19 hash_futex compiled for comparison against the real binary */
#include <stdint.h>
#include <stddef.h>

union futex_key {
    struct {
        uint64_t ptr;
        unsigned long word;
        unsigned int offset;
    } both;
    struct {
        uint64_t mm;
        unsigned long address;
        unsigned int offset;
    } private;
};

static inline uint32_t rol32(uint32_t word, unsigned int shift) {
    return (word << (shift & 31)) | (word >> ((-shift) & 31));
}

#define __jhash_mix(a, b, c)                                              \
    {                                                                     \
        a -= c; a ^= rol32(c, 4); c += b;                                 \
        b -= a; b ^= rol32(a, 6); a += c;                                 \
        c -= b; c ^= rol32(b, 8); b += a;                                 \
        a -= c; a ^= rol32(c, 16); c += b;                                \
        b -= a; b ^= rol32(a, 19); a += c;                                \
        c -= b; c ^= rol32(b, 4); b += a;                                \
    }

#define __jhash_final(a, b, c)                                            \
    {                                                                     \
        c ^= b; c -= rol32(b, 14);                                        \
        a ^= c; a -= rol32(c, 11);                                        \
        b ^= a; b -= rol32(a, 25);                                        \
        c ^= b; c -= rol32(b, 16);                                        \
        a ^= c; a -= rol32(c, 4);                                         \
        b ^= a; b -= rol32(a, 14);                                        \
        c ^= b; c -= rol32(b, 24);                                        \
    }

static inline uint32_t jhash2(const uint32_t *k, uint32_t length, uint32_t initval) {
    uint32_t a, b, c;
    a = b = c = 0xdeadbeef + (length << 2) + initval;
    while (length > 3) {
        a += k[0];
        b += k[1];
        c += k[2];
        __jhash_mix(a, b, c);
        length -= 3;
        k += 3;
    }
    switch (length) {
    case 3:
        c += k[2];
        /* fallthrough */
    case 2:
        b += k[1];
        /* fallthrough */
    case 1:
        a += k[0];
        __jhash_final(a, b, c);
        break;
    case 0:
        break;
    }
    return c;
}

__attribute__((noinline)) uint32_t hash_futex(union futex_key *key) {
    uint32_t hash = jhash2((uint32_t *)key,
                           offsetof(typeof(*key), both.offset) / 4,
                           key->both.offset);
    return hash;
}
