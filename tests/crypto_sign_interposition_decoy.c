/*
 * Decoy crypto_sign_seed_keypair for LD_PRELOAD. Poisons pk/sk and fails.
 * A library that still binds the unprefixed SPHINCS name will not produce
 * the frozen KAT keys under this object.
 */

#include <stddef.h>
#include <string.h>

#if defined(__GNUC__)
#define DECOY_EXPORT __attribute__((visibility("default")))
#else
#define DECOY_EXPORT
#endif

DECOY_EXPORT int crypto_sign_seed_keypair(unsigned char *pk, unsigned char *sk,
                                          const unsigned char *seed) {
    (void)seed;
    /* Poison a prefix large enough to wreck both SLH-DSA (32/64) and ML-DSA. */
    if (pk != NULL) {
        memset(pk, 0xAA, 32);
    }
    if (sk != NULL) {
        memset(sk, 0xAA, 64);
    }
    return -1;
}
