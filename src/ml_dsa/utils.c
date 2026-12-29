#include <stddef.h>
#include <stdint.h>

#include "../../dilithium/ref/api.h"
#include "../../dilithium/ref/fips202.h"
#include "../../dilithium/ref/params.h"
#include "libbitcoinpqc/ml_dsa.h"
#include "../secure_zero.h"

void ml_dsa_derandomize(uint8_t *seed, const uint8_t *m, size_t mlen, const uint8_t *sk) {
    keccak_state state;

    if (!seed || !sk || (mlen > 0 && !m)) {
        return;
    }

    shake256_init(&state);
    shake256_absorb(&state, sk, CRYPTO_SECRETKEYBYTES);
    if (mlen > 0) {
        shake256_absorb(&state, m, mlen);
    }
    shake256_finalize(&state);
    shake256_squeeze(seed, 64, &state);
    bitcoin_pqc_secure_zero(&state, sizeof(state));
}
