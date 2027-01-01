#ifndef BITCOIN_PQC_SECURE_ZERO_H
#define BITCOIN_PQC_SECURE_ZERO_H

#include <stddef.h>
#include <stdint.h>

#ifndef BITCOIN_PQC_SECURE_ZERO_DEFINED
#define BITCOIN_PQC_SECURE_ZERO_DEFINED
static inline void bitcoin_pqc_secure_zero(void *ptr, size_t len) {
    if (!ptr || len == 0) {
        return;
    }
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0;
    }
}
#endif

#endif /* BITCOIN_PQC_SECURE_ZERO_H */
