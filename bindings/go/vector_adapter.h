#ifndef BITCOINPQC_GO_VECTOR_ADAPTER_H
#define BITCOINPQC_GO_VECTOR_ADAPTER_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    const char *name;
    int accept;
    const uint8_t *public_key;
    size_t public_key_len;
    const uint8_t *message;
    size_t message_len;
    const uint8_t *signature;
    size_t signature_len;
} bitcoinpqc_go_vector_t;

size_t bitcoinpqc_go_vector_count(uint32_t algorithm);
int bitcoinpqc_go_vector_get(uint32_t algorithm, size_t index,
                             bitcoinpqc_go_vector_t *vector);

#endif
