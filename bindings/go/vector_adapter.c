#include "vector_adapter.h"

#include "../../tests/vectors/ml_dsa_44_openssl.h"
#include "../../tests/vectors/slh_dsa_sha2_128s_openssl.h"

size_t bitcoinpqc_go_vector_count(uint32_t algorithm) {
    switch (algorithm) {
    case 1:
        return ML_DSA_44_OPENSSL_CASE_COUNT;
    case 2:
        return SLH_DSA_SHA2_OPENSSL_CASE_COUNT;
    default:
        return 0;
    }
}

int bitcoinpqc_go_vector_get(uint32_t algorithm, size_t index,
                             bitcoinpqc_go_vector_t *vector) {
    if (vector == NULL || index >= bitcoinpqc_go_vector_count(algorithm)) {
        return 0;
    }

    switch (algorithm) {
    case 1:
        switch (index) {
#define ML_CASE(n) \
        case n: \
            vector->name = ML_DSA_44_OPENSSL_##n##_NAME; \
            vector->accept = ML_DSA_44_OPENSSL_##n##_ACCEPT; \
            vector->public_key = ML_DSA_44_OPENSSL_##n##_PK; \
            vector->public_key_len = sizeof(ML_DSA_44_OPENSSL_##n##_PK); \
            vector->message = ML_DSA_44_OPENSSL_##n##_MSG; \
            vector->message_len = (n == 1) ? 0 : sizeof(ML_DSA_44_OPENSSL_##n##_MSG); \
            vector->signature = ML_DSA_44_OPENSSL_##n##_SIG; \
            vector->signature_len = sizeof(ML_DSA_44_OPENSSL_##n##_SIG); \
            return 1
            ML_CASE(0);
            ML_CASE(1);
            ML_CASE(2);
            ML_CASE(3);
            ML_CASE(4);
            ML_CASE(5);
            ML_CASE(6);
#undef ML_CASE
        default:
            return 0;
        }
    case 2: {
        const slh_dsa_sha2_openssl_case_t *item = &SLH_DSA_SHA2_OPENSSL_CASES[index];
        vector->name = item->name;
        vector->accept = item->accept;
        vector->public_key = item->public_key;
        vector->public_key_len = item->public_key_len;
        vector->message = item->message;
        vector->message_len = item->message_len;
        vector->signature = item->signature;
        vector->signature_len = item->signature_len;
        return 1;
    }
    default:
        return 0;
    }
}
