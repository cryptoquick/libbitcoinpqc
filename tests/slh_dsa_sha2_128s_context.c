/*
 * SLH-DSA-SHA2-128s context binding, verified through bitcoin_pqc_verify.
 *
 * Both cases share one public key and one message. The first signature was
 * made under the empty context and must be accepted. The second was made
 * under the context "iroha" and must be refused, because bitcoin_pqc_verify
 * frames the pure mode with an empty context, derives a different message
 * representative, and the SLH-DSA verification check fails. This proves the
 * pure mode binds the context rather than ignoring it.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include <libbitcoinpqc/bitcoinpqc.h>

#include "vectors/slh_dsa_sha2_128s_context.h"

static const struct {
    const char *name;
    int accept;
    const uint8_t *public_key;
    size_t public_key_size;
    const uint8_t *message;
    size_t message_size;
    const uint8_t *signature;
    size_t signature_size;
} cases[] = {
    {
        SLH_DSA_SHA2_128S_CONTEXT_0_NAME,
        SLH_DSA_SHA2_128S_CONTEXT_0_ACCEPT,
        SLH_DSA_SHA2_128S_CONTEXT_0_PK,
        sizeof(SLH_DSA_SHA2_128S_CONTEXT_0_PK),
        SLH_DSA_SHA2_128S_CONTEXT_0_MSG,
        SLH_DSA_SHA2_128S_CONTEXT_0_MSG_SIZE,
        SLH_DSA_SHA2_128S_CONTEXT_0_SIG,
        sizeof(SLH_DSA_SHA2_128S_CONTEXT_0_SIG),
    },
    {
        SLH_DSA_SHA2_128S_CONTEXT_1_NAME,
        SLH_DSA_SHA2_128S_CONTEXT_1_ACCEPT,
        SLH_DSA_SHA2_128S_CONTEXT_1_PK,
        sizeof(SLH_DSA_SHA2_128S_CONTEXT_1_PK),
        SLH_DSA_SHA2_128S_CONTEXT_1_MSG,
        SLH_DSA_SHA2_128S_CONTEXT_1_MSG_SIZE,
        SLH_DSA_SHA2_128S_CONTEXT_1_SIG,
        sizeof(SLH_DSA_SHA2_128S_CONTEXT_1_SIG),
    },
};

int main(void) {
    size_t i;
    size_t n;
    int accepts;
    int refuses;
    int failures;

    n = sizeof(cases) / sizeof(cases[0]);
    if (n != SLH_DSA_SHA2_128S_CONTEXT_CASE_COUNT || n != 2) {
        fprintf(stderr, "FAIL: case count\n");
        return 1;
    }

    accepts = 0;
    refuses = 0;
    failures = 0;
    for (i = 0; i < n; i++) {
        bitcoin_pqc_error_t err;
        bitcoin_pqc_error_t want;

        if (cases[i].public_key_size !=
                SLH_DSA_SHA2_128S_CONTEXT_PUBLIC_KEY_SIZE ||
            cases[i].signature_size !=
                SLH_DSA_SHA2_128S_CONTEXT_SIGNATURE_SIZE) {
            fprintf(stderr, "FAIL: %s unexpected field length\n", cases[i].name);
            failures++;
            continue;
        }

        err = bitcoin_pqc_verify(
            BITCOIN_PQC_SLH_DSA_SHA2_128S,
            cases[i].public_key,
            cases[i].public_key_size,
            cases[i].message,
            cases[i].message_size,
            cases[i].signature,
            cases[i].signature_size
        );
        if (cases[i].accept) {
            want = BITCOIN_PQC_OK;
            accepts++;
        } else {
            want = BITCOIN_PQC_ERROR_BAD_SIGNATURE;
            refuses++;
        }
        printf("%s: got %d want %d\n", cases[i].name, (int)err, (int)want);
        if (err != want) {
            fprintf(stderr, "FAIL: %s\n", cases[i].name);
            failures++;
        }
    }

    if (accepts != 1 || refuses != 1) {
        fprintf(stderr, "FAIL: case count\n");
        return 1;
    }
    if (failures != 0) {
        fprintf(stderr, "%d test(s) failed\n", failures);
        return 1;
    }

    puts("slh_dsa_sha2_128s_context: both cases passed");
    return 0;
}
