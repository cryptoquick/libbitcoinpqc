#include <stdio.h>
#include <stdint.h>
#include <string.h>

#include "libbitcoinpqc/bitcoinpqc.h"
#include "libbitcoinpqc/ml_dsa.h"
#include "libbitcoinpqc/slh_dsa.h"
#include "secp256k1_schnorr.h"

static int failures = 0;

static void expect_true(int condition, const char *name) {
    if (!condition) {
        fprintf(stderr, "FAIL: %s\n", name);
        failures++;
    }
}

static void test_unsupported_algorithm_errors(void) {
    const bitcoin_pqc_algorithm_t invalid_algs[] = {
        (bitcoin_pqc_algorithm_t)-1,
        (bitcoin_pqc_algorithm_t)99
    };
    uint8_t entropy[128];
    uint8_t buf[64];
    uint8_t msg[32];
    bitcoin_pqc_keypair_t kp;
    bitcoin_pqc_signature_t sig;
    size_t i;

    memset(entropy, 0x42, sizeof(entropy));
    memset(buf, 0x11, sizeof(buf));
    memset(msg, 0x22, sizeof(msg));

    for (i = 0; i < sizeof(invalid_algs) / sizeof(invalid_algs[0]); i++) {
        bitcoin_pqc_algorithm_t alg = invalid_algs[i];

        expect_true(bitcoin_pqc_public_key_size(alg) == 0,
                    "unsupported alg public_key_size == 0");
        expect_true(bitcoin_pqc_secret_key_size(alg) == 0,
                    "unsupported alg secret_key_size == 0");
        expect_true(bitcoin_pqc_signature_size(alg) == 0,
                    "unsupported alg signature_size == 0");

        expect_true(bitcoin_pqc_keygen(alg, &kp, entropy, sizeof(entropy)) ==
                        BITCOIN_PQC_ERROR_NOT_IMPLEMENTED,
                    "unsupported alg keygen (128B entropy) -> NOT_IMPLEMENTED");
        expect_true(bitcoin_pqc_keygen(alg, &kp, entropy, 16) ==
                        BITCOIN_PQC_ERROR_NOT_IMPLEMENTED,
                    "unsupported alg keygen (short entropy) -> NOT_IMPLEMENTED");

        expect_true(bitcoin_pqc_sign(alg, buf, sizeof(buf), msg, sizeof(msg), &sig) ==
                        BITCOIN_PQC_ERROR_NOT_IMPLEMENTED,
                    "unsupported alg sign (non-zero sk size) -> NOT_IMPLEMENTED");
        expect_true(bitcoin_pqc_sign(alg, buf, 0, msg, sizeof(msg), &sig) ==
                        BITCOIN_PQC_ERROR_NOT_IMPLEMENTED,
                    "unsupported alg sign (zero sk size) -> NOT_IMPLEMENTED");

        expect_true(bitcoin_pqc_verify(alg, buf, sizeof(buf), msg, sizeof(msg), buf, sizeof(buf)) ==
                        BITCOIN_PQC_ERROR_NOT_IMPLEMENTED,
                    "unsupported alg verify (non-zero sizes) -> NOT_IMPLEMENTED");
        expect_true(bitcoin_pqc_verify(alg, buf, 0, msg, sizeof(msg), buf, 0) ==
                        BITCOIN_PQC_ERROR_NOT_IMPLEMENTED,
                    "unsupported alg verify (zero sizes) -> NOT_IMPLEMENTED");
    }
}

static void test_derandomize_null_safety(void) {
    uint8_t seed1[64];
    uint8_t seed2[64];
    uint8_t sk_ml[ML_DSA_44_SECRET_KEY_SIZE];
    uint8_t sk_slh[SLH_DSA_SHA2_128S_SECRET_KEY_SIZE];
    const uint8_t msg[4] = {0xde, 0xad, 0xbe, 0xef};

    memset(seed1, 0xAA, sizeof(seed1));
    memset(seed2, 0xAA, sizeof(seed2));
    memset(sk_ml, 0x33, sizeof(sk_ml));
    memset(sk_slh, 0x44, sizeof(sk_slh));

    /* NULL arguments to ml_dsa_derandomize must not crash or modify seed */
    ml_dsa_derandomize(NULL, msg, sizeof(msg), sk_ml);
    ml_dsa_derandomize(seed1, msg, sizeof(msg), NULL);
    expect_true(memcmp(seed1, seed2, sizeof(seed1)) == 0,
                "ml_dsa_derandomize NULL sk leaves seed untouched");
    ml_dsa_derandomize(seed1, NULL, sizeof(msg), sk_ml);
    expect_true(memcmp(seed1, seed2, sizeof(seed1)) == 0,
                "ml_dsa_derandomize NULL msg with mlen > 0 leaves seed untouched");

    /* Valid ml_dsa_derandomize with mlen == 0 and NULL m is deterministic */
    ml_dsa_derandomize(seed1, NULL, 0, sk_ml);
    ml_dsa_derandomize(seed2, msg, 0, sk_ml);
    expect_true(memcmp(seed1, seed2, sizeof(seed1)) == 0,
                "ml_dsa_derandomize mlen == 0 is deterministic");

    /* slh_dsa_derandomize NULL checks */
    expect_true(slh_dsa_derandomize(NULL, msg, sizeof(msg), sk_slh) == -1,
                "slh_dsa_derandomize NULL seed -> -1");
    expect_true(slh_dsa_derandomize(seed1, NULL, sizeof(msg), sk_slh) == -1,
                "slh_dsa_derandomize NULL msg -> -1");
    expect_true(slh_dsa_derandomize(seed1, msg, sizeof(msg), NULL) == -1,
                "slh_dsa_derandomize NULL sk -> -1");
}

static void test_secp256k1_keygen_clears_sk_on_error(void) {
    uint8_t pk[32];
    uint8_t sk[32];
    uint8_t invalid_seed[32];
    uint8_t zeros[32];

    memset(zeros, 0, sizeof(zeros));
    memset(sk, 0xCC, sizeof(sk));
    /* All-0xff is >= secp256k1 group order n, so seckey_verify fails */
    memset(invalid_seed, 0xFF, sizeof(invalid_seed));

    expect_true(secp256k1_schnorr_keygen(pk, sk, invalid_seed, sizeof(invalid_seed)) ==
                    SECP256K1_SCHNORR_ERR_KEY,
                "secp256k1_schnorr_keygen rejects >= n seed");
    expect_true(memcmp(sk, zeros, sizeof(sk)) == 0,
                "secp256k1_schnorr_keygen clears sk buffer on failure");
}

static void test_free_null_and_empty_message_pqc(void) {
    uint8_t entropy[128];
    const uint8_t empty[1] = {0};
    bitcoin_pqc_keypair_t kp;
    bitcoin_pqc_signature_t sig;
    const bitcoin_pqc_algorithm_t algs[2] = {
        BITCOIN_PQC_ML_DSA_44,
        BITCOIN_PQC_SLH_DSA_SHA2_128S
    };
    size_t i;

    bitcoin_pqc_keypair_free(NULL);
    bitcoin_pqc_signature_free(NULL);

    memset(entropy, 0x5A, sizeof(entropy));

    for (i = 0; i < 2; i++) {
        memset(&kp, 0, sizeof(kp));
        memset(&sig, 0, sizeof(sig));

        expect_true(bitcoin_pqc_keygen(algs[i], &kp, entropy, sizeof(entropy)) == BITCOIN_PQC_OK,
                    "empty-msg keygen succeeds");
        expect_true(bitcoin_pqc_sign(algs[i], kp.secret_key, kp.secret_key_size,
                                     empty, 0, &sig) == BITCOIN_PQC_OK,
                    "empty-msg sign succeeds");
        expect_true(bitcoin_pqc_verify(algs[i], kp.public_key, kp.public_key_size,
                                       empty, 0, sig.signature, sig.signature_size) == BITCOIN_PQC_OK,
                    "empty-msg verify succeeds");

        bitcoin_pqc_signature_free(&sig);
        expect_true(sig.signature == NULL && sig.signature_size == 0,
                    "signature_free resets struct fields");
        bitcoin_pqc_signature_free(&sig); /* double-free safe */

        bitcoin_pqc_keypair_free(&kp);
        expect_true(kp.public_key == NULL && kp.secret_key == NULL &&
                        kp.public_key_size == 0 && kp.secret_key_size == 0,
                    "keypair_free resets struct fields");
        bitcoin_pqc_keypair_free(&kp); /* double-free safe */
    }
}

int main(void) {
    test_unsupported_algorithm_errors();
    test_derandomize_null_safety();
    test_secp256k1_keygen_clears_sk_on_error();
    test_free_null_and_empty_message_pqc();

    if (failures != 0) {
        fprintf(stderr, "c_api_safety_test: %d failure(s)\n", failures);
        return 1;
    }
    printf("c_api_safety_test: all tests passed\n");
    return 0;
}
