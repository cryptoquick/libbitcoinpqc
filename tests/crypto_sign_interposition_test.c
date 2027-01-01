/*
 * Keygen under LD_PRELOAD of a decoy crypto_sign_seed_keypair must still
 * produce the frozen KAT public and secret keys for SLH-DSA and ML-DSA.
 */

#include <stdio.h>
#include <string.h>

#include <libbitcoinpqc/bitcoinpqc.h>

#include "vectors/ml_dsa_44_vectors.h"
#include "vectors/slh_dsa_sha2_128s_vectors.h"

static int failures;

static void expect_true(int condition, const char *name) {
    if (!condition) {
        fprintf(stderr, "FAIL: %s\n", name);
        failures++;
    }
}

static void test_slh_dsa_kat_under_interposition(void) {
    bitcoin_pqc_keypair_t keypair;
    bitcoin_pqc_error_t err;
    uint8_t expected_sk[SLH_DSA_SHA2_128S_SECRET_KEY_SIZE];

    memset(&keypair, 0, sizeof(keypair));
    err = bitcoin_pqc_keygen(BITCOIN_PQC_SLH_DSA_SHA2_128S, &keypair,
                             SLH_DSA_SHA2_TEST_ENTROPY,
                             sizeof(SLH_DSA_SHA2_TEST_ENTROPY));
    expect_true(err == BITCOIN_PQC_OK,
                "SLH-DSA keygen succeeds under crypto_sign_seed_keypair decoy");
    if (err != BITCOIN_PQC_OK) {
        return;
    }

    expect_true(keypair.public_key_size == SLH_DSA_SHA2_EXPECTED_PK_SIZE &&
                    memcmp(keypair.public_key, SLH_DSA_SHA2_EXPECTED_PK,
                           SLH_DSA_SHA2_EXPECTED_PK_SIZE) == 0,
                "SLH-DSA public key matches KAT under interposition");

    /* sk = SK_SEED || SK_PRF || PUB_SEED || root; seed is 3*n from entropy. */
    memcpy(expected_sk, SLH_DSA_SHA2_TEST_ENTROPY, 48);
    memcpy(expected_sk + 48, SLH_DSA_SHA2_EXPECTED_PK + 16, 16);
    expect_true(keypair.secret_key_size == SLH_DSA_SHA2_128S_SECRET_KEY_SIZE &&
                    memcmp(keypair.secret_key, expected_sk,
                           SLH_DSA_SHA2_128S_SECRET_KEY_SIZE) == 0,
                "SLH-DSA secret key matches KAT seed||root under interposition");

    bitcoin_pqc_keypair_free(&keypair);
}

static void test_ml_dsa_kat_under_interposition(void) {
    bitcoin_pqc_keypair_t keypair;
    bitcoin_pqc_signature_t signature;
    bitcoin_pqc_error_t err;

    memset(&keypair, 0, sizeof(keypair));
    memset(&signature, 0, sizeof(signature));
    err = bitcoin_pqc_keygen(BITCOIN_PQC_ML_DSA_44, &keypair,
                             ML_DSA_44_TEST_ENTROPY,
                             sizeof(ML_DSA_44_TEST_ENTROPY));
    expect_true(err == BITCOIN_PQC_OK,
                "ML-DSA keygen succeeds under crypto_sign_seed_keypair decoy");
    if (err != BITCOIN_PQC_OK) {
        return;
    }

    expect_true(keypair.public_key_size == ML_DSA_44_EXPECTED_PK_SIZE &&
                    memcmp(keypair.public_key, ML_DSA_44_EXPECTED_PK,
                           ML_DSA_44_EXPECTED_PK_SIZE) == 0,
                "ML-DSA public key matches KAT under interposition");

    err = bitcoin_pqc_sign(BITCOIN_PQC_ML_DSA_44, keypair.secret_key,
                           keypair.secret_key_size,
                           (const uint8_t *)ML_DSA_44_TEST_MESSAGE,
                           strlen(ML_DSA_44_TEST_MESSAGE), &signature);
    expect_true(err == BITCOIN_PQC_OK,
                "ML-DSA sign with KAT secret key succeeds under interposition");
    if (err == BITCOIN_PQC_OK) {
        expect_true(signature.signature_size == ML_DSA_44_EXPECTED_SIG_SIZE &&
                        memcmp(signature.signature, ML_DSA_44_EXPECTED_SIG,
                               ML_DSA_44_EXPECTED_SIG_SIZE) == 0,
                    "ML-DSA secret key matches KAT (signature bytes)");
        bitcoin_pqc_signature_free(&signature);
    }

    bitcoin_pqc_keypair_free(&keypair);
}

int main(void) {
    test_slh_dsa_kat_under_interposition();
    test_ml_dsa_kat_under_interposition();
    if (failures != 0) {
        fprintf(stderr, "crypto_sign_interposition: %d failure(s)\n", failures);
        return 1;
    }
    puts("crypto_sign_interposition: ok");
    return 0;
}
