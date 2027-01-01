/*
 * secp256k1 Schnorr (BIP-340) E2E tests via the public bitcoin_pqc_* API.
 */

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <libbitcoinpqc/bitcoinpqc.h>
#include "secp256k1_schnorr.h"

#include "vectors/secp256k1_bip340_vectors.h"

static int failures;

static void expect_true(int condition, const char *test_name) {
    if (!condition) {
        fprintf(stderr, "FAIL: %s\n", test_name);
        failures++;
    }
}

static int hex_to_bytes(const char *hex, uint8_t *out, size_t out_len) {
    size_t hex_len = strlen(hex);

    if (hex_len != out_len * 2) {
        return -1;
    }

    for (size_t i = 0; i < out_len; i++) {
        unsigned int byte;
        if (sscanf(hex + (i * 2), "%2x", &byte) != 1) {
            return -1;
        }
        out[i] = (uint8_t)byte;
    }

    return 0;
}

static void test_bip340_row0_e2e(void) {
    uint8_t tampered_message[SECP256K1_BIP340_MESSAGE_SIZE];
    bitcoin_pqc_keypair_t keypair;
    bitcoin_pqc_signature_t signature;
    bitcoin_pqc_error_t err;

    memcpy(tampered_message, SECP256K1_BIP340_ROW0_MESSAGE, sizeof(tampered_message));
    tampered_message[31] ^= 0x01;

    err = bitcoin_pqc_keygen(
        BITCOIN_PQC_SECP256K1_SCHNORR,
        &keypair,
        SECP256K1_BIP340_ROW0_SECRET,
        sizeof(SECP256K1_BIP340_ROW0_SECRET)
    );
    expect_true(err == BITCOIN_PQC_OK, "test_bip340_row0_e2e: keygen succeeds");
    if (err != BITCOIN_PQC_OK) {
        return;
    }

    expect_true(
        memcmp(keypair.public_key, SECP256K1_BIP340_ROW0_EXPECTED_PK,
               SECP256K1_BIP340_PK_SIZE) == 0,
        "test_bip340_row0_e2e: public key matches BIP-340 row 0"
    );
    expect_true(
        memcmp(keypair.secret_key, SECP256K1_BIP340_ROW0_SECRET,
               SECP256K1_BIP340_SECRET_SIZE) == 0,
        "test_bip340_row0_e2e: secret key matches input seed"
    );

    err = bitcoin_pqc_sign(
        BITCOIN_PQC_SECP256K1_SCHNORR,
        keypair.secret_key,
        keypair.secret_key_size,
        SECP256K1_BIP340_ROW0_MESSAGE,
        sizeof(SECP256K1_BIP340_ROW0_MESSAGE),
        &signature
    );
    expect_true(err == BITCOIN_PQC_OK, "test_bip340_row0_e2e: sign succeeds");
    if (err != BITCOIN_PQC_OK) {
        bitcoin_pqc_keypair_free(&keypair);
        return;
    }

    expect_true(signature.signature_size == SECP256K1_BIP340_SIG_SIZE,
                "test_bip340_row0_e2e: signature size is 64 bytes");

    expect_true(
        memcmp(signature.signature, SECP256K1_BIP340_ROW0_EXPECTED_SIG,
               SECP256K1_BIP340_SIG_SIZE) == 0,
        "test_bip340_row0_e2e: signature matches golden vector (no aux_rand)"
    );

    err = bitcoin_pqc_verify(
        BITCOIN_PQC_SECP256K1_SCHNORR,
        keypair.public_key,
        keypair.public_key_size,
        SECP256K1_BIP340_ROW0_MESSAGE,
        sizeof(SECP256K1_BIP340_ROW0_MESSAGE),
        signature.signature,
        signature.signature_size
    );
    expect_true(err == BITCOIN_PQC_OK,
                "test_bip340_row0_e2e: verify succeeds for original message");

    err = bitcoin_pqc_verify(
        BITCOIN_PQC_SECP256K1_SCHNORR,
        keypair.public_key,
        keypair.public_key_size,
        tampered_message,
        sizeof(tampered_message),
        signature.signature,
        signature.signature_size
    );
    expect_true(err == BITCOIN_PQC_ERROR_BAD_SIGNATURE,
                "test_bip340_row0_e2e: verify fails for tampered message");

    bitcoin_pqc_signature_free(&signature);
    bitcoin_pqc_keypair_free(&keypair);
}

static int keygen_row0(bitcoin_pqc_keypair_t *keypair, const char *test_name) {
    bitcoin_pqc_error_t err = bitcoin_pqc_keygen(
        BITCOIN_PQC_SECP256K1_SCHNORR,
        keypair,
        SECP256K1_BIP340_ROW0_SECRET,
        sizeof(SECP256K1_BIP340_ROW0_SECRET)
    );
    expect_true(err == BITCOIN_PQC_OK, test_name);
    return err == BITCOIN_PQC_OK;
}

static bitcoin_pqc_error_t sign_message(
    const bitcoin_pqc_keypair_t *keypair,
    const uint8_t *message,
    size_t message_size,
    bitcoin_pqc_signature_t *signature
) {
    return bitcoin_pqc_sign(
        BITCOIN_PQC_SECP256K1_SCHNORR,
        keypair->secret_key,
        keypair->secret_key_size,
        message,
        message_size,
        signature
    );
}

static bitcoin_pqc_error_t verify_message(
    const bitcoin_pqc_keypair_t *keypair,
    const uint8_t *message,
    size_t message_size,
    const uint8_t *signature,
    size_t signature_size
) {
    return bitcoin_pqc_verify(
        BITCOIN_PQC_SECP256K1_SCHNORR,
        keypair->public_key,
        keypair->public_key_size,
        message,
        message_size,
        signature,
        signature_size
    );
}

static void expect_sign_rejects_len(size_t message_size, const char *test_name) {
    uint8_t message[64];
    bitcoin_pqc_keypair_t keypair;
    bitcoin_pqc_signature_t signature;
    bitcoin_pqc_error_t err;

    memset(message, 0xCD, sizeof(message));
    memset(&signature, 0, sizeof(signature));

    if (!keygen_row0(&keypair, test_name)) {
        return;
    }

    err = sign_message(&keypair, message, message_size, &signature);
    expect_true(err == BITCOIN_PQC_ERROR_BAD_ARG, test_name);
    if (err == BITCOIN_PQC_OK) {
        bitcoin_pqc_signature_free(&signature);
    }
    bitcoin_pqc_keypair_free(&keypair);
}

static int sign_prefix32(
    bitcoin_pqc_keypair_t *keypair,
    bitcoin_pqc_signature_t *signature,
    const char *test_name
) {
    bitcoin_pqc_error_t err;

    memset(signature, 0, sizeof(*signature));
    if (!keygen_row0(keypair, test_name)) {
        return 0;
    }

    err = sign_message(
        keypair,
        SECP256K1_BIP340_ROW0_MESSAGE,
        sizeof(SECP256K1_BIP340_ROW0_MESSAGE),
        signature
    );
    expect_true(err == BITCOIN_PQC_OK, test_name);
    if (err != BITCOIN_PQC_OK) {
        bitcoin_pqc_keypair_free(keypair);
        return 0;
    }
    return 1;
}

static void expect_verify_rejects_len(size_t message_size, const char *test_name) {
    uint8_t message[64];
    bitcoin_pqc_keypair_t keypair;
    bitcoin_pqc_signature_t signature;
    bitcoin_pqc_error_t err;

    memset(message, 0, sizeof(message));
    memcpy(message, SECP256K1_BIP340_ROW0_MESSAGE,
           sizeof(SECP256K1_BIP340_ROW0_MESSAGE));

    if (!sign_prefix32(&keypair, &signature, test_name)) {
        return;
    }

    err = verify_message(
        &keypair,
        message,
        message_size,
        signature.signature,
        signature.signature_size
    );
    expect_true(err == BITCOIN_PQC_ERROR_BAD_ARG, test_name);

    bitcoin_pqc_signature_free(&signature);
    bitcoin_pqc_keypair_free(&keypair);
}

static void test_schnorr_sign_rejects_message_len_0(void) {
    expect_sign_rejects_len(0, "test_schnorr_sign_rejects_message_len_0");
}

static void test_schnorr_sign_rejects_message_len_31(void) {
    expect_sign_rejects_len(31, "test_schnorr_sign_rejects_message_len_31");
}

static void test_schnorr_sign_rejects_message_len_33(void) {
    expect_sign_rejects_len(33, "test_schnorr_sign_rejects_message_len_33");
}

static void test_schnorr_sign_rejects_message_len_64(void) {
    expect_sign_rejects_len(64, "test_schnorr_sign_rejects_message_len_64");
}

static void test_schnorr_verify_rejects_message_len_0(void) {
    expect_verify_rejects_len(0, "test_schnorr_verify_rejects_message_len_0");
}

static void test_schnorr_verify_rejects_message_len_31(void) {
    expect_verify_rejects_len(31, "test_schnorr_verify_rejects_message_len_31");
}

static void test_schnorr_verify_rejects_message_len_33(void) {
    expect_verify_rejects_len(33, "test_schnorr_verify_rejects_message_len_33");
}

static void test_schnorr_verify_rejects_message_len_64(void) {
    expect_verify_rejects_len(64, "test_schnorr_verify_rejects_message_len_64");
}

static void expect_sign_rejects_null(size_t message_size, const char *test_name) {
    bitcoin_pqc_keypair_t keypair;
    bitcoin_pqc_signature_t signature;
    bitcoin_pqc_error_t err;

    memset(&signature, 0, sizeof(signature));
    if (!keygen_row0(&keypair, test_name)) {
        return;
    }

    err = sign_message(&keypair, NULL, message_size, &signature);
    expect_true(err == BITCOIN_PQC_ERROR_BAD_ARG, test_name);
    if (err == BITCOIN_PQC_OK) {
        bitcoin_pqc_signature_free(&signature);
    }
    bitcoin_pqc_keypair_free(&keypair);
}

static void expect_verify_rejects_null(size_t message_size, const char *test_name) {
    bitcoin_pqc_keypair_t keypair;
    bitcoin_pqc_signature_t signature;
    bitcoin_pqc_error_t err;

    if (!sign_prefix32(&keypair, &signature, test_name)) {
        return;
    }

    err = verify_message(
        &keypair,
        NULL,
        message_size,
        signature.signature,
        signature.signature_size
    );
    expect_true(err == BITCOIN_PQC_ERROR_BAD_ARG, test_name);

    bitcoin_pqc_signature_free(&signature);
    bitcoin_pqc_keypair_free(&keypair);
}

static void test_schnorr_sign_rejects_null_message_len_0(void) {
    expect_sign_rejects_null(0, "test_schnorr_sign_rejects_null_message_len_0");
}

static void test_schnorr_sign_rejects_null_message_len_32(void) {
    expect_sign_rejects_null(32, "test_schnorr_sign_rejects_null_message_len_32");
}

static void test_schnorr_verify_rejects_null_message_len_0(void) {
    expect_verify_rejects_null(0, "test_schnorr_verify_rejects_null_message_len_0");
}

static void test_schnorr_verify_rejects_null_message_len_32(void) {
    expect_verify_rejects_null(32, "test_schnorr_verify_rejects_null_message_len_32");
}

static void expect_direct_sign_rejects_len(size_t msg_size, const char *test_name) {
    uint8_t sig[SECP256K1_BIP340_SIG_SIZE];
    uint8_t msg[64];
    size_t sig_len = 0;
    int rc;

    memset(msg, 0xCD, sizeof(msg));
    memset(sig, 0, sizeof(sig));
    rc = secp256k1_schnorr_sign(
        sig,
        &sig_len,
        SECP256K1_BIP340_ROW0_SECRET,
        msg,
        msg_size
    );
    expect_true(rc == SECP256K1_SCHNORR_ERR_ARG, test_name);
}

static void expect_direct_verify_rejects_len(size_t msg_size, const char *test_name) {
    uint8_t msg[64];
    int rc;

    memset(msg, 0, sizeof(msg));
    memcpy(msg, SECP256K1_BIP340_ROW0_MESSAGE,
           sizeof(SECP256K1_BIP340_ROW0_MESSAGE));
    rc = secp256k1_schnorr_verify(
        SECP256K1_BIP340_ROW0_EXPECTED_SIG,
        SECP256K1_BIP340_SIG_SIZE,
        msg,
        msg_size,
        SECP256K1_BIP340_ROW0_EXPECTED_PK
    );
    expect_true(rc == SECP256K1_SCHNORR_ERR_ARG, test_name);
}

static void test_direct_schnorr_sign_rejects_message_len_0(void) {
    expect_direct_sign_rejects_len(0, "test_direct_schnorr_sign_rejects_message_len_0");
}

static void test_direct_schnorr_sign_rejects_message_len_31(void) {
    expect_direct_sign_rejects_len(31, "test_direct_schnorr_sign_rejects_message_len_31");
}

static void test_direct_schnorr_sign_rejects_message_len_33(void) {
    expect_direct_sign_rejects_len(33, "test_direct_schnorr_sign_rejects_message_len_33");
}

static void test_direct_schnorr_sign_rejects_message_len_64(void) {
    expect_direct_sign_rejects_len(64, "test_direct_schnorr_sign_rejects_message_len_64");
}

static void test_direct_schnorr_verify_rejects_message_len_0(void) {
    expect_direct_verify_rejects_len(0, "test_direct_schnorr_verify_rejects_message_len_0");
}

static void test_direct_schnorr_verify_rejects_message_len_31(void) {
    expect_direct_verify_rejects_len(31, "test_direct_schnorr_verify_rejects_message_len_31");
}

static void test_direct_schnorr_verify_rejects_message_len_33(void) {
    expect_direct_verify_rejects_len(33, "test_direct_schnorr_verify_rejects_message_len_33");
}

static void test_direct_schnorr_verify_rejects_message_len_64(void) {
    expect_direct_verify_rejects_len(64, "test_direct_schnorr_verify_rejects_message_len_64");
}

static void test_schnorr_prefix_collision_does_not_verify(void) {
    uint8_t longer_a[40];
    uint8_t longer_b[40];
    bitcoin_pqc_keypair_t keypair;
    bitcoin_pqc_signature_t prefix_sig;
    bitcoin_pqc_signature_t longer_sig;
    bitcoin_pqc_error_t err;

    memset(longer_a, 0, sizeof(longer_a));
    memset(longer_b, 0, sizeof(longer_b));
    memcpy(longer_a, SECP256K1_BIP340_ROW0_MESSAGE,
           sizeof(SECP256K1_BIP340_ROW0_MESSAGE));
    memcpy(longer_b, SECP256K1_BIP340_ROW0_MESSAGE,
           sizeof(SECP256K1_BIP340_ROW0_MESSAGE));
    longer_a[32] = 0xAA;
    longer_b[32] = 0xBB;

    if (!sign_prefix32(&keypair, &prefix_sig,
                       "test_schnorr_prefix_collision_does_not_verify: sign prefix")) {
        return;
    }

    memset(&longer_sig, 0, sizeof(longer_sig));
    err = sign_message(&keypair, longer_a, sizeof(longer_a), &longer_sig);
    expect_true(err == BITCOIN_PQC_ERROR_BAD_ARG,
                "test_schnorr_prefix_collision_does_not_verify: sign longer_a rejected");
    if (err == BITCOIN_PQC_OK) {
        bitcoin_pqc_signature_free(&longer_sig);
    }

    memset(&longer_sig, 0, sizeof(longer_sig));
    err = sign_message(&keypair, longer_b, sizeof(longer_b), &longer_sig);
    expect_true(err == BITCOIN_PQC_ERROR_BAD_ARG,
                "test_schnorr_prefix_collision_does_not_verify: sign longer_b rejected");
    if (err == BITCOIN_PQC_OK) {
        bitcoin_pqc_signature_free(&longer_sig);
    }

    err = verify_message(
        &keypair,
        longer_a,
        sizeof(longer_a),
        prefix_sig.signature,
        prefix_sig.signature_size
    );
    expect_true(err == BITCOIN_PQC_ERROR_BAD_ARG,
                "test_schnorr_prefix_collision_does_not_verify: prefix sig does not verify longer_a");

    err = verify_message(
        &keypair,
        longer_b,
        sizeof(longer_b),
        prefix_sig.signature,
        prefix_sig.signature_size
    );
    expect_true(err == BITCOIN_PQC_ERROR_BAD_ARG,
                "test_schnorr_prefix_collision_does_not_verify: prefix sig does not verify longer_b");

    bitcoin_pqc_signature_free(&prefix_sig);
    bitcoin_pqc_keypair_free(&keypair);
}

static void test_rejects_bad_inputs(void) {
    uint8_t short_seed[31];
    uint8_t zero_secret[32];
    uint8_t short_message[31];
    uint8_t secret[32];
    uint8_t message[32];
    bitcoin_pqc_keypair_t keypair;
    bitcoin_pqc_signature_t signature;
    bitcoin_pqc_error_t err;

    memset(short_seed, 0xAB, sizeof(short_seed));
    err = bitcoin_pqc_keygen(
        BITCOIN_PQC_SECP256K1_SCHNORR,
        &keypair,
        short_seed,
        sizeof(short_seed)
    );
    expect_true(err == BITCOIN_PQC_ERROR_BAD_ARG,
                "test_rejects_bad_inputs: 31-byte seed rejected");

    memset(zero_secret, 0, sizeof(zero_secret));
    err = bitcoin_pqc_keygen(
        BITCOIN_PQC_SECP256K1_SCHNORR,
        &keypair,
        zero_secret,
        sizeof(zero_secret)
    );
    expect_true(err == BITCOIN_PQC_ERROR_BAD_KEY,
                "test_rejects_bad_inputs: zero secret rejected");

    expect_true(hex_to_bytes(
                    "0000000000000000000000000000000000000000000000000000000000000003",
                    secret,
                    sizeof(secret)) == 0,
                "test_rejects_bad_inputs: decode secret hex");

    err = bitcoin_pqc_keygen(
        BITCOIN_PQC_SECP256K1_SCHNORR,
        &keypair,
        secret,
        sizeof(secret)
    );
    expect_true(err == BITCOIN_PQC_OK,
                "test_rejects_bad_inputs: valid keygen succeeds");
    if (err != BITCOIN_PQC_OK) {
        return;
    }

    memset(short_message, 0xCD, sizeof(short_message));
    err = bitcoin_pqc_sign(
        BITCOIN_PQC_SECP256K1_SCHNORR,
        keypair.secret_key,
        keypair.secret_key_size,
        short_message,
        sizeof(short_message),
        &signature
    );
    expect_true(err == BITCOIN_PQC_ERROR_BAD_ARG,
                "test_rejects_bad_inputs: 31-byte message rejected");

    memset(message, 0, sizeof(message));
    err = bitcoin_pqc_sign(
        BITCOIN_PQC_SECP256K1_SCHNORR,
        keypair.secret_key,
        keypair.secret_key_size,
        message,
        sizeof(message),
        &signature
    );
    expect_true(err == BITCOIN_PQC_OK,
                "test_rejects_bad_inputs: valid sign succeeds");
    if (err != BITCOIN_PQC_OK) {
        bitcoin_pqc_keypair_free(&keypair);
        return;
    }

    memset(keypair.secret_key, 0, keypair.secret_key_size);
    err = bitcoin_pqc_sign(
        BITCOIN_PQC_SECP256K1_SCHNORR,
        keypair.secret_key,
        keypair.secret_key_size,
        message,
        sizeof(message),
        &signature
    );
    expect_true(err == BITCOIN_PQC_ERROR_BAD_KEY,
                "test_rejects_bad_inputs: invalid secret key maps to BAD_KEY");

    memset(keypair.public_key, 0, keypair.public_key_size);
    err = bitcoin_pqc_verify(
        BITCOIN_PQC_SECP256K1_SCHNORR,
        keypair.public_key,
        keypair.public_key_size,
        message,
        sizeof(message),
        signature.signature,
        signature.signature_size
    );
    expect_true(err == BITCOIN_PQC_ERROR_BAD_KEY,
                "test_rejects_bad_inputs: invalid pubkey maps to BAD_KEY");

    bitcoin_pqc_signature_free(&signature);
    bitcoin_pqc_keypair_free(&keypair);
}

int main(void) {
    test_bip340_row0_e2e();
    test_rejects_bad_inputs();
    test_schnorr_sign_rejects_message_len_0();
    test_schnorr_sign_rejects_message_len_31();
    test_schnorr_sign_rejects_message_len_33();
    test_schnorr_sign_rejects_message_len_64();
    test_schnorr_verify_rejects_message_len_0();
    test_schnorr_verify_rejects_message_len_31();
    test_schnorr_verify_rejects_message_len_33();
    test_schnorr_verify_rejects_message_len_64();
    test_schnorr_sign_rejects_null_message_len_0();
    test_schnorr_sign_rejects_null_message_len_32();
    test_schnorr_verify_rejects_null_message_len_0();
    test_schnorr_verify_rejects_null_message_len_32();
    test_direct_schnorr_sign_rejects_message_len_0();
    test_direct_schnorr_sign_rejects_message_len_31();
    test_direct_schnorr_sign_rejects_message_len_33();
    test_direct_schnorr_sign_rejects_message_len_64();
    test_direct_schnorr_verify_rejects_message_len_0();
    test_direct_schnorr_verify_rejects_message_len_31();
    test_direct_schnorr_verify_rejects_message_len_33();
    test_direct_schnorr_verify_rejects_message_len_64();
    test_schnorr_prefix_collision_does_not_verify();

    if (failures != 0) {
        fprintf(stderr, "%d test(s) failed\n", failures);
        return 1;
    }

    puts("secp256k1_schnorr_e2e: all tests passed");
    return 0;
}