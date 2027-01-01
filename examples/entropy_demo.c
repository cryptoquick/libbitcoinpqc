/*
 * entropy_demo.c - Demonstrates user-provided entropy with libbitcoinpqc.
 *
 * Reads exactly 256 bytes of entropy from stdin, then uses two independent
 * 128-byte slices: ML-DSA-44 from entropy[0..127] and SLH-DSA-SHA2-128s
 * from entropy[128..255]. Never reuse one entropy buffer across keys or
 * algorithms.
 *
 * Usage:
 *   dd if=/dev/urandom bs=256 count=1 2>/dev/null | ./entropy_demo
 *   entropy=$(mktemp) && chmod 600 "$entropy" && \
 *     dd if=/dev/urandom of="$entropy" bs=256 count=1 status=none && \
 *     ./entropy_demo < "$entropy" && rm -f "$entropy"
 */

#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <libbitcoinpqc/bitcoinpqc.h>

#define ENTROPY_SIZE 256
#define KEYGEN_ENTROPY 128

int main(void) {
    uint8_t entropy[ENTROPY_SIZE];
    size_t total = 0;
    bitcoin_pqc_keypair_t keypair;
    bitcoin_pqc_keypair_t slh_keypair;
    bitcoin_pqc_signature_t sig;
    bitcoin_pqc_signature_t slh_sig;
    bitcoin_pqc_error_t err;
    const char *msg_text = "Hello, post-quantum world!";
    const uint8_t *message;
    size_t message_len;
    const uint8_t *pk;
    const uint8_t *slh_pk;
    int i;
    int rc = 1;

    memset(&keypair, 0, sizeof(keypair));
    memset(&slh_keypair, 0, sizeof(slh_keypair));
    memset(&sig, 0, sizeof(sig));
    memset(&slh_sig, 0, sizeof(slh_sig));
    memset(entropy, 0, sizeof(entropy));

    while (total < ENTROPY_SIZE) {
        size_t n = fread(entropy + total, 1, ENTROPY_SIZE - total, stdin);
        if (n == 0) {
            fprintf(stderr,
                "Error: need %d bytes of entropy on stdin, got %zu\n",
                ENTROPY_SIZE, total);
            goto done;
        }
        total += n;
    }

    err = bitcoin_pqc_keygen(
        BITCOIN_PQC_ML_DSA_44, &keypair, entropy, KEYGEN_ENTROPY
    );
    if (err != BITCOIN_PQC_OK) {
        fprintf(stderr, "Key generation failed: %d\n", err);
        goto done;
    }

    printf("ML-DSA-44 key pair generated successfully.\n");
    printf("  Public key size: %zu bytes\n", keypair.public_key_size);
    printf("  Secret key size: %zu bytes\n", keypair.secret_key_size);

    pk = (const uint8_t *)keypair.public_key;
    printf("  Public key (first 16 bytes): ");
    for (i = 0; i < 16; i++) {
        printf("%02x", pk[i]);
    }
    printf("...\n\n");

    message = (const uint8_t *)msg_text;
    message_len = strlen(msg_text);

    err = bitcoin_pqc_sign(
        BITCOIN_PQC_ML_DSA_44,
        keypair.secret_key, keypair.secret_key_size,
        message, message_len,
        &sig
    );
    if (err != BITCOIN_PQC_OK) {
        fprintf(stderr, "Signing failed: %d\n", err);
        goto done;
    }

    printf("Signature size: %zu bytes\n", sig.signature_size);

    err = bitcoin_pqc_verify(
        BITCOIN_PQC_ML_DSA_44,
        keypair.public_key, keypair.public_key_size,
        message, message_len,
        sig.signature, sig.signature_size
    );

    printf("Verification: %s\n\n", err == BITCOIN_PQC_OK ? "PASS" : "FAIL");
    if (err != BITCOIN_PQC_OK) {
        goto done;
    }

    err = bitcoin_pqc_keygen(
        BITCOIN_PQC_SLH_DSA_SHA2_128S, &slh_keypair, entropy + KEYGEN_ENTROPY,
        KEYGEN_ENTROPY
    );
    if (err != BITCOIN_PQC_OK) {
        fprintf(stderr, "SLH-DSA key generation failed: %d\n", err);
        goto done;
    }

    printf("SLH-DSA-SHA2-128s key pair generated successfully.\n");
    printf("  Public key size: %zu bytes\n", slh_keypair.public_key_size);
    printf("  Secret key size: %zu bytes\n", slh_keypair.secret_key_size);

    slh_pk = (const uint8_t *)slh_keypair.public_key;
    printf("  Public key (first 16 bytes): ");
    for (i = 0; i < 16; i++) {
        printf("%02x", slh_pk[i]);
    }
    printf("...\n\n");

    err = bitcoin_pqc_sign(
        BITCOIN_PQC_SLH_DSA_SHA2_128S,
        slh_keypair.secret_key, slh_keypair.secret_key_size,
        message, message_len,
        &slh_sig
    );
    if (err != BITCOIN_PQC_OK) {
        fprintf(stderr, "SLH-DSA signing failed: %d\n", err);
        goto done;
    }

    printf("Signature size: %zu bytes\n", slh_sig.signature_size);

    err = bitcoin_pqc_verify(
        BITCOIN_PQC_SLH_DSA_SHA2_128S,
        slh_keypair.public_key, slh_keypair.public_key_size,
        message, message_len,
        slh_sig.signature, slh_sig.signature_size
    );

    printf("Verification: %s\n", err == BITCOIN_PQC_OK ? "PASS" : "FAIL");
    if (err == BITCOIN_PQC_OK) {
        rc = 0;
    }

done:
    bitcoin_pqc_signature_free(&sig);
    bitcoin_pqc_signature_free(&slh_sig);
    bitcoin_pqc_keypair_free(&keypair);
    bitcoin_pqc_keypair_free(&slh_keypair);
    bitcoin_pqc_secure_zero(entropy, sizeof(entropy));
    return rc;
}
