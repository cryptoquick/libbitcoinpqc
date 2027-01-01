#ifdef _WIN32
#include <windows.h>
#else
#include <pthread.h>
#endif
#include <string.h>

#include <secp256k1.h>
#include <secp256k1_schnorrsig.h>
#include <secp256k1_extrakeys.h>

#include "secp256k1_schnorr.h"
#include "secure_zero.h"

#define SECP256K1_SECRET_KEY_SIZE 32
#define SECP256K1_PUBLIC_KEY_SIZE 32
#define SECP256K1_SIGNATURE_SIZE 64

static secp256k1_context *secp256k1_ctx = NULL;
#ifdef _WIN32
static INIT_ONCE secp256k1_ctx_once = INIT_ONCE_STATIC_INIT;
#else
static pthread_once_t secp256k1_ctx_once = PTHREAD_ONCE_INIT;
#endif

static void secp256k1_ctx_init(void) {
    secp256k1_ctx = secp256k1_context_create(
        SECP256K1_CONTEXT_SIGN | SECP256K1_CONTEXT_VERIFY
    );
}

#ifdef _WIN32
static BOOL CALLBACK secp256k1_ctx_init_once(
    PINIT_ONCE InitOnce,
    PVOID Parameter,
    PVOID *Context
) {
    (void)InitOnce;
    (void)Parameter;
    (void)Context;
    secp256k1_ctx_init();
    return TRUE;
}
#endif

static int secp256k1_ctx_ensure(void) {
#ifdef _WIN32
    if (!InitOnceExecuteOnce(&secp256k1_ctx_once, secp256k1_ctx_init_once, NULL, NULL)) {
        return SECP256K1_SCHNORR_ERR_ARG;
    }
#else
    if (pthread_once(&secp256k1_ctx_once, secp256k1_ctx_init) != 0) {
        return SECP256K1_SCHNORR_ERR_ARG;
    }
#endif

    if (secp256k1_ctx == NULL) {
        return SECP256K1_SCHNORR_ERR_ARG;
    }

    return SECP256K1_SCHNORR_OK;
}

int secp256k1_schnorr_keygen(
    uint8_t *pk,
    uint8_t *sk,
    const uint8_t *seed,
    size_t seed_size
) {
    secp256k1_keypair keypair;
    secp256k1_xonly_pubkey xonly_pk;

    if (!pk || !sk || !seed || seed_size < SECP256K1_SECRET_KEY_SIZE) {
        return SECP256K1_SCHNORR_ERR_ARG;
    }

    if (secp256k1_ctx_ensure() != SECP256K1_SCHNORR_OK) {
        return SECP256K1_SCHNORR_ERR_ARG;
    }

    memcpy(sk, seed, SECP256K1_SECRET_KEY_SIZE);

    if (!secp256k1_ec_seckey_verify(secp256k1_ctx, sk)) {
        bitcoin_pqc_secure_zero(sk, SECP256K1_SECRET_KEY_SIZE);
        return SECP256K1_SCHNORR_ERR_KEY;
    }

    if (!secp256k1_keypair_create(secp256k1_ctx, &keypair, sk)) {
        bitcoin_pqc_secure_zero(sk, SECP256K1_SECRET_KEY_SIZE);
        return SECP256K1_SCHNORR_ERR_KEY;
    }

    if (!secp256k1_keypair_xonly_pub(
            secp256k1_ctx,
            &xonly_pk,
            NULL,
            &keypair)) {
        bitcoin_pqc_secure_zero(&keypair, sizeof(keypair));
        bitcoin_pqc_secure_zero(sk, SECP256K1_SECRET_KEY_SIZE);
        return SECP256K1_SCHNORR_ERR_KEY;
    }

    bitcoin_pqc_secure_zero(&keypair, sizeof(keypair));

    if (!secp256k1_xonly_pubkey_serialize(secp256k1_ctx, pk, &xonly_pk)) {
        bitcoin_pqc_secure_zero(sk, SECP256K1_SECRET_KEY_SIZE);
        return SECP256K1_SCHNORR_ERR_KEY;
    }

    return SECP256K1_SCHNORR_OK;
}

int secp256k1_schnorr_sign(
    uint8_t *sig,
    size_t *sig_len,
    const uint8_t *sk,
    const uint8_t *msg,
    size_t msg_size
) {
    secp256k1_keypair keypair;
    uint8_t msg32[SECP256K1_SCHNORR_MESSAGE_SIZE];

    if (!sig || !sig_len || !sk || !msg || msg_size != SECP256K1_SCHNORR_MESSAGE_SIZE) {
        return SECP256K1_SCHNORR_ERR_ARG;
    }

    if (secp256k1_ctx_ensure() != SECP256K1_SCHNORR_OK) {
        return SECP256K1_SCHNORR_ERR_ARG;
    }

    memcpy(msg32, msg, SECP256K1_SCHNORR_MESSAGE_SIZE);

    if (!secp256k1_ec_seckey_verify(secp256k1_ctx, sk)) {
        return SECP256K1_SCHNORR_ERR_KEY;
    }

    if (!secp256k1_keypair_create(secp256k1_ctx, &keypair, sk)) {
        bitcoin_pqc_secure_zero(&keypair, sizeof(keypair));
        return SECP256K1_SCHNORR_ERR_KEY;
    }

    if (!secp256k1_schnorrsig_sign32(secp256k1_ctx, sig, msg32, &keypair, NULL)) {
        bitcoin_pqc_secure_zero(&keypair, sizeof(keypair));
        return SECP256K1_SCHNORR_ERR_SIG;
    }

    bitcoin_pqc_secure_zero(&keypair, sizeof(keypair));
    *sig_len = SECP256K1_SIGNATURE_SIZE;
    return SECP256K1_SCHNORR_OK;
}

int secp256k1_schnorr_verify(
    const uint8_t *sig,
    size_t sig_len,
    const uint8_t *msg,
    size_t msg_size,
    const uint8_t *pk
) {
    secp256k1_xonly_pubkey xonly_pk;

    if (!sig || !msg || !pk) {
        return SECP256K1_SCHNORR_ERR_ARG;
    }

    if (sig_len != SECP256K1_SIGNATURE_SIZE ||
        msg_size != SECP256K1_SCHNORR_MESSAGE_SIZE) {
        return SECP256K1_SCHNORR_ERR_ARG;
    }

    if (secp256k1_ctx_ensure() != SECP256K1_SCHNORR_OK) {
        return SECP256K1_SCHNORR_ERR_ARG;
    }

    if (!secp256k1_xonly_pubkey_parse(secp256k1_ctx, &xonly_pk, pk)) {
        return SECP256K1_SCHNORR_ERR_KEY;
    }

    if (secp256k1_schnorrsig_verify(
            secp256k1_ctx,
            sig,
            msg,
            SECP256K1_SCHNORR_MESSAGE_SIZE,
            &xonly_pk)) {
        return SECP256K1_SCHNORR_OK;
    }

    return SECP256K1_SCHNORR_ERR_SIG;
}