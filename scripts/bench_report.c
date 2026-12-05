/*
 * scripts/bench_report.c
 *
 * Benchmarks key generation, signing, and verification for all algorithms
 * exposed by libbitcoinpqc and prints a Markdown summary table relative to
 * secp256k1 (BIP 340 Schnorr).
 */

#define _POSIX_C_SOURCE 200809L

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "libbitcoinpqc/bitcoinpqc.h"

typedef struct {
    const char *name;
    bitcoin_pqc_algorithm_t alg;
    int keygen_iters;
    int sign_iters;
    int verify_iters;
} bench_cfg_t;

typedef struct {
    double keygen_us;
    double sign_us;
    double verify_us;
} bench_res_t;

static double now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e6 + (double)ts.tv_nsec * 1e-3;
}

static void fill_deterministic(uint8_t *buf, size_t len, uint32_t seed) {
    uint32_t x = seed ? seed : 0x6d2b79f5u;
    for (size_t i = 0; i < len; i++) {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        buf[i] = (uint8_t)(x & 0xffu);
    }
}

static int run_bench(const bench_cfg_t *cfg, bench_res_t *out) {
    uint8_t entropy[128];
    uint8_t msg[32];
    fill_deterministic(entropy, sizeof(entropy), 0x12345678u + (uint32_t)cfg->alg);
    fill_deterministic(msg, sizeof(msg), 0x9abcdef0u);

    /* Warmup + KeyGen benchmark */
    bitcoin_pqc_keypair_t kp;
    if (bitcoin_pqc_keygen(cfg->alg, &kp, entropy, sizeof(entropy)) != BITCOIN_PQC_OK) {
        fprintf(stderr, "keygen warmup failed for %s\n", cfg->name);
        return -1;
    }
    bitcoin_pqc_keypair_free(&kp);

    double t0 = now_us();
    for (int i = 0; i < cfg->keygen_iters; i++) {
        entropy[0] = (uint8_t)(i & 0xff);
        entropy[1] = (uint8_t)((i >> 8) & 0xff);
        if (bitcoin_pqc_keygen(cfg->alg, &kp, entropy, sizeof(entropy)) != BITCOIN_PQC_OK) {
            fprintf(stderr, "keygen failed for %s at iter %d\n", cfg->name, i);
            return -1;
        }
        if (i + 1 < cfg->keygen_iters) {
            bitcoin_pqc_keypair_free(&kp);
        }
    }
    double t1 = now_us();
    out->keygen_us = (t1 - t0) / (double)cfg->keygen_iters;

    /* Warmup + Sign benchmark */
    bitcoin_pqc_signature_t sig;
    if (bitcoin_pqc_sign(cfg->alg, (const uint8_t *)kp.secret_key, kp.secret_key_size,
                         msg, sizeof(msg), &sig) != BITCOIN_PQC_OK) {
        fprintf(stderr, "sign warmup failed for %s\n", cfg->name);
        bitcoin_pqc_keypair_free(&kp);
        return -1;
    }
    bitcoin_pqc_signature_free(&sig);

    t0 = now_us();
    for (int i = 0; i < cfg->sign_iters; i++) {
        if (bitcoin_pqc_sign(cfg->alg, (const uint8_t *)kp.secret_key, kp.secret_key_size,
                             msg, sizeof(msg), &sig) != BITCOIN_PQC_OK) {
            fprintf(stderr, "sign failed for %s at iter %d\n", cfg->name, i);
            bitcoin_pqc_keypair_free(&kp);
            return -1;
        }
        if (i + 1 < cfg->sign_iters) {
            bitcoin_pqc_signature_free(&sig);
        }
    }
    t1 = now_us();
    out->sign_us = (t1 - t0) / (double)cfg->sign_iters;

    /* Warmup + Verify benchmark */
    if (bitcoin_pqc_verify(cfg->alg, (const uint8_t *)kp.public_key, kp.public_key_size,
                           msg, sizeof(msg), sig.signature, sig.signature_size) != BITCOIN_PQC_OK) {
        fprintf(stderr, "verify warmup failed for %s\n", cfg->name);
        bitcoin_pqc_signature_free(&sig);
        bitcoin_pqc_keypair_free(&kp);
        return -1;
    }

    t0 = now_us();
    for (int i = 0; i < cfg->verify_iters; i++) {
        if (bitcoin_pqc_verify(cfg->alg, (const uint8_t *)kp.public_key, kp.public_key_size,
                               msg, sizeof(msg), sig.signature, sig.signature_size) != BITCOIN_PQC_OK) {
            fprintf(stderr, "verify failed for %s at iter %d\n", cfg->name, i);
            bitcoin_pqc_signature_free(&sig);
            bitcoin_pqc_keypair_free(&kp);
            return -1;
        }
    }
    t1 = now_us();
    out->verify_us = (t1 - t0) / (double)cfg->verify_iters;

    bitcoin_pqc_signature_free(&sig);
    bitcoin_pqc_keypair_free(&kp);
    return 0;
}

int main(void) {
    const bench_cfg_t cfgs[3] = {
        {"secp256k1",         BITCOIN_PQC_SECP256K1_SCHNORR, 500, 500, 500},
        {"ML-DSA-44",         BITCOIN_PQC_ML_DSA_44,         200, 200, 200},
        {"SLH-DSA-SHA2-128s", BITCOIN_PQC_SLH_DSA_SHA2_128S,  10,   3,  20},
    };
    bench_res_t res[3];

    for (int i = 0; i < 3; i++) {
        if (run_bench(&cfgs[i], &res[i]) != 0) {
            return EXIT_FAILURE;
        }
    }

    printf("## Performance Comparison\n\n");
    printf("Relative to secp256k1 (lower is better); mean latency in microseconds.\n\n");
    printf("| Algorithm | Key Generation | Signing | Verification |\n");
    printf("|-----------|----------------|---------|--------------|\n");
    for (int i = 0; i < 3; i++) {
        double kg_rel = res[i].keygen_us / res[0].keygen_us;
        double sg_rel = res[i].sign_us / res[0].sign_us;
        double vf_rel = res[i].verify_us / res[0].verify_us;
        printf("| %s | %.2fx (%.1f us) | %.2fx (%.1f us) | %.2fx (%.1f us) |\n",
               cfgs[i].name,
               kg_rel, res[i].keygen_us,
               sg_rel, res[i].sign_us,
               vf_rel, res[i].verify_us);
    }

    return EXIT_SUCCESS;
}
