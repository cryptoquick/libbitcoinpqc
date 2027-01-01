/*
 * ABI surface: nm of libbitcoinpqc.so / .dylib must match
 * cmake/libbitcoinpqc.exported_symbols (16 C ABI names). ELF extras are
 * function types only; Mach-O extras include defined data. Unprefixed
 * crypto_sign_* must not appear as defined symbols in the shared object or
 * static archive.
 */

#include "symbol_export_nm.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef BITCOINPQC_SHARED_LIB
#error "BITCOINPQC_SHARED_LIB must be defined"
#endif
#ifndef BITCOINPQC_STATIC_LIB
#error "BITCOINPQC_STATIC_LIB must be defined"
#endif
#ifndef BITCOINPQC_NM
#error "BITCOINPQC_NM must be defined"
#endif
#ifndef BITCOINPQC_NM_FORMAT
#error "BITCOINPQC_NM_FORMAT must be defined"
#endif
#ifndef BITCOINPQC_NM_DSO_ARGS
#if BITCOINPQC_NM_FORMAT == 1
#define BITCOINPQC_NM_DSO_ARGS "-gU"
#else
#define BITCOINPQC_NM_DSO_ARGS "-D --defined-only"
#endif
#endif
#ifndef BITCOINPQC_NM_ARCHIVE_ARGS
#if BITCOINPQC_NM_FORMAT == 1
#define BITCOINPQC_NM_ARCHIVE_ARGS "-U"
#else
#define BITCOINPQC_NM_ARCHIVE_ARGS "--defined-only"
#endif
#endif

static int failures;

static FILE *open_nm(const char *args, const char *path) {
    char cmd[4096];
    FILE *fp;
    int n = snprintf(cmd, sizeof(cmd), "%s %s %s", BITCOINPQC_NM, args, path);
    if (n < 0 || (size_t)n >= sizeof(cmd)) {
        fprintf(stderr, "FAIL: nm command too long\n");
        failures++;
        return NULL;
    }
    fp = popen(cmd, "r");
    if (fp == NULL) {
        fprintf(stderr, "FAIL: popen nm failed: %s\n", cmd);
        failures++;
    }
    return fp;
}

static bitcoinpqc_nm_symbol *collect_symbols(FILE *fp, size_t *n_out) {
    char line[1024];
    size_t cap = 256;
    size_t n = 0;
    bitcoinpqc_nm_symbol *syms;
    enum bitcoinpqc_nm_format format =
        (enum bitcoinpqc_nm_format)BITCOINPQC_NM_FORMAT;

    *n_out = 0;
    if (fp == NULL) {
        return NULL;
    }
    syms = malloc(cap * sizeof(*syms));
    if (syms == NULL) {
        fprintf(stderr, "FAIL: malloc nm symbols\n");
        failures++;
        return NULL;
    }
    while (fgets(line, sizeof(line), fp) != NULL) {
        if (n == cap) {
            bitcoinpqc_nm_symbol *grown;
            cap *= 2;
            grown = realloc(syms, cap * sizeof(*syms));
            if (grown == NULL) {
                fprintf(stderr, "FAIL: realloc nm symbols\n");
                failures++;
                free(syms);
                *n_out = 0;
                return NULL;
            }
            syms = grown;
        }
        if (bitcoinpqc_nm_parse_line(line, format, &syms[n]) == 1) {
            n++;
        }
    }
    *n_out = n;
    return syms;
}

static void report_crypto_sign(const char *label, const bitcoinpqc_nm_symbol *syms,
                               size_t n) {
    size_t i;
    if (syms == NULL) {
        return;
    }
    for (i = 0; i < n; i++) {
        if (!bitcoinpqc_nm_is_macho_defined_type(syms[i].type) &&
            !bitcoinpqc_nm_is_elf_defined_type(syms[i].type)) {
            continue;
        }
        if (bitcoinpqc_nm_is_unprefixed_crypto_sign(syms[i].abi_name)) {
            fprintf(stderr, "FAIL: %s defines unprefixed %c %s\n", label,
                    syms[i].type, syms[i].abi_name);
            failures++;
        }
    }
}

int main(void) {
    const char *so_path = BITCOINPQC_SHARED_LIB;
    const char *a_path = BITCOINPQC_STATIC_LIB;
    FILE *fp;
    bitcoinpqc_nm_symbol *dso = NULL;
    bitcoinpqc_nm_symbol *ar = NULL;
    size_t ndso = 0;
    size_t nar = 0;
    enum bitcoinpqc_nm_format format =
        (enum bitcoinpqc_nm_format)BITCOINPQC_NM_FORMAT;
    int rc;

    printf("symbol_exports: shared %s\n", so_path);
    printf("symbol_exports: static %s\n", a_path);

    fp = open_nm(BITCOINPQC_NM_DSO_ARGS, so_path);
    if (fp != NULL) {
        dso = collect_symbols(fp, &ndso);
        rc = pclose(fp);
        if (rc != 0) {
            fprintf(stderr, "FAIL: nm exited non-zero on %s\n", so_path);
            failures++;
        }
    }
    report_crypto_sign("libbitcoinpqc.so", dso, ndso);
    failures += bitcoinpqc_nm_check_dso_allowlist(dso, ndso, format);

    fp = open_nm(BITCOINPQC_NM_ARCHIVE_ARGS, a_path);
    if (fp != NULL) {
        ar = collect_symbols(fp, &nar);
        rc = pclose(fp);
        if (rc != 0) {
            fprintf(stderr, "FAIL: nm exited non-zero on %s\n", a_path);
            failures++;
        }
    }
    failures += bitcoinpqc_nm_check_archive_crypto_sign_leaks(ar, nar);

    free(dso);
    free(ar);

    if (failures != 0) {
        fprintf(stderr, "symbol_exports: %d failure(s)\n", failures);
        return 1;
    }
    puts("symbol_exports: ok");
    return 0;
}
