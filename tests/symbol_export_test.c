/*
 * Assert the shared library DSO exports only the documented C ABI and that
 * neither the DSO nor the static archive defines unprefixed crypto_sign_*.
 *
 * Runs GNU nm on the built libraries. Linux-only.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef BITCOINPQC_SHARED_LIB
#error "BITCOINPQC_SHARED_LIB must be defined to the libbitcoinpqc.so path"
#endif
#ifndef BITCOINPQC_STATIC_LIB
#error "BITCOINPQC_STATIC_LIB must be defined to the libbitcoinpqc.a path"
#endif
#ifndef BITCOINPQC_NM
#error "BITCOINPQC_NM must be defined to the nm executable"
#endif

static const char *const k_allowed[] = {
    "bitcoin_pqc_public_key_size",
    "bitcoin_pqc_secret_key_size",
    "bitcoin_pqc_signature_size",
    "bitcoin_pqc_keygen",
    "bitcoin_pqc_keypair_free",
    "bitcoin_pqc_sign",
    "bitcoin_pqc_signature_free",
    "bitcoin_pqc_verify",
    "ml_dsa_44_keygen",
    "ml_dsa_44_sign",
    "ml_dsa_44_verify",
    "ml_dsa_derandomize",
    "slh_dsa_sha2_128s_keygen",
    "slh_dsa_sha2_128s_sign",
    "slh_dsa_sha2_128s_verify",
    "slh_dsa_derandomize",
};

#define N_ALLOWED ((int)(sizeof(k_allowed) / sizeof(k_allowed[0])))

static int failures;

static int is_linker_bookkeeping(const char *name) {
    static const char *const bookkeeping[] = {
        "_init",
        "_fini",
        "_edata",
        "_end",
        "__bss_start",
        "__bss_start__",
        "__bss_end__",
        "__end__",
        "__TMC_END__",
        "_GLOBAL_OFFSET_TABLE_",
        "__abi_tag",
    };
    size_t i;
    for (i = 0; i < sizeof(bookkeeping) / sizeof(bookkeeping[0]); i++) {
        if (strcmp(name, bookkeeping[i]) == 0) {
            return 1;
        }
    }
    return 0;
}

static int is_allowed(const char *name) {
    int i;
    for (i = 0; i < N_ALLOWED; i++) {
        if (strcmp(name, k_allowed[i]) == 0) {
            return 1;
        }
    }
    return 0;
}

static int is_unprefixed_crypto_sign(const char *name) {
    const char *n = name;
    if (n[0] == '_') {
        n++;
    }
    return strncmp(n, "crypto_sign", 11) == 0;
}

static int is_function_type(char type) {
    return type == 'T' || type == 't' || type == 'W' || type == 'w';
}

static int is_defined_type(char type) {
    return is_function_type(type) || type == 'D' || type == 'd' ||
           type == 'B' || type == 'b' || type == 'R' || type == 'r' ||
           type == 'A';
}

/* Strip an optional leading underscore and any @VERSION / @@VERSION suffix. */
static void normalize_name(char *name) {
    char *at;
    if (name[0] == '_') {
        memmove(name, name + 1, strlen(name));
    }
    at = strchr(name, '@');
    if (at != NULL) {
        *at = '\0';
    }
}

static FILE *open_nm(const char *args, const char *path) {
    char cmd[4096];
    FILE *fp;
    int n = snprintf(cmd, sizeof(cmd), "%s %s %s", BITCOINPQC_NM, args, path);
    if (n < 0 || (size_t)n >= sizeof(cmd)) {
        fprintf(stderr, "FAIL: nm command too long\n");
        return NULL;
    }
    fp = popen(cmd, "r");
    if (fp == NULL) {
        fprintf(stderr, "FAIL: popen nm failed: %s\n", cmd);
    }
    return fp;
}

static int scan_crypto_sign_defined(const char *label, const char *nm_args,
                                    const char *path) {
    char line[1024];
    FILE *fp = open_nm(nm_args, path);
    int hits = 0;
    if (fp == NULL) {
        failures++;
        return -1;
    }
    while (fgets(line, sizeof(line), fp) != NULL) {
        unsigned long addr;
        char type;
        char name[512];
        if (sscanf(line, "%lx %c %511s", &addr, &type, name) != 3) {
            continue;
        }
        if (!is_defined_type(type)) {
            continue;
        }
        normalize_name(name);
        if (is_unprefixed_crypto_sign(name)) {
            fprintf(stderr, "FAIL: %s defines unprefixed %c %s\n", label, type,
                    name);
            hits++;
            failures++;
        }
    }
    if (pclose(fp) != 0) {
        fprintf(stderr, "FAIL: nm exited non-zero on %s\n", path);
        failures++;
        return -1;
    }
    return hits;
}

static int scan_dso_allowlist(const char *path) {
    char line[1024];
    FILE *fp;
    int seen[N_ALLOWED];
    int i;
    memset(seen, 0, sizeof(seen));
    fp = open_nm("-D --defined-only", path);
    if (fp == NULL) {
        failures++;
        return -1;
    }
    while (fgets(line, sizeof(line), fp) != NULL) {
        unsigned long addr;
        char type;
        char name[512];
        if (sscanf(line, "%lx %c %511s", &addr, &type, name) != 3) {
            continue;
        }
        if (!is_function_type(type)) {
            continue;
        }
        normalize_name(name);
        if (is_linker_bookkeeping(name)) {
            continue;
        }
        if (!is_allowed(name)) {
            fprintf(stderr, "FAIL: extra DSO function %c %s\n", type, name);
            failures++;
            continue;
        }
        for (i = 0; i < N_ALLOWED; i++) {
            if (strcmp(name, k_allowed[i]) == 0) {
                seen[i] = 1;
                break;
            }
        }
    }
    if (pclose(fp) != 0) {
        fprintf(stderr, "FAIL: nm -D exited non-zero on %s\n", path);
        failures++;
        return -1;
    }
    for (i = 0; i < N_ALLOWED; i++) {
        if (!seen[i]) {
            fprintf(stderr, "FAIL: missing DSO export %s\n", k_allowed[i]);
            failures++;
        }
    }
    return 0;
}

int main(void) {
    const char *so_path = BITCOINPQC_SHARED_LIB;
    const char *a_path = BITCOINPQC_STATIC_LIB;

    printf("symbol_exports: shared %s\n", so_path);
    printf("symbol_exports: static %s\n", a_path);

    scan_crypto_sign_defined("libbitcoinpqc.so", "-D --defined-only", so_path);
    scan_dso_allowlist(so_path);
    scan_crypto_sign_defined("libbitcoinpqc.a", "--defined-only", a_path);

    if (failures != 0) {
        fprintf(stderr, "symbol_exports: %d failure(s)\n", failures);
        return 1;
    }
    puts("symbol_exports: ok");
    return 0;
}
