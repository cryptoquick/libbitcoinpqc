/*
 * Shared nm line parser for ELF (Linux) and Mach-O (Darwin) symbol_exports.
 *
 * ELF extras are function types only, with the linker bookkeeping skip and
 * normalize_name from the former tests/symbol_export_test.c. Mach-O extras
 * include defined data (S/D/B/R/A); ABI raw_name is '_' plus the C name.
 */

#include "symbol_export_nm.h"

#include <stdio.h>
#include <string.h>

const char *const bitcoinpqc_nm_public_abi[BITCOINPQC_NM_PUBLIC_COUNT] = {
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

int bitcoinpqc_nm_is_elf_function_type(char type) {
    return type == 'T' || type == 't' || type == 'W' || type == 'w';
}

int bitcoinpqc_nm_is_elf_defined_type(char type) {
    return bitcoinpqc_nm_is_elf_function_type(type) || type == 'D' ||
           type == 'd' || type == 'B' || type == 'b' || type == 'R' ||
           type == 'r' || type == 'A';
}

int bitcoinpqc_nm_is_macho_defined_type(char type) {
    if (type == 'U' || type == 'u') {
        return 0;
    }
    return bitcoinpqc_nm_is_elf_defined_type(type) || type == 'S' ||
           type == 's';
}

int bitcoinpqc_nm_is_unprefixed_crypto_sign(const char *name) {
    const char *n;
    if (name == NULL || name[0] == '\0') {
        return 0;
    }
    n = name;
    if (n[0] == '_') {
        n++;
    }
    return strncmp(n, "crypto_sign", 11) == 0;
}

int bitcoinpqc_nm_is_elf_bookkeeping_symbol(const char *abi_name) {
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
    if (abi_name == NULL) {
        return 0;
    }
    for (i = 0; i < sizeof(bookkeeping) / sizeof(bookkeeping[0]); i++) {
        if (strcmp(abi_name, bookkeeping[i]) == 0) {
            return 1;
        }
    }
    return 0;
}

int bitcoinpqc_nm_is_archive_member_header(const char *line) {
    size_t n;
    if (line == NULL) {
        return 0;
    }
    while (*line == ' ' || *line == '\t') {
        line++;
    }
    n = strlen(line);
    while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r' ||
                     line[n - 1] == ' ' || line[n - 1] == '\t')) {
        n--;
    }
    if (n == 0) {
        return 0;
    }
    return line[n - 1] == ':';
}

/* Strip an optional leading underscore and any @VERSION / @@VERSION suffix. */
static void elf_normalize_name(char *name) {
    char *at;
    if (name[0] == '_') {
        memmove(name, name + 1, strlen(name));
    }
    at = strchr(name, '@');
    if (at != NULL) {
        *at = '\0';
    }
}

/* Strip exactly one leading '_' only when raw_name has a single leading '_'. */
static void macho_to_abi_name(char *name) {
    if (name[0] == '_' && name[1] != '\0' && name[1] != '_') {
        memmove(name, name + 1, strlen(name));
    }
}

static void copy_name(char *dst, const char *src) {
    size_t i;
    for (i = 0; i + 1 < (size_t)BITCOINPQC_NM_MAX_NAME && src[i] != '\0'; i++) {
        dst[i] = src[i];
    }
    dst[i] = '\0';
}

static int is_allowed_abi(const char *name) {
    int i;
    for (i = 0; i < BITCOINPQC_NM_PUBLIC_COUNT; i++) {
        if (strcmp(name, bitcoinpqc_nm_public_abi[i]) == 0) {
            return 1;
        }
    }
    return 0;
}

static int macho_raw_is_public(const char *raw, int *index_out) {
    int i;
    if (raw == NULL || raw[0] != '_' || raw[1] == '\0' || raw[1] == '_') {
        return 0;
    }
    for (i = 0; i < BITCOINPQC_NM_PUBLIC_COUNT; i++) {
        if (strcmp(raw + 1, bitcoinpqc_nm_public_abi[i]) == 0) {
            if (index_out != NULL) {
                *index_out = i;
            }
            return 1;
        }
    }
    return 0;
}

int bitcoinpqc_nm_parse_line(const char *line, enum bitcoinpqc_nm_format format,
                             bitcoinpqc_nm_symbol *out) {
    unsigned long addr;
    char type;
    char name[BITCOINPQC_NM_MAX_NAME];

    if (line == NULL || out == NULL) {
        return 0;
    }
    while (*line == ' ' || *line == '\t') {
        line++;
    }
    if (*line == '\0' || *line == '\n' || *line == '\r') {
        return 0;
    }
    if (bitcoinpqc_nm_is_archive_member_header(line)) {
        return 0;
    }
    if (sscanf(line, "%lx %c %511s", &addr, &type, name) != 3) {
        return 0;
    }
    if (format == BITCOINPQC_NM_FORMAT_MACHO) {
        /* Undefined is not an export. Any other global type is parsed so
           the dylib allowlist can reject unknown types instead of skipping. */
        if (type == 'U' || type == 'u') {
            return 0;
        }
    } else if (!bitcoinpqc_nm_is_elf_defined_type(type)) {
        return 0;
    }
    memset(out, 0, sizeof(*out));
    out->type = type;
    copy_name(out->raw_name, name);
    copy_name(out->abi_name, name);
    if (format == BITCOINPQC_NM_FORMAT_MACHO) {
        macho_to_abi_name(out->abi_name);
    } else {
        elf_normalize_name(out->abi_name);
    }
    return 1;
}

static int check_dso_allowlist_elf(const bitcoinpqc_nm_symbol *syms, size_t n) {
    int seen[BITCOINPQC_NM_PUBLIC_COUNT];
    int failures = 0;
    size_t i;
    int j;

    memset(seen, 0, sizeof(seen));
    for (i = 0; i < n; i++) {
        const bitcoinpqc_nm_symbol *s = &syms[i];
        if (!bitcoinpqc_nm_is_elf_function_type(s->type)) {
            continue;
        }
        if (bitcoinpqc_nm_is_elf_bookkeeping_symbol(s->abi_name)) {
            continue;
        }
        if (!is_allowed_abi(s->abi_name)) {
            fprintf(stderr, "FAIL: extra DSO function %c %s\n", s->type,
                    s->abi_name);
            failures++;
            continue;
        }
        for (j = 0; j < BITCOINPQC_NM_PUBLIC_COUNT; j++) {
            if (strcmp(s->abi_name, bitcoinpqc_nm_public_abi[j]) == 0) {
                seen[j] = 1;
                break;
            }
        }
    }
    for (j = 0; j < BITCOINPQC_NM_PUBLIC_COUNT; j++) {
        if (!seen[j]) {
            fprintf(stderr, "FAIL: missing DSO export %s\n",
                    bitcoinpqc_nm_public_abi[j]);
            failures++;
        }
    }
    return failures;
}

static int check_dso_allowlist_macho(const bitcoinpqc_nm_symbol *syms,
                                     size_t n) {
    int seen[BITCOINPQC_NM_PUBLIC_COUNT];
    int failures = 0;
    size_t i;
    int j;
    int idx;

    memset(seen, 0, sizeof(seen));
    for (i = 0; i < n; i++) {
        const bitcoinpqc_nm_symbol *s = &syms[i];
        if (!bitcoinpqc_nm_is_macho_defined_type(s->type)) {
            fprintf(stderr, "FAIL: Mach-O unknown nm type %c %s\n",
                    s->type, s->raw_name);
            failures++;
            continue;
        }
        idx = -1;
        if (!macho_raw_is_public(s->raw_name, &idx)) {
            if (s->raw_name[0] != '_' || s->raw_name[1] == '_') {
                fprintf(stderr,
                        "FAIL: Mach-O export missing single leading underscore "
                        "%c %s\n",
                        s->type, s->raw_name);
                failures++;
            } else {
                fprintf(stderr, "FAIL: extra DSO export %c %s\n", s->type,
                        s->raw_name);
                failures++;
            }
            continue;
        }
        seen[idx] = 1;
    }
    for (j = 0; j < BITCOINPQC_NM_PUBLIC_COUNT; j++) {
        if (!seen[j]) {
            fprintf(stderr, "FAIL: missing DSO export %s\n",
                    bitcoinpqc_nm_public_abi[j]);
            failures++;
        }
    }
    return failures;
}

int bitcoinpqc_nm_check_dso_allowlist(const bitcoinpqc_nm_symbol *syms, size_t n,
                                      enum bitcoinpqc_nm_format format) {
    if (syms == NULL && n != 0) {
        return 1;
    }
    if (format == BITCOINPQC_NM_FORMAT_MACHO) {
        return check_dso_allowlist_macho(syms, n);
    }
    return check_dso_allowlist_elf(syms, n);
}

int bitcoinpqc_nm_check_archive_crypto_sign_leaks(
    const bitcoinpqc_nm_symbol *syms, size_t n) {
    int failures = 0;
    size_t i;

    if (syms == NULL && n != 0) {
        return 1;
    }
    for (i = 0; i < n; i++) {
        const bitcoinpqc_nm_symbol *s = &syms[i];
        if (!bitcoinpqc_nm_is_macho_defined_type(s->type)) {
            continue;
        }
        if (bitcoinpqc_nm_is_unprefixed_crypto_sign(s->abi_name)) {
            fprintf(stderr, "FAIL: archive defines unprefixed %c %s\n", s->type,
                    s->abi_name);
            failures++;
        }
    }
    return failures;
}
