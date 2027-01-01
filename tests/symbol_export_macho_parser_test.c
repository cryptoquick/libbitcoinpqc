/*
 * Named Mach-O parser contracts. Runs on Linux from textual nm fixtures.
 *
 *   symbol_export_macho_parser_valid   --valid
 *   symbol_export_macho_parser_invalid --invalid
 *
 * --invalid exits 0 only after every invalid fixture is rejected.
 */

#include "symbol_export_nm.h"

#include <stdio.h>
#include <string.h>

static int failures;

static void expect_true(int cond, const char *msg) {
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", msg);
        failures++;
    }
}

static void expect_rejected(const char *label, int rejected) {
    if (!rejected) {
        fprintf(stderr, "FAIL: %s was not rejected\n", label);
        failures++;
    }
}

static int parse_lines(const char *const *lines, size_t nlines,
                       bitcoinpqc_nm_symbol *syms, size_t cap, size_t *nout) {
    size_t i;
    *nout = 0;
    for (i = 0; i < nlines; i++) {
        if (*nout >= cap) {
            return -1;
        }
        if (bitcoinpqc_nm_parse_line(lines[i], BITCOINPQC_NM_FORMAT_MACHO,
                                     &syms[*nout]) == 1) {
            (*nout)++;
        }
    }
    return 0;
}

static void fill_valid_t_lines(char (*lines)[640], const char *const **out_ptrs,
                               size_t *nlines) {
    int i;
    static const char *ptrs[BITCOINPQC_NM_PUBLIC_COUNT];
    for (i = 0; i < BITCOINPQC_NM_PUBLIC_COUNT; i++) {
        snprintf(lines[i], 640, "%016lx T _%s", (unsigned long)i * 16ul,
                 bitcoinpqc_nm_public_abi[i]);
        ptrs[i] = lines[i];
    }
    *out_ptrs = ptrs;
    *nlines = (size_t)BITCOINPQC_NM_PUBLIC_COUNT;
}

static void run_valid(void) {
    char linebuf[BITCOINPQC_NM_PUBLIC_COUNT][640];
    const char *const *lines;
    size_t nlines;
    bitcoinpqc_nm_symbol syms[32];
    bitcoinpqc_nm_symbol one;
    size_t n;
    int i;
    char expected_raw[BITCOINPQC_NM_MAX_NAME];

    expect_true(BITCOINPQC_NM_PUBLIC_COUNT == 16,
                "BITCOINPQC_NM_PUBLIC_COUNT is 16");
    expect_true(bitcoinpqc_nm_is_macho_defined_type('S'),
                "Mach-O defined type S was rejected");
    expect_true(bitcoinpqc_nm_is_macho_defined_type('s'),
                "Mach-O defined type s was rejected");
    expect_true(!bitcoinpqc_nm_is_macho_defined_type('U'),
                "Mach-O treated U as defined");
    expect_true(!bitcoinpqc_nm_is_macho_defined_type('u'),
                "Mach-O treated u as defined");
    expect_true(!bitcoinpqc_nm_is_macho_defined_type('C'),
                "Mach-O treated C as an accepted defined type");
    expect_true(!bitcoinpqc_nm_is_macho_defined_type('I'),
                "Mach-O treated I as an accepted defined type");
    expect_true(bitcoinpqc_nm_is_archive_member_header("libfoo.a(obj.o):"),
                "archive member header libfoo.a(obj.o): not skipped");
    expect_true(bitcoinpqc_nm_is_archive_member_header("obj.o:"),
                "archive member header obj.o: not skipped");
    expect_true(!bitcoinpqc_nm_is_archive_member_header(
                    "0000000000000000 T _bitcoin_pqc_keygen"),
                "symbol line treated as archive member header");

    memset(&one, 0, sizeof(one));
    expect_true(bitcoinpqc_nm_parse_line("0000000000000000 S _bitcoin_pqc_keygen",
                                         BITCOINPQC_NM_FORMAT_MACHO,
                                         &one) == 1,
                "Mach-O parse skipped S");
    expect_true(bitcoinpqc_nm_parse_line("0000000000000000 U _somewhere",
                                         BITCOINPQC_NM_FORMAT_MACHO,
                                         &one) == 0,
                "Mach-O parse treated U as an export");
    expect_true(bitcoinpqc_nm_parse_line("0000000000000000 u _somewhere",
                                         BITCOINPQC_NM_FORMAT_MACHO,
                                         &one) == 0,
                "Mach-O parse treated u as an export");

    fill_valid_t_lines(linebuf, &lines, &nlines);
    expect_true(parse_lines(lines, nlines, syms, 32, &n) == 0,
                "valid fixture parse_lines failed");
    expect_true(n == (size_t)BITCOINPQC_NM_PUBLIC_COUNT,
                "valid fixture did not yield 16 symbols");
    for (i = 0; i < BITCOINPQC_NM_PUBLIC_COUNT; i++) {
        snprintf(expected_raw, sizeof(expected_raw), "_%s",
                 bitcoinpqc_nm_public_abi[i]);
        if (strcmp(syms[i].raw_name, expected_raw) != 0) {
            fprintf(stderr, "FAIL: expected raw_name %s got %s\n", expected_raw,
                    syms[i].raw_name);
            failures++;
        }
        if (strcmp(syms[i].abi_name, bitcoinpqc_nm_public_abi[i]) != 0) {
            fprintf(stderr, "FAIL: expected abi_name %s got %s\n",
                    bitcoinpqc_nm_public_abi[i], syms[i].abi_name);
            failures++;
        }
        expect_true(syms[i].type == 'T', "valid fixture type is not T");
    }
    expect_true(bitcoinpqc_nm_check_dso_allowlist(
                    syms, n, BITCOINPQC_NM_FORMAT_MACHO) == 0,
                "valid 16-symbol Mach-O T fixture was rejected");

    {
        const char *clean_ar[] = {
            "libbitcoinpqc.a(bitcoinpqc.c.o):",
            "0000000000000000 T _bitcoin_pqc_keygen",
        };
        bitcoinpqc_nm_symbol ar[8];
        size_t an = 0;
        parse_lines(clean_ar, 2, ar, 8, &an);
        expect_true(an == 1, "clean archive fixture parse count");
        expect_true(bitcoinpqc_nm_check_archive_crypto_sign_leaks(ar, an) == 0,
                    "clean archive fixture reported a crypto_sign leak");
    }
}

static void run_invalid(void) {
    char linebuf[BITCOINPQC_NM_PUBLIC_COUNT + 4][640];
    const char *ptrs[BITCOINPQC_NM_PUBLIC_COUNT + 4];
    bitcoinpqc_nm_symbol syms[32];
    size_t n;
    int i;

    for (i = 0; i < BITCOINPQC_NM_PUBLIC_COUNT; i++) {
        snprintf(linebuf[i], 640, "%016lx T _%s", (unsigned long)i * 16ul,
                 bitcoinpqc_nm_public_abi[i]);
        ptrs[i] = linebuf[i];
    }

    /* Extra S data (section / other). Stub skips S so this is not rejected. */
    snprintf(linebuf[BITCOINPQC_NM_PUBLIC_COUNT], 640,
             "0000000000000100 S _extra_sect");
    ptrs[BITCOINPQC_NM_PUBLIC_COUNT] = linebuf[BITCOINPQC_NM_PUBLIC_COUNT];
    parse_lines(ptrs, (size_t)BITCOINPQC_NM_PUBLIC_COUNT + 1, syms, 32, &n);
    expect_rejected("extra S data",
                    bitcoinpqc_nm_check_dso_allowlist(
                        syms, n, BITCOINPQC_NM_FORMAT_MACHO) != 0);

    /* Extra D data. ELF extras are functions only, so stub accepts this. */
    snprintf(linebuf[BITCOINPQC_NM_PUBLIC_COUNT], 640,
             "0000000000000100 D _extra_data");
    parse_lines(ptrs, (size_t)BITCOINPQC_NM_PUBLIC_COUNT + 1, syms, 32, &n);
    expect_rejected("extra D data",
                    bitcoinpqc_nm_check_dso_allowlist(
                        syms, n, BITCOINPQC_NM_FORMAT_MACHO) != 0);

    /* Mach-O ABI symbol with no leading underscore. */
    snprintf(linebuf[0], 640, "0000000000000000 T %s",
             bitcoinpqc_nm_public_abi[0]);
    ptrs[0] = linebuf[0];
    for (i = 1; i < BITCOINPQC_NM_PUBLIC_COUNT; i++) {
        snprintf(linebuf[i], 640, "%016lx T _%s", (unsigned long)i * 16ul,
                 bitcoinpqc_nm_public_abi[i]);
        ptrs[i] = linebuf[i];
    }
    parse_lines(ptrs, (size_t)BITCOINPQC_NM_PUBLIC_COUNT, syms, 32, &n);
    expect_rejected("Mach-O name with no leading underscore",
                    bitcoinpqc_nm_check_dso_allowlist(
                        syms, n, BITCOINPQC_NM_FORMAT_MACHO) != 0);

    /* Restore first line; Mach-O __ double underscore. */
    snprintf(linebuf[0], 640, "0000000000000000 T __%s",
             bitcoinpqc_nm_public_abi[0]);
    parse_lines(ptrs, (size_t)BITCOINPQC_NM_PUBLIC_COUNT, syms, 32, &n);
    expect_rejected("Mach-O name with double underscore",
                    bitcoinpqc_nm_check_dso_allowlist(
                        syms, n, BITCOINPQC_NM_FORMAT_MACHO) != 0);

    /* Missing one of 16 (drop last ABI name). */
    snprintf(linebuf[0], 640, "%016lx T _%s", 0ul, bitcoinpqc_nm_public_abi[0]);
    parse_lines(ptrs, (size_t)BITCOINPQC_NM_PUBLIC_COUNT - 1, syms, 32, &n);
    expect_rejected("missing one of 16 public ABI names",
                    bitcoinpqc_nm_check_dso_allowlist(
                        syms, n, BITCOINPQC_NM_FORMAT_MACHO) != 0);

    /* Extra unexpected export. */
    for (i = 0; i < BITCOINPQC_NM_PUBLIC_COUNT; i++) {
        snprintf(linebuf[i], 640, "%016lx T _%s", (unsigned long)i * 16ul,
                 bitcoinpqc_nm_public_abi[i]);
        ptrs[i] = linebuf[i];
    }
    snprintf(linebuf[BITCOINPQC_NM_PUBLIC_COUNT], 640,
             "0000000000000200 T _unexpected_export");
    ptrs[BITCOINPQC_NM_PUBLIC_COUNT] = linebuf[BITCOINPQC_NM_PUBLIC_COUNT];
    parse_lines(ptrs, (size_t)BITCOINPQC_NM_PUBLIC_COUNT + 1, syms, 32, &n);
    expect_rejected("extra unexpected export",
                    bitcoinpqc_nm_check_dso_allowlist(
                        syms, n, BITCOINPQC_NM_FORMAT_MACHO) != 0);

    /* Mach-O dylib allowlist must reject SPHINCS-style _crypto_sign_* leaks. */
    snprintf(linebuf[BITCOINPQC_NM_PUBLIC_COUNT], 640,
             "0000000000000300 T _crypto_sign_seed_keypair");
    ptrs[BITCOINPQC_NM_PUBLIC_COUNT] = linebuf[BITCOINPQC_NM_PUBLIC_COUNT];
    parse_lines(ptrs, (size_t)BITCOINPQC_NM_PUBLIC_COUNT + 1, syms, 32, &n);
    expect_true(n == (size_t)BITCOINPQC_NM_PUBLIC_COUNT + 1,
                "Mach-O dylib _crypto_sign_* leak was dropped on the floor");
    expect_rejected("Mach-O dylib _crypto_sign_* leak",
                    bitcoinpqc_nm_check_dso_allowlist(
                        syms, n, BITCOINPQC_NM_FORMAT_MACHO) != 0);

    /* Mach-O dylib allowlist must reject unprefixed crypto_sign_* leaks. */
    snprintf(linebuf[BITCOINPQC_NM_PUBLIC_COUNT], 640,
             "0000000000000300 T crypto_sign_seed_keypair");
    parse_lines(ptrs, (size_t)BITCOINPQC_NM_PUBLIC_COUNT + 1, syms, 32, &n);
    expect_true(n == (size_t)BITCOINPQC_NM_PUBLIC_COUNT + 1,
                "Mach-O dylib unprefixed crypto_sign_* leak was dropped");
    expect_rejected("Mach-O dylib unprefixed crypto_sign_* leak",
                    bitcoinpqc_nm_check_dso_allowlist(
                        syms, n, BITCOINPQC_NM_FORMAT_MACHO) != 0);

    /* Unprefixed crypto_sign_* leak in the archive helper. */
    {
        const char *leak_lines[] = {
            "0000000000000000 T crypto_sign_seed_keypair",
        };
        parse_lines(leak_lines, 1, syms, 32, &n);
        expect_rejected("unprefixed crypto_sign_*",
                        bitcoinpqc_nm_check_archive_crypto_sign_leaks(syms, n) !=
                            0);
    }

    /* Static archive leak after a member header. */
    {
        const char *ar_lines[] = {
            "libfoo.a(obj.o):",
            "0000000000000000 t crypto_sign_seed_keypair",
        };
        parse_lines(ar_lines, 2, syms, 32, &n);
        expect_rejected("archive t crypto_sign_seed_keypair after member header",
                        bitcoinpqc_nm_check_archive_crypto_sign_leaks(syms, n) !=
                            0);
    }

    /* Unknown Mach-O nm types must fail the dylib check, not skip. */
    snprintf(linebuf[BITCOINPQC_NM_PUBLIC_COUNT], 640,
             "0000000000000400 C _extra_common");
    ptrs[BITCOINPQC_NM_PUBLIC_COUNT] = linebuf[BITCOINPQC_NM_PUBLIC_COUNT];
    parse_lines(ptrs, (size_t)BITCOINPQC_NM_PUBLIC_COUNT + 1, syms, 32, &n);
    expect_true(n == (size_t)BITCOINPQC_NM_PUBLIC_COUNT + 1,
                "Mach-O nm type C was dropped on the floor");
    expect_rejected("Mach-O dylib nm type C",
                    bitcoinpqc_nm_check_dso_allowlist(
                        syms, n, BITCOINPQC_NM_FORMAT_MACHO) != 0);

    snprintf(linebuf[BITCOINPQC_NM_PUBLIC_COUNT], 640,
             "0000000000000500 I _extra_indirect");
    parse_lines(ptrs, (size_t)BITCOINPQC_NM_PUBLIC_COUNT + 1, syms, 32, &n);
    expect_true(n == (size_t)BITCOINPQC_NM_PUBLIC_COUNT + 1,
                "Mach-O nm type I was dropped on the floor");
    expect_rejected("Mach-O dylib nm type I",
                    bitcoinpqc_nm_check_dso_allowlist(
                        syms, n, BITCOINPQC_NM_FORMAT_MACHO) != 0);
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr,
                "usage: symbol_export_macho_parser_test --valid|--invalid\n");
        return 2;
    }
    if (strcmp(argv[1], "--valid") == 0) {
        run_valid();
    } else if (strcmp(argv[1], "--invalid") == 0) {
        run_invalid();
    } else {
        fprintf(stderr,
                "usage: symbol_export_macho_parser_test --valid|--invalid\n");
        return 2;
    }
    if (failures != 0) {
        fprintf(stderr, "symbol_export_macho_parser_test: %d failure(s)\n",
                failures);
        return 1;
    }
    printf("symbol_export_macho_parser_test %s: ok\n", argv[1]);
    return 0;
}
