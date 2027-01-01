#ifndef BITCOINPQC_SYMBOL_EXPORT_NM_H
#define BITCOINPQC_SYMBOL_EXPORT_NM_H

#include <stddef.h>

enum bitcoinpqc_nm_format {
    BITCOINPQC_NM_FORMAT_ELF = 0,
    BITCOINPQC_NM_FORMAT_MACHO = 1
};

enum {
    BITCOINPQC_NM_PUBLIC_COUNT = 16,
    BITCOINPQC_NM_MAX_NAME = 512
};

/* C ABI names, no underscore, same order as cmake/libbitcoinpqc.exported_symbols
   without the Mach-O '_. */
extern const char *const bitcoinpqc_nm_public_abi[BITCOINPQC_NM_PUBLIC_COUNT];

typedef struct bitcoinpqc_nm_symbol {
    char type;
    char raw_name[BITCOINPQC_NM_MAX_NAME];
    char abi_name[BITCOINPQC_NM_MAX_NAME];
} bitcoinpqc_nm_symbol;

int bitcoinpqc_nm_is_archive_member_header(const char *line);

int bitcoinpqc_nm_is_elf_function_type(char type);
int bitcoinpqc_nm_is_elf_defined_type(char type);
int bitcoinpqc_nm_is_macho_defined_type(char type);

int bitcoinpqc_nm_is_unprefixed_crypto_sign(const char *name);
int bitcoinpqc_nm_is_elf_bookkeeping_symbol(const char *abi_name);

int bitcoinpqc_nm_parse_line(const char *line,
                             enum bitcoinpqc_nm_format format,
                             bitcoinpqc_nm_symbol *out);

int bitcoinpqc_nm_check_dso_allowlist(const bitcoinpqc_nm_symbol *syms,
                                      size_t n,
                                      enum bitcoinpqc_nm_format format);

int bitcoinpqc_nm_check_archive_crypto_sign_leaks(
    const bitcoinpqc_nm_symbol *syms, size_t n);

#endif
