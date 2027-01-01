/*
 * Fake nm for symbol_exports_nm_nonzero: print the 16 ABI names as defined
 * T symbols, then exit 1. The driver must still fail on that non-zero status.
 */

#include "symbol_export_nm.h"

#include <stdio.h>

int main(void) {
    int i;

    for (i = 0; i < BITCOINPQC_NM_PUBLIC_COUNT; i++) {
#if defined(BITCOINPQC_NM_FORMAT) && BITCOINPQC_NM_FORMAT == 1
        printf("%016lx T _%s\n", (unsigned long)i * 16ul,
               bitcoinpqc_nm_public_abi[i]);
#else
        printf("%016lx T %s\n", (unsigned long)i * 16ul,
               bitcoinpqc_nm_public_abi[i]);
#endif
    }
    return 1;
}
