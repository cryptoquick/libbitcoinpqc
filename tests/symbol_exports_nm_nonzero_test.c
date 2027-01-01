/*
 * Named contract: symbol_exports_nm_nonzero
 *
 * Run the symbol_exports driver against an nm that prints the 16 ABI names
 * and exits 1. Fail if the driver ignores that non-zero nm/pclose status.
 */

#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef BITCOINPQC_NM_FAIL_DRIVER
#error "BITCOINPQC_NM_FAIL_DRIVER must be defined"
#endif

int main(void) {
    char cmd[4096];
    char line[1024];
    FILE *fp;
    int n;
    int rc;
    int saw_nm = 0;

    n = snprintf(cmd, sizeof(cmd), "%s 2>&1", BITCOINPQC_NM_FAIL_DRIVER);
    if (n < 0 || (size_t)n >= sizeof(cmd)) {
        fprintf(stderr, "FAIL: driver command too long\n");
        return 1;
    }
    fp = popen(cmd, "r");
    if (fp == NULL) {
        fprintf(stderr, "FAIL: popen of symbol_exports driver failed\n");
        return 1;
    }
    while (fgets(line, sizeof(line), fp) != NULL) {
        fputs(line, stderr);
        if (strstr(line, "nm exited non-zero") != NULL) {
            saw_nm = 1;
        }
    }
    rc = pclose(fp);
    if (rc == 0) {
        fprintf(stderr,
                "FAIL: symbol_exports driver ignored non-zero nm/pclose status\n");
        return 1;
    }
    if (!saw_nm) {
        fprintf(stderr,
                "FAIL: driver exited non-zero without nm status message\n");
        return 1;
    }
    printf("symbol_exports_nm_nonzero: ok\n");
    return 0;
}
