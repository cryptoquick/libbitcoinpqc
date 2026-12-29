#include "bridge.h"
#include <stdlib.h>

void bitcoinpqc_go_clear_free(void *ptr, size_t size) {
    volatile unsigned char *bytes = ptr;
    while (ptr != NULL && size > 0) {
        *bytes++ = 0;
        --size;
    }
    free(ptr);
}
