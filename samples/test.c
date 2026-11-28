#include <stdio.h>
#include <stdlib.h>

void inspect_record(int release_record, int read_again) {
    char *record = malloc(32);
    if (!record) return;

    if (release_record) {
        free(record);
        record = NULL; // işaretçiyi sıfırla
    }

    if (read_again && record != NULL) {
        puts(record);
    }
}
