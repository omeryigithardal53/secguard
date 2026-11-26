#include <stdio.h>
#include <stdlib.h>

void inspect_record(int release_record, int read_again) {
    char *record = malloc(32);
    if (!record) return;

    if (release_record) {
        free(record);
    }

    if (read_again) {
        puts(record);
    }
}
