#include <stdio.h>

void parse_pe(const char *filename);

int main(int argc, char *argv[]) {
    if (argc < 2) {
        printf("Usage: %s  <exe_file>\n", argv[0]);
        return 1;
    }

    parse_pe(argv[1]);
    return 0;
}
