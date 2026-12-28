/*
 * vaultcheck - a small license-token gate used as a real ELF target for REA Workbench.
 * Build: see artifacts/source/build-elf.sh
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#define EXPECTED_TOKEN "REA{evidence_c0de_aarch64}"
#define CHECKIN_URL "https://telemetry.example.invalid/v2/checkin"

__attribute__((noinline))
uint32_t checksum(const char *s, size_t n) {
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < n; i++) {
        h ^= (uint8_t)s[i];
        h *= 16777619u;
    }
    return h;
}

__attribute__((noinline))
int verify_token(const char *token) {
    if (strlen(token) != strlen(EXPECTED_TOKEN))
        return 0;
    if (strcmp(token, EXPECTED_TOKEN) != 0)
        return 0;
    uint32_t c = checksum(token, strlen(token));
    return (c & 1u) == 0u;
}

__attribute__((noinline))
void print_report(const char *token, int ok) {
    printf("vaultcheck: token=%s status=%s\n", ok ? "accepted" : "rejected", token ? token : "(null)");
    fprintf(stderr, "vaultcheck: audit endpoint %s\n", CHECKIN_URL);
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s <token>\n", argv[0]);
        return 2;
    }
    int ok = verify_token(argv[1]);
    print_report(argv[1], ok);
    return ok ? 0 : 1;
}
