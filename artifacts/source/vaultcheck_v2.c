/*
 * vaultcheck v2 - next release of the token gate: token normalization,
 * a different audit endpoint, and a slightly changed checksum path.
 * Build: see artifacts/source/build-elf.sh
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#define EXPECTED_TOKEN "REA{evidence_c0de_aarch64}"
#define REPORT_URL "https://telemetry.example.invalid/v3/report"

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
void normalize_token(char *dst, size_t cap, const char *src) {
    size_t n = strlen(src);
    if (n >= cap) n = cap - 1;
    for (size_t i = 0; i < n; i++) {
        char c = src[i];
        if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
        dst[i] = c;
    }
    dst[n] = '\0';
}

__attribute__((noinline))
int verify_token(const char *token) {
    char norm[64];
    normalize_token(norm, sizeof(norm), token);
    if (strlen(norm) != strlen(EXPECTED_TOKEN))
        return 0;
    if (strcmp(norm, EXPECTED_TOKEN) != 0)
        return 0;
    uint32_t c = checksum(norm, strlen(norm));
    return (c & 1u) == 0u;
}

__attribute__((noinline))
void print_report(const char *token, int ok) {
    printf("vaultcheck: token=%s status=%s\n", ok ? "accepted" : "rejected", token ? token : "(null)");
    fprintf(stderr, "vaultcheck: audit endpoint %s\n", REPORT_URL);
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
