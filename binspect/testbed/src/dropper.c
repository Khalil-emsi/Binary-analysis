/*
 * dropper.c — TESTBED SAMPLE, COMPLETELY BENIGN.
 *
 * This program imitates the *static appearance* of a staged dropper so that
 * binspect has something realistic to analyse. It does not drop, write,
 * execute, or modify anything: every "action" below is a printf. The point
 * is the data left behind in the binary — paths, registry keys, and a string
 * that is deliberately hidden from a plain strings scan.
 *
 * What a triage analyst should find:
 *   Refs panel     — Temp/AppData drop path, Startup folder, autorun Run key
 *   Strings panel  — the plaintext decoys, but NOT the XOR-encoded payload URL
 *   Symbols panel  — stage_one / stage_two / decode_config, telling structure
 *   Disasm panel   — decode_config contains the XOR loop that reveals the URL
 */

#include <stdio.h>
#include <string.h>

/* ---- Plaintext artefacts: visible in Strings and classified in Refs ---- */

static const char *DROP_PATH =
    "C:\\Users\\Public\\AppData\\Local\\Temp\\winsvc_update.exe";
static const char *STARTUP_PATH =
    "C:\\Users\\Public\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup";
static const char *RUN_KEY =
    "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run";
static const char *RUN_VALUE = "WindowsUpdateHelper";
static const char *MUTEX_NAME = "Global\\svc_update_2f8a";
static const char *STAGING_DIR = "/var/tmp/.cache-update";

/*
 * The real second-stage URL, XOR-encoded with 0x2A so it never appears in
 * the string table. This is the whole lesson of the sample: an empty-looking
 * Strings panel is not evidence of innocence, and the Disasm panel is where
 * you catch what the scanner cannot see.
 *
 * Decodes to: http://198.51.100.24/stage2.bin
 */
static const unsigned char ENCODED_URL[] = {
    0x42, 0x5E, 0x5E, 0x5A, 0x10, 0x05, 0x05, 0x1B, 0x13, 0x12, 0x04, 0x1F,
    0x1B, 0x04, 0x1B, 0x1A, 0x1A, 0x04, 0x18, 0x1E, 0x05, 0x59, 0x5E, 0x4B,
    0x4D, 0x4F, 0x18, 0x04, 0x48, 0x43, 0x44, 0x00
};
static const unsigned char XOR_KEY = 0x2A;

/* Reveals ENCODED_URL at runtime. In the disassembly this is a short loop
 * with a conditional branch — a good target for Enter-to-follow. */
static void decode_config(char *out, size_t out_len)
{
    size_t i;
    for (i = 0; i + 1 < out_len && ENCODED_URL[i] != 0x00; i++)
        out[i] = (char)(ENCODED_URL[i] ^ XOR_KEY);
    out[i] = '\0';
}

/* Pretends to check whether it is already installed. */
static int already_installed(void)
{
    printf("[stage1] checking mutex %s\n", MUTEX_NAME);
    return 0; /* always "not installed" — nothing is ever checked */
}

/* Pretends to copy itself somewhere persistent. Writes nothing. */
static int stage_one(void)
{
    if (already_installed()) {
        printf("[stage1] already resident, exiting\n");
        return 1;
    }
    printf("[stage1] would copy self to %s\n", DROP_PATH);
    printf("[stage1] would link into %s\n", STARTUP_PATH);
    printf("[stage1] would set %s\\%s\n", RUN_KEY, RUN_VALUE);
    printf("[stage1] unix staging dir would be %s\n", STAGING_DIR);
    return 0;
}

/* Pretends to fetch the second stage. Opens no sockets. */
static int stage_two(void)
{
    char url[64];
    decode_config(url, sizeof url);
    printf("[stage2] decoded endpoint: %s\n", url);
    printf("[stage2] no request is made — this is a static-analysis sample\n");
    return (int)strlen(url);
}

int main(void)
{
    printf("dropper sample (benign) — nothing is written or executed\n");
    if (stage_one() != 0)
        return 1;
    return stage_two() > 0 ? 0 : 2;
}
