/*
 * beacon.c — TESTBED SAMPLE, COMPLETELY BENIGN.
 *
 * Imitates the static appearance of a command-and-control beacon: hardcoded
 * hosts, a fake user agent, a retry/jitter loop. No socket is ever created
 * and no network call is ever made — every "request" is a printf.
 *
 * All addresses used are from RFC 5737 / RFC 3849 documentation ranges,
 * which are reserved for examples and route nowhere.
 *
 * What a triage analyst should find:
 *   Refs panel    — three hardcoded IPs and two URLs, one repeated (x N)
 *                   plus 127.0.0.1, which binspect deliberately does NOT flag
 *   Strings panel — the user agent and campaign ID
 *   Disasm panel  — jitter_delay() and beacon_loop() are branch-heavy
 *   Symbols panel — the call structure is visible without any source
 */

#include <stdio.h>

/* ---- Network artefacts: the Refs panel should surface all of these ---- */

static const char *C2_PRIMARY   = "http://198.51.100.24/gate.php";
static const char *C2_FALLBACK  = "https://203.0.113.9/api/v2/checkin";
static const char *C2_IP_A      = "198.51.100.24";
static const char *C2_IP_B      = "203.0.113.9";
static const char *C2_IP_C      = "192.0.2.201";
static const char *LOOPBACK     = "127.0.0.1"; /* placeholder — not flagged */

static const char *USER_AGENT   = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) SvcCheck/1.4";
static const char *CAMPAIGN_ID  = "campaign-2f8a-internship-demo";
static const char *CONFIG_PATH  = "C:\\Users\\Public\\AppData\\Local\\Temp\\svc.cfg";

#define MAX_RETRIES  5
#define BASE_DELAY   30

/*
 * Deterministic pseudo-jitter. Arithmetic plus a modulo, so the compiler
 * emits real branching — useful for exercising Enter-to-follow in the
 * disassembler rather than staring at a straight line of instructions.
 */
static int jitter_delay(int attempt)
{
    int delay = BASE_DELAY;
    int i;

    for (i = 0; i < attempt; i++)
        delay = delay * 2 - (delay / 4);

    if (delay > 600)
        delay = 600;
    if (delay < BASE_DELAY)
        delay = BASE_DELAY;

    return delay + (attempt * 7) % 11;
}

/* Pretends to contact a host. Opens nothing, connects nowhere. */
static int contact(const char *host, int attempt)
{
    printf("[beacon] attempt %d -> %s (ua: %s)\n", attempt, host, USER_AGENT);
    /* Always "fails" so the retry path is exercised in the disassembly. */
    return attempt >= MAX_RETRIES ? 0 : -1;
}

static int beacon_loop(void)
{
    int attempt;

    for (attempt = 1; attempt <= MAX_RETRIES; attempt++) {
        int delay = jitter_delay(attempt);
        const char *host = (attempt % 2 == 1) ? C2_PRIMARY : C2_FALLBACK;

        printf("[beacon] sleeping %ds (simulated)\n", delay);
        if (contact(host, attempt) == 0) {
            printf("[beacon] check-in accepted by %s\n", host);
            return 0;
        }
        /* Repeating the primary URL literal on purpose: binspect's Refs
         * panel should collapse the duplicates and show a count. */
        printf("[beacon] retry against http://198.51.100.24/gate.php\n");
    }
    return -1;
}

static void print_config(void)
{
    printf("[beacon] campaign  : %s\n", CAMPAIGN_ID);
    printf("[beacon] config    : %s\n", CONFIG_PATH);
    printf("[beacon] hosts     : %s %s %s\n", C2_IP_A, C2_IP_B, C2_IP_C);
    printf("[beacon] localhost : %s\n", LOOPBACK);
}

int main(void)
{
    printf("beacon sample (benign) — no sockets are opened\n");
    print_config();
    return beacon_loop() == 0 ? 0 : 1;
}
