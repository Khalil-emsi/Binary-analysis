/*
 * control.c — TESTBED SAMPLE, and a genuinely ordinary program.
 *
 * This is the control in the experiment: a small word/line/character counter
 * with no suspicious artefacts at all. Its job is to show what "clean" looks
 * like in binspect, so the dropper and beacon samples have something to be
 * compared against.
 *
 * It matters more than it sounds. A triage tool that makes everything look
 * alarming is useless; you need a baseline to know that the red text in the
 * other two samples means something. Note that this binary still imports
 * libc functions and still contains paths (/usr/share, /etc) — benign
 * software is not artefact-free, which is exactly the point.
 *
 * What a triage analyst should find:
 *   Refs panel    — a couple of harmless system paths, nothing annotated
 *   Imports panel — ordinary libc only
 *   Disasm panel  — a clean, readable state machine in count_text()
 */

#include <stdio.h>
#include <string.h>

static const char *DEFAULT_DICT = "/usr/share/dict/words";
static const char *LOCALE_CONF  = "/etc/locale.conf";

struct counts {
    long chars;
    long words;
    long lines;
};

/*
 * Classic in-word / out-of-word state machine. Branch-heavy enough to be
 * interesting in the disassembler, but there is nothing sinister here — the
 * contrast with beacon_loop() is the lesson.
 */
static void count_text(const char *text, struct counts *out)
{
    int in_word = 0;
    const char *p;

    out->chars = 0;
    out->words = 0;
    out->lines = 0;

    for (p = text; *p != '\0'; p++) {
        out->chars++;

        if (*p == '\n')
            out->lines++;

        if (*p == ' ' || *p == '\t' || *p == '\n') {
            in_word = 0;
        } else if (!in_word) {
            in_word = 1;
            out->words++;
        }
    }

    /* Count a trailing partial line, the way wc(1) does not but users expect. */
    if (out->chars > 0 && text[out->chars - 1] != '\n')
        out->lines++;
}

static double average_word_length(const struct counts *c)
{
    if (c->words == 0)
        return 0.0;
    return (double)(c->chars - c->words + 1) / (double)c->words;
}

static void report(const char *label, const struct counts *c)
{
    printf("%-10s lines=%ld words=%ld chars=%ld avg_word=%.2f\n",
           label, c->lines, c->words, c->chars, average_word_length(c));
}

int main(int argc, char **argv)
{
    static const char *SAMPLE_TEXT =
        "the quick brown fox\n"
        "jumps over the lazy dog\n"
        "pack my box with five dozen liquor jugs\n";

    struct counts c;

    printf("control sample — an ordinary text statistics utility\n");
    printf("dictionary would be read from %s\n", DEFAULT_DICT);
    printf("locale would be read from %s\n", LOCALE_CONF);

    count_text(SAMPLE_TEXT, &c);
    report("builtin", &c);

    if (argc > 1) {
        count_text(argv[1], &c);
        report("argv[1]", &c);
    }

    return 0;
}
