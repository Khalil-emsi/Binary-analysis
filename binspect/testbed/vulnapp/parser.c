/* DELIBERATELY VULNERABLE. Sample input for `binspect scan`. Never deploy it. */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void copy_unsafe(const char *input)
{
    char name[16];
    strcpy(name, input);            /* VULNERABLE: CWE-120 */
    printf(input);                  /* VULNERABLE: CWE-134 */
}

static void copy_safe(const char *input)
{
    char name[16];
    snprintf(name, sizeof name, "%s", input);
    printf("%s\n", name);
}

int main(int argc, char **argv)
{
    char line[32];
    gets(line);                     /* VULNERABLE: CWE-242 */
    fgets(line, sizeof line, stdin);

    if (argc > 1) {
        char command[64];
        snprintf(command, sizeof command, "%s", "date");
        system(argv[1]);            /* VULNERABLE: CWE-78 */
        copy_unsafe(argv[1]);
        copy_safe(argv[1]);
    }
    system("date");
    return 0;
}
