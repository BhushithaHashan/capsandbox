#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/fsuid.h>
#include <sys/prctl.h>
#include <sys/capability.h>
#include <errno.h>
#include <string.h>

#include "capsandbox.h"

static void inspect_ids(void)
{
    uid_t ruid, euid, suid;
    gid_t rgid, egid, sgid;

    if (getresuid(&ruid, &euid, &suid) == -1 ||
        getresgid(&rgid, &egid, &sgid) == -1) {
        perror("getresuid/getresgid");
        return;
    }

    uid_t fsuid = setfsuid((uid_t)-1);
    gid_t fsgid = setfsgid((gid_t)-1);

    printf("\n[IDENTITIES]\n");
    printf("UID: real=%u effective=%u saved=%u fs=%u\n",
           ruid, euid, suid, fsuid);

    printf("GID: real=%u effective=%u saved=%u fs=%u\n",
           rgid, egid, sgid, fsgid);
}

static void inspect_groups(void)
{
    int n = getgroups(0, NULL);

    if (n < 0) {
        perror("getgroups");
        return;
    }

    gid_t *groups = n ? calloc((size_t)n, sizeof(*groups)) : NULL;

    if (n && !groups) {
        perror("calloc");
        return;
    }

    if (n && getgroups(n, groups) < 0) {
        perror("getgroups");
        free(groups);
        return;
    }

    printf("\n[SUPPLEMENTARY GROUPS]\n");

    for (int i = 0; i < n; i++)
        printf("%u\n", groups[i]);

    if (!n)
        puts("(none)");

    free(groups);
}

static void inspect_caps(void)
{
    cap_t caps = cap_get_proc();

    if (!caps) {
        perror("cap_get_proc");
        return;
    }

    char *description = cap_to_text(caps, NULL);

    printf("\n[PROCESS CAPABILITIES]\n");

    if (description) {
        puts(description);
        cap_free(description);
    }

    cap_free(caps);
}

static void inspect_special_sets(void)
{
    FILE *fp = fopen("/proc/sys/kernel/cap_last_cap", "r");
    int last = CAP_LAST_CAP;

    if (fp) {
        if (fscanf(fp, "%d", &last) != 1)
            last = CAP_LAST_CAP;
        fclose(fp);
    }

    printf("\n[BOUNDING SET]\n");

    for (int i = 0; i <= last; i++) {
        errno = 0;
        int value = cap_get_bound(i);

        if (value == 1) {
            char *name = cap_to_name(i);
            printf("%s\n", name ? name : "UNKNOWN");
            if (name)
                cap_free(name);
        } else if (value == -1 && errno != EINVAL) {
            perror("cap_get_bound");
        }
    }

    printf("\n[AMBIENT SET]\n");

    for (int i = 0; i <= last; i++) {
        int value = prctl(PR_CAP_AMBIENT,
                          PR_CAP_AMBIENT_IS_SET,
                          i, 0, 0);

        if (value == 1) {
            char *name = cap_to_name(i);
            printf("%s\n", name ? name : "UNKNOWN");
            if (name)
                cap_free(name);
        }
    }
}

int inspect_process(void)
{
    puts("========== CAPSANDBOX ==========");

    inspect_ids();
    inspect_groups();
    inspect_caps();
    inspect_special_sets();

    return 0;
}
