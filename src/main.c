#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <errno.h>
#include <limits.h>
#include <unistd.h>
#include <stdint.h>
#include <grp.h>
#include <sys/types.h>
#include <sys/prctl.h>
#include <sys/capability.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <linux/capability.h>

static int get_last_cap(void)
{
    FILE *f = fopen("/proc/sys/kernel/cap_last_cap", "r");
    int n;

    if (!f)
        return -1;

    if (fscanf(f, "%d", &n) != 1) {
        fclose(f);
        return -1;
    }

    fclose(f);
    return n;
}

static int has_cap(cap_t caps, cap_flag_t set, cap_value_t cap)
{
    cap_flag_value_t value;

    if (cap_get_flag(caps, cap, set, &value) == -1)
        return -1;

    return value == CAP_SET;
}

static int require_cap(cap_t caps, cap_flag_t set, cap_value_t cap)
{
    int value = has_cap(caps, set, cap);

    if (value != 1) {
        fprintf(stderr, "Required capability missing: %d\n", cap);
        return -1;
    }

    return 0;
}

static int drop_bounding(const bool *allowed, int last)
{
    for (int i = 0; i <= last; i++) {
        if (allowed[i] || i == CAP_SETPCAP)
            continue;

        int present = cap_get_bound(i);

        if (present < 0) {
            perror("cap_get_bound");
            return -1;
        }

        if (present && prctl(PR_CAPBSET_DROP, i, 0L, 0L, 0L) == -1) {
            perror("PR_CAPBSET_DROP");
            return -1;
        }
    }

    if (CAP_SETPCAP <= last && !allowed[CAP_SETPCAP]) {
        int present = cap_get_bound(CAP_SETPCAP);

        if (present < 0) {
            perror("cap_get_bound");
            return -1;
        }

        if (present &&
            prctl(PR_CAPBSET_DROP, CAP_SETPCAP, 0L, 0L, 0L) == -1) {
            perror("drop CAP_SETPCAP");
            return -1;
        }
    }

    return 0;
}

static int close_extra_fds(void)
{
#ifdef SYS_close_range
    if (syscall(SYS_close_range, 3U, UINT_MAX, 0U) == 0)
        return 0;

    if (errno != ENOSYS && errno != EINVAL) {
        perror("close_range");
        return -1;
    }
#endif

    struct rlimit limit;

    if (getrlimit(RLIMIT_NOFILE, &limit) == -1) {
        perror("getrlimit");
        return -1;
    }

    rlim_t max = limit.rlim_cur;

    if (max == RLIM_INFINITY || max > 1048576)
        max = 1048576;

    for (int fd = 3; (rlim_t)fd < max; fd++)
        close(fd);

    return 0;
}

static int set_caps(const cap_value_t *allowed, int count)
{
    cap_t caps = cap_init();

    if (!caps) {
        perror("cap_init");
        return -1;
    }

    if (count > 0) {
        if (cap_set_flag(caps, CAP_PERMITTED, count,
                         (cap_value_t *)allowed, CAP_SET) == -1 ||
            cap_set_flag(caps, CAP_EFFECTIVE, count,
                         (cap_value_t *)allowed, CAP_SET) == -1 ||
            cap_set_flag(caps, CAP_INHERITABLE, count,
                         (cap_value_t *)allowed, CAP_SET) == -1) {
            perror("cap_set_flag");
            cap_free(caps);
            return -1;
        }
    }

    if (cap_set_proc(caps) == -1) {
        perror("cap_set_proc");
        cap_free(caps);
        return -1;
    }

    cap_free(caps);
    return 0;
}

static int run_sandbox(
    uid_t uid,
    gid_t gid,
    cap_value_t *allowed,
    int count,
    char **command,
    int last)
{
    if (geteuid() != 0) {
        fprintf(stderr, "Run capsandbox through sudo\n");
        return -1;
    }

    if (uid == 0 || gid == 0) {
        fprintf(stderr, "Target UID and GID must be nonzero\n");
        return -1;
    }

    cap_t current = cap_get_proc();

    if (!current) {
        perror("cap_get_proc");
        return -1;
    }

    if (require_cap(current, CAP_EFFECTIVE, CAP_SETUID) ||
        require_cap(current, CAP_EFFECTIVE, CAP_SETGID) ||
        require_cap(current, CAP_EFFECTIVE, CAP_SETPCAP)) {
        cap_free(current);
        return -1;
    }

    bool *keep = calloc((size_t)last + 1, sizeof(bool));

    if (!keep) {
        perror("calloc");
        cap_free(current);
        return -1;
    }

    for (int i = 0; i < count; i++) {
        if (allowed[i] < 0 || allowed[i] > last) {
            fprintf(stderr, "Unsupported capability: %d\n", allowed[i]);
            goto fail;
        }

        if (has_cap(current, CAP_PERMITTED, allowed[i]) != 1) {
            fprintf(stderr, "Capability not currently permitted: %d\n",
                    allowed[i]);
            goto fail;
        }

        if (cap_get_bound(allowed[i]) != 1) {
            fprintf(stderr, "Capability not in bounding set: %d\n",
                    allowed[i]);
            goto fail;
        }

        keep[allowed[i]] = true;
    }

    if (count > 0) {
        if (cap_set_flag(current, CAP_INHERITABLE, count,
                         allowed, CAP_SET) == -1 ||
            cap_set_proc(current) == -1) {
            perror("configure inheritable capabilities");
            goto fail;
        }
    }

    if (drop_bounding(keep, last) == -1)
        goto fail;

    if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0L, 0L, 0L) == -1) {
        perror("clear ambient capabilities");
        goto fail;
    }

    if (setgroups(0, NULL) == -1) {
        perror("setgroups");
        goto fail;
    }

    if (setresgid(gid, gid, gid) == -1) {
        perror("setresgid");
        goto fail;
    }

    if (prctl(PR_SET_KEEPCAPS, 1L, 0L, 0L, 0L) == -1) {
        perror("PR_SET_KEEPCAPS");
        goto fail;
    }

    if (setresuid(uid, uid, uid) == -1) {
        perror("setresuid");
        goto fail;
    }

    cap_free(current);
    current = NULL;

    if (set_caps(allowed, count) == -1)
        goto fail;

    for (int i = 0; i < count; i++) {
        if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE,
                  allowed[i], 0L, 0L) == -1) {
            perror("raise ambient capability");
            goto fail;
        }
    }

    if (prctl(PR_SET_NO_NEW_PRIVS, 1L, 0L, 0L, 0L) == -1) {
        perror("PR_SET_NO_NEW_PRIVS");
        goto fail;
    }

    if (close_extra_fds() == -1)
        goto fail;

    umask(077);

    char *env[] = {
        "PATH=/usr/bin:/bin",
        "LANG=C",
        NULL
    };

    execve(command[0], command, env);

    perror("execve");
    free(keep);
    return -1;

fail:
    if (current)
        cap_free(current);

    free(keep);
    return -1;
}

static int parse_number(const char *s, unsigned int *result)
{
    char *end;
    errno = 0;

    if (!s || !*s || *s == '-')
        return -1;

    unsigned long value = strtoul(s, &end, 10);

    if (errno || *end || value > UINT_MAX)
        return -1;

    *result = (unsigned int)value;
    return 0;
}

static int inspect(void)
{
    FILE *f = fopen("/proc/self/status", "r");

    if (!f) {
        perror("/proc/self/status");
        return -1;
    }

    char line[512];

    while (fgets(line, sizeof(line), f)) {
        if (!strncmp(line, "Uid:", 4) ||
            !strncmp(line, "Gid:", 4) ||
            !strncmp(line, "Groups:", 7) ||
            !strncmp(line, "CapInh:", 7) ||
            !strncmp(line, "CapPrm:", 7) ||
            !strncmp(line, "CapEff:", 7) ||
            !strncmp(line, "CapBnd:", 7) ||
            !strncmp(line, "CapAmb:", 7) ||
            !strncmp(line, "NoNewPrivs:", 11)) {
            fputs(line, stdout);
        }
    }

    fclose(f);
    return 0;
}

static void usage(const char *name)
{
    fprintf(stderr,
        "Usage:\n"
        "  %s inspect\n"
        "  sudo %s run --uid UID --gid GID "
        "[--allow CAP_NAME ...] -- /absolute/program [args...]\n",
        name, name);
}

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "inspect"))
        return inspect() == 0 ? 0 : 1;

    if (argc < 3 || strcmp(argv[1], "run")) {
        usage(argv[0]);
        return 1;
    }

    int last = get_last_cap();

    if (last < 0 || last > 1024) {
        fprintf(stderr, "Cannot determine supported capabilities\n");
        return 1;
    }

    bool have_uid = false, have_gid = false;
    unsigned int uid = 0, gid = 0;

    cap_value_t *allowed = calloc((size_t)last + 1, sizeof(*allowed));
    bool *seen = calloc((size_t)last + 1, sizeof(bool));

    if (!allowed || !seen) {
        perror("calloc");
        free(allowed);
        free(seen);
        return 1;
    }

    int count = 0;
    int i = 2;

    while (i < argc && strcmp(argv[i], "--")) {
        if (!strcmp(argv[i], "--uid") && i + 1 < argc) {
            if (have_uid || parse_number(argv[i + 1], &uid) == -1) {
                fprintf(stderr, "Invalid UID\n");
                goto error;
            }

            have_uid = true;
            i += 2;
        } else if (!strcmp(argv[i], "--gid") && i + 1 < argc) {
            if (have_gid || parse_number(argv[i + 1], &gid) == -1) {
                fprintf(stderr, "Invalid GID\n");
                goto error;
            }

            have_gid = true;
            i += 2;
        } else if (!strcmp(argv[i], "--allow") && i + 1 < argc) {
            cap_value_t cap;

            if (cap_from_name(argv[i + 1], &cap) == -1 ||
                cap < 0 || cap > last) {
                fprintf(stderr, "Invalid capability: %s\n", argv[i + 1]);
                goto error;
            }

            if (seen[cap]) {
                fprintf(stderr, "Duplicate capability: %s\n", argv[i + 1]);
                goto error;
            }

            seen[cap] = true;
            allowed[count++] = cap;
            i += 2;
        } else {
            fprintf(stderr, "Invalid option: %s\n", argv[i]);
            goto error;
        }
    }

    if (!have_uid || !have_gid || i >= argc - 1) {
        usage(argv[0]);
        goto error;
    }

    i++;

    if (argv[i][0] != '/') {
        fprintf(stderr, "Program path must be absolute\n");
        goto error;
    }

    free(seen);

    int result = run_sandbox(
        (uid_t)uid,
        (gid_t)gid,
        allowed,
        count,
        &argv[i],
        last
    );

    free(allowed);
    return result == 0 ? 0 : 1;

error:
    free(allowed);
    free(seen);
    return 1;
}
