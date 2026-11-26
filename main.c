#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <stdarg.h>

#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysctl.h>
#include <sys/user.h>
#include <sys/time.h>

#define APP_VERSION "1.5"
#define PAYLOAD_NAME "autokstuff.elf"

typedef struct notify_request {
    char unused[45];
    char message[3075];
} notify_request_t;

typedef struct app_info {
    uint32_t app_id;
    uint64_t unknown1;
    char title_id[14];
    char unknown2[0x3c];
} app_info_t;

extern int sceKernelSendNotificationRequest(int, notify_request_t*, size_t, int);
extern int sceKernelGetAppInfo(pid_t pid, app_info_t *info);
extern int kstuff_toggle(int option, int enable);

static void notify(const char* fmt, ...) {
    notify_request_t req = {};
    va_list args;
    va_start(args, fmt);
    vsnprintf(req.message, sizeof(req.message) - 1, fmt, args);
    va_end(args);
    sceKernelSendNotificationRequest(0, &req, sizeof(req), 0);
}

// backpork
#define IOVEC_ENTRY(x) {x ? (char *)x : 0, x ? strlen(x) + 1 : 0}
#define IOVEC_SIZE(x) (sizeof(x) / sizeof(struct iovec))

static int cleanup_directory(const char *path) {
    DIR *d = opendir(path);
    if (!d) {
        return -1;
    }

    int result = 0;
    struct dirent *entry;

    while ((entry = readdir(d)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }

        char full_path[PATH_MAX];
        int path_len = snprintf(full_path, sizeof(full_path), "%s/%s", path, entry->d_name);
        if (path_len < 0 || path_len >= sizeof(full_path)) {
            result = -1;
            break;
        }

        struct stat st;
        if (stat(full_path, &st) != 0) {
            result = -1;
            break;
        }

        if (S_ISDIR(st.st_mode)) {
            if (cleanup_directory(full_path) != 0) {
                result = -1;
                break;
            }
        }
        // Skip files (don't delete them)
    }

    closedir(d);

    if (result == 0) {
        result = rmdir(path);
    }

    return result;
}

static int mount2(const char *src, const char *dst, const char *type) {
    struct iovec iov[] = {
        IOVEC_ENTRY("fstype"),
        IOVEC_ENTRY(type),
        IOVEC_ENTRY("from"),
        IOVEC_ENTRY(src),
        IOVEC_ENTRY("fspath"),
        IOVEC_ENTRY(dst),
    };

    return nmount(iov, IOVEC_SIZE(iov), 0);
}

static int mount_nullfs(const char *src, const char *dst) {
    struct iovec iov[] = {
        IOVEC_ENTRY("fstype"),
        IOVEC_ENTRY("nullfs"),
        IOVEC_ENTRY("target"),
        IOVEC_ENTRY(src),
        IOVEC_ENTRY("fspath"),
        IOVEC_ENTRY(dst),
    };

    return nmount(iov, IOVEC_SIZE(iov), 0);
}

typedef struct mounted_path {
    char path[PATH_MAX];
    struct mounted_path *next;
} mounted_path_t;

typedef struct backport_mounts {
    char *fakelib_path;
    mounted_path_t *app0_paths;
} backport_mounts_t;

static int remember_mount(mounted_path_t **mounts, const char *path) {
    mounted_path_t *mount = malloc(sizeof(*mount));
    if (!mount) {
        return -1;
    }

    int path_len = snprintf(mount->path, sizeof(mount->path), "%s", path);
    if (path_len < 0 || path_len >= sizeof(mount->path)) {
        free(mount);
        return -1;
    }

    mount->next = *mounts;
    *mounts = mount;
    return 0;
}

static int mount_app_root_backport(const char *sandbox_id, const char *backport_path,
                                   mounted_path_t **mounts) {
    DIR *dir = opendir(backport_path);
    if (!dir) {
        printf("[WARNING] Failed to open backport directory %s: %s\n",
               backport_path, strerror(errno));
        return 0;
    }

    int mounted_count = 0;
    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        if (strcmp(entry->d_name, "fakelib") == 0) {
            continue;
        }

        char src[PATH_MAX];
        char dst[PATH_MAX];
        int src_len = snprintf(src, sizeof(src), "%s/%s", backport_path, entry->d_name);
        int dst_len = snprintf(dst, sizeof(dst), "/mnt/sandbox/%s/app0/%s",
                               sandbox_id, entry->d_name);
        if (src_len < 0 || src_len >= sizeof(src) ||
            dst_len < 0 || dst_len >= sizeof(dst)) {
            printf("[WARNING] Backport path is too long: %s\n", entry->d_name);
            continue;
        }

        struct stat src_st;
        struct stat dst_st;
        if (stat(src, &src_st) != 0) {
            printf("[WARNING] Failed to stat backport source %s: %s\n",
                   src, strerror(errno));
            continue;
        }
        if (stat(dst, &dst_st) != 0) {
            printf("[WARNING] Backport destination does not exist: %s\n", dst);
            continue;
        }

        const char *type = NULL;
        int res;
        if (S_ISDIR(src_st.st_mode) && S_ISDIR(dst_st.st_mode)) {
            type = "unionfs";
            res = mount2(src, dst, type);
        } else if (S_ISREG(src_st.st_mode) && S_ISREG(dst_st.st_mode)) {
            type = "nullfs";
            res = mount_nullfs(src, dst);
        } else {
            printf("[WARNING] Backport source and destination types do not match: %s -> %s\n",
                   src, dst);
            continue;
        }

        if (res != 0) {
            printf("[WARNING] Failed to mount %s with %s on %s (errno: %d, %s)\n",
                   src, type, dst, errno, strerror(errno));
            continue;
        }

        if (remember_mount(mounts, dst) != 0) {
            printf("[WARNING] Failed to track mount %s; unmounting it\n", dst);
            unmount(dst, MNT_FORCE);
            continue;
        }

        mounted_count++;
        printf("[INFO] Mounted backport %s with %s on %s\n", src, type, dst);
    }

    closedir(dir);
    return mounted_count;
}


static char *mount_fakelibs(const char *sandbox_id, const char *fake_path, pid_t pid, char *random_folder) {
    struct stat st;
    if (stat(fake_path, &st) != 0) {
        printf("[WARNING] stat on %s failed (errno: %d, %s)\n", fake_path, errno, strerror(errno));
        return NULL;
    }

    char *fake_mount_path = (char *)malloc(PATH_MAX + 1);
    if (!fake_mount_path) {
        return NULL;
    }

    snprintf(fake_mount_path, PATH_MAX + 1, "/mnt/sandbox/%s/%s/common/lib", sandbox_id, random_folder);

    int res = mount2(fake_path, fake_mount_path, "unionfs");
    if (res != 0) {
        printf("[WARNING] mount_unionfs failed: %d (errno: %d, %s)\n", res, errno, strerror(errno));
        unmount(fake_mount_path, MNT_FORCE);
        free(fake_mount_path);
        return NULL;
    }

    printf("[INFO] Mounted fakelibs from %s to %s\n", fake_path, fake_mount_path);
    return fake_mount_path;
}

static void cleanup_game(pid_t pid, const char *sandbox_id, backport_mounts_t *mounts) {
    (void)pid;

    // app_root overlay mounts must be removed as soon as the game exits so they do not
    // interfere with the system tearing down app0.
    mounted_path_t *mount = mounts->app0_paths;
    while (mount) {
        mounted_path_t *next = mount->next;
        printf("[INFO] Unmounting %s\n", mount->path);
        if (unmount(mount->path, 0) != 0) {
            printf("[WARNING] Failed to unmount %s: %s\n",
                   mount->path, strerror(errno));
        }
        free(mount);
        mount = next;
    }

    // Wait for sandbox to be cleaned up by the system
    char sandbox_app0[PATH_MAX];
    snprintf(sandbox_app0, sizeof(sandbox_app0), "/mnt/sandbox/%s/app0", sandbox_id);
    printf("[INFO] Waiting for sandbox cleanup: %s\n", sandbox_app0);

    int wait_count = 0;
    struct stat sandbox_st;
    while (stat(sandbox_app0, &sandbox_st) == 0 && wait_count < 30) {
        sleep(1);
        wait_count++;
        if (wait_count % 5 == 0) {
            printf("[DEBUG] Still waiting for sandbox cleanup... (%d seconds)\n", wait_count);
        }
    }

    if (stat(sandbox_app0, &sandbox_st) == 0) {
        printf("[WARNING] Sandbox still exists after 30 seconds, proceeding anyway\n");
    } else {
        printf("[INFO] Sandbox cleaned up after %d seconds\n", wait_count);
    }

    // Unmount the fakelibs.
    if (mounts->fakelib_path) {
        printf("[INFO] Unmounting %s\n", mounts->fakelib_path);
        if (unmount(mounts->fakelib_path, 0) != 0) {
            printf("[WARNING] Failed to unmount %s: %s\n",
                   mounts->fakelib_path, strerror(errno));
        }
        free(mounts->fakelib_path);
    }

    // Remove the entire sandbox directory
    char sandbox_dir[PATH_MAX];
    snprintf(sandbox_dir, sizeof(sandbox_dir), "/mnt/sandbox/%s", sandbox_id);
    printf("[INFO] Removing directory %s\n", sandbox_dir);
    if (cleanup_directory(sandbox_dir) == 0) {
        //notify("Backport directory removed successfully.");
        printf("[INFO] Backport directory removed successfully\n");
    } else {
        notify("Backport directory failed to remove");
        printf("[WARNING] Failed to remove directory: %s\n", strerror(errno));
    }

    free(mounts);
    printf("[INFO] Cleanup finished.\n");
}

static char* find_random_folder(const char* sandbox_id) {
    char base_path[PATH_MAX];
    snprintf(base_path, sizeof(base_path), "/mnt/sandbox/%s", sandbox_id);

    DIR* dir = opendir(base_path);
    if (!dir) {
        printf("[WARNING] Failed to open directory: %s\n", base_path);
        return NULL;
    }

    struct dirent* entry;
    while ((entry = readdir(dir))) {
        if (entry->d_name[0] == '.') {
            continue;
        }

        char full_path[PATH_MAX];
        snprintf(full_path, sizeof(full_path), "%s/%s/common/lib", base_path, entry->d_name);

        struct stat st;
        if (stat(full_path, &st) == 0 && S_ISDIR(st.st_mode)) {
            closedir(dir);
            printf("[DEBUG] Found random folder: %s in sandbox %s\n", entry->d_name, sandbox_id);
            return strdup(entry->d_name);
        }
    }

    closedir(dir);
    printf("[WARNING] No random folder found in %s\n", base_path);
    return NULL;
}

static backport_mounts_t* backport(int child_pid, const char* title_id,
                                   const char* fake_path, const char* backport_path,
                                   const char* sandbox_id) {
    char* random_folder = NULL;
    if (fake_path) {
        random_folder = find_random_folder(sandbox_id);
        if (!random_folder) {
            printf("[WARNING] Failed to find random folder for %s\n", title_id);
            fake_path = NULL;
        }
    }

    notify("%s is running, backporting from %s...", title_id,
           strncmp(fake_path, "/data/", 6) ? "game sandbox" : "user data");
    printf("[INFO] %s is running (pid %d) in sandbox %s, backporting...\n", title_id, child_pid, sandbox_id);

    backport_mounts_t *mounts = calloc(1, sizeof(*mounts));
    if (!mounts) {
        free(random_folder);
        return NULL;
    }

    if (fake_path) {
        mounts->fakelib_path = mount_fakelibs(
            sandbox_id, fake_path, child_pid, random_folder);
    }
    int app_root_mount_count = 0;
    if (backport_path) {
        app_root_mount_count = mount_app_root_backport(
            sandbox_id, backport_path, &mounts->app0_paths);
    }

    if (mounts->fakelib_path || app_root_mount_count > 0) {
        notify("Backport successful");
        printf("[INFO] Backport successful\n");
    } else {
        free(mounts);
        mounts = NULL;
    }

    free(random_folder);
    return mounts;
}

// from john-tornblom
static pid_t find_pid(const char *name) {
    int mib[4] = {1, 14, 8, 0};
    pid_t mypid = getpid();
    pid_t pid = -1;
    size_t buf_size;
    uint8_t *buf;

    if (sysctl(mib, 4, 0, &buf_size, 0, 0)) {
        return -1;
    }

    if (!(buf = malloc(buf_size))) {
        return -1;
    }

    if (sysctl(mib, 4, buf, &buf_size, 0, 0)) {
        free(buf);
        return -1;
    }

    for (uint8_t *ptr = buf; ptr < (buf + buf_size);) {
        int ki_structsize = *(int *)ptr;
        pid_t ki_pid = *(pid_t *)&ptr[72];
        char *ki_tdname = (char *)&ptr[447];

        ptr += ki_structsize;
        if (!strcmp(name, ki_tdname) && ki_pid != mypid) {
            pid = ki_pid;
        }
    }

    free(buf);

    return pid;
}

static void process_game(int option, pid_t pid, int delay) {
    int kq = kqueue();
    if (kq == -1) {
        perror("kqueue");
        return;
    }

    struct kevent kev;
    EV_SET(&kev, pid, EVFILT_PROC, EV_ADD | EV_ENABLE | EV_CLEAR, NOTE_EXIT, 0, NULL);

    int ret = kevent(kq, &kev, 1, NULL, 0, NULL);
    if (ret == -1) {
        printf("[WARNING] kevent registration failed for pid %d: %s\n", pid, strerror(errno));
        close(kq);
        sleep(3);
        return;
    }

    printf("[INFO] Waiting for pid %d to exit...\n", pid);

    int counter = 0;
    while (1) {
        struct kevent event;
        struct timespec tout = {1, 0};
        int nev = kevent(kq, NULL, 0, &event, 1,  &tout);

        if (nev < 0) {
            printf("[WARNING] kevent wait failed: %s\n", strerror(errno));
            close(kq);
            return;
        }

        if (nev > 0 && event.fflags & NOTE_EXIT) {
            printf("[INFO] Process %d exited\n", pid);
            break;
        }

        if (nev == 0 && delay > 0) {
          if(counter >= 0 && ++counter == delay) {
            kstuff_toggle(option, 0);
            counter = -1;
          }
        }
    }

    close(kq);
    if (delay > 0) {
        kstuff_toggle(option, 1);
    }
}

static int find_highest_sandbox_number(const char* title_id) {
    char base_path[PATH_MAX];
    int highest = -1;

    for (int i = 0; i < 1000; i++) {
        snprintf(base_path, sizeof(base_path), "/mnt/sandbox/%s_%03d", title_id, i);

        struct stat st;
        if (stat(base_path, &st) == 0 && S_ISDIR(st.st_mode)) {
            highest = i;
        } else {
            break;
        }
    }

    return highest;
}

static void kstuff_toggle_game(int option, pid_t child_pid, const char *title_id) {
    int do_kstuff_toggle = 1;
    int do_backport = 1;

    // Find highest sandbox number
    int sandbox_num = find_highest_sandbox_number(title_id);
    if (sandbox_num == -1) {
        printf("[WARNING] No sandbox found for %s\n", title_id);
        return;
    }

    // Build sandbox_id
    char sandbox_id[14];
    snprintf(sandbox_id, sizeof(sandbox_id), "%s_%03d", title_id, sandbox_num);

    // Check if autokstuff exists
    char autokstuff_src_path[PATH_MAX];
    snprintf(autokstuff_src_path, sizeof(autokstuff_src_path), "/mnt/sandbox/%s/app0/autokstuff", sandbox_id);
    struct stat st;
    if (stat(autokstuff_src_path, &st) != 0) {
        snprintf(autokstuff_src_path, sizeof(autokstuff_src_path), "/data/autokstuff/%s", title_id);
        if (stat(autokstuff_src_path, &st) != 0) {
            do_kstuff_toggle = 0;
        }
    }

    int delay = 0;
    int fd = open(autokstuff_src_path, O_RDONLY);
    if (fd != -1) {
      #define READ_SIZE_MAX 32
      char buf[READ_SIZE_MAX];
      int ret = read(fd, buf, READ_SIZE_MAX - 1);
      buf[ret > 0 ? ret : 0] = 0;
      delay = atoi(buf);
      close(fd);
    }
    if (delay <= 0) {
        do_kstuff_toggle = 0;
    }

    char fakelib_src_path[PATH_MAX];
    char backport_src_path[PATH_MAX];
    int has_fakelib = 0;
    int has_app_root = 0;

    // Disable switches check
    if (stat("/data/autokstuff/backport.off", &st) == 0) {
        do_backport = 0;
    }
    if (do_backport) {
        snprintf(fakelib_src_path, sizeof(fakelib_src_path),
                 "/data/autokstuff/fakelib/%s.off", title_id);
        if (stat(fakelib_src_path, &st) == 0) {
            do_backport = 0;
        }
    }

    // Locate fakelib. Default order: sandbox, then /data. An enabled
    // backport's fakelib takes priority over both locations.
    if (do_backport) {
        snprintf(fakelib_src_path, sizeof(fakelib_src_path),
                 "/data/autokstuff/fakelib/%s.override", title_id);
        int data_first = (stat(fakelib_src_path, &st) == 0);

        snprintf(backport_src_path, sizeof(backport_src_path),
                 "/data/autokstuff/backport/%s.override", title_id);
        int backport_enabled = (stat(backport_src_path, &st) == 0);

        snprintf(backport_src_path, sizeof(backport_src_path),
                 "/data/autokstuff/backport/%s", title_id);
        has_app_root = (backport_enabled &&
                        stat(backport_src_path, &st) == 0 &&
                        S_ISDIR(st.st_mode));

        // An enabled backport's own fakelib takes priority over all other
        // fakelib locations.
        if (has_app_root) {
            snprintf(fakelib_src_path, sizeof(fakelib_src_path),
                     "%s/fakelib", backport_src_path);
            has_fakelib = (stat(fakelib_src_path, &st) == 0 &&
                           S_ISDIR(st.st_mode));
        }

        for (int i = 0; i < 2 && !has_fakelib; i++) {
            if ((i == 0) == data_first)
                snprintf(fakelib_src_path, sizeof(fakelib_src_path),
                         "/data/autokstuff/fakelib/%s", title_id);
            else
                snprintf(fakelib_src_path, sizeof(fakelib_src_path),
                         "/mnt/sandbox/%s/app0/fakelib", sandbox_id);
            has_fakelib = (stat(fakelib_src_path, &st) == 0 &&
                           S_ISDIR(st.st_mode));
        }

        if (!has_fakelib && !has_app_root) {
            do_backport = 0;
        }
    }

    backport_mounts_t *mounts = NULL;

    if (do_backport) {
        mounts = backport(child_pid, title_id,
                          has_fakelib ? fakelib_src_path : NULL,
                          has_app_root ? backport_src_path : NULL,
                          sandbox_id);
    }

    if (do_kstuff_toggle) {
        notify("%s is running, auto disable kstuff in %ds...", title_id, delay);
        printf("[INFO] %s is running (pid %d) in sandbox %s, auto disable kstuff in %ds...\n", title_id, child_pid, sandbox_id, delay);
    }

    if (do_kstuff_toggle || do_backport) {
        process_game(option, child_pid, delay);
    }

    if (do_backport && mounts) {
        cleanup_game(child_pid, sandbox_id, mounts);
    }
}

int main() {
    syscall(SYS_thr_set_name, -1, PAYLOAD_NAME);

    int pid;
    while ((pid = find_pid(PAYLOAD_NAME)) > 0) {
        if (kill(pid, SIGKILL)) {
            return -1;
        }
        printf("[INFO] Killed old instance\n");
        sleep(1);
    }

    pid_t syscore_pid = find_pid("SceSysCore.elf");
    if (syscore_pid == -1) {
        printf("[WARNING] Failed to find SceSysCore.elf pid\n");
        return -1;
    }

    int kq = kqueue();
    if (kq == -1) {
        perror("kqueue");
        return -1;
    }

    struct kevent kev;
    EV_SET(&kev, syscore_pid, EVFILT_PROC, EV_ADD | EV_ENABLE | EV_CLEAR,
           NOTE_FORK | NOTE_EXEC | NOTE_TRACK, 0, NULL);

    int ret = kevent(kq, &kev, 1, NULL, 0, NULL);
    if (ret == -1) {
        perror("kevent");
        close(kq);
        return -1;
    }

    notify("autokstuff v" APP_VERSION " By SunnyQeen");
    printf("[INFO] Monitoring SceSysCore.elf (pid %d) for game launches...\n", syscore_pid);

    pid_t child_pid = -1;

    while (1) {
        struct kevent event;
        int nev = kevent(kq, NULL, 0, &event, 1, NULL);

        if (nev < 0) {
            perror("kevent");
            continue;
        }

        if (nev == 0) continue;

        if (event.fflags & NOTE_CHILD) {
            child_pid = event.ident;
        }

        if (event.fflags & NOTE_EXEC && child_pid != -1 && event.ident == child_pid) {
            app_info_t appinfo = {0};
            if (sceKernelGetAppInfo(child_pid, &appinfo) != 0) {
                child_pid = -1;
                continue;
            }

            char title_id[10] = {0};
            memcpy(title_id, appinfo.title_id, 9);

            // Check if it's a PPSA/CUSA game
            int option = strncmp(title_id, "PPSA", 4) == 0 ? 1 : (strncmp(title_id, "CUSA", 4) == 0 ? 2 : 0);
            if (!option) {
                child_pid = -1;
                continue;
            }

            kstuff_toggle_game(option, child_pid, title_id);
            child_pid = -1;
        }
    }

    close(kq);
    return 0;
}

