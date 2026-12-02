#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <stdarg.h>

#include <sys/mount.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysctl.h>
#include <sys/user.h>
#include <sys/time.h>

#include "smp/sm_fan.h"
#include "smp/sm_kstuff.h"
#include "smp/sm_runtime.h"
#include "smp/sm_shellcore_hooks.h"
#include "smp/sm_shellcore_service.h"

#define APP_VERSION "1.5"
#define PAYLOAD_NAME "autokstuff.elf"
#define FAN_TARGET_PATH "/data/autokstuff/fan_target"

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

enum {
    SYSTEM_STATE_MGR_STATE_WORKING = 1000u,
};

extern int sceKernelSendNotificationRequest(int, notify_request_t*, size_t, int);
extern int sceKernelGetAppInfo(pid_t pid, app_info_t *info);
extern int kstuff_toggle(int option, int enable);
extern int sceKernelOpenEventFlag(void **handle, const char *name);
extern int sceKernelPollEventFlag(void *handle, uint64_t bit_pattern,
                                  unsigned int wait_mode, uint64_t *result_pattern);
extern int sceKernelCloseEventFlag(void *handle);
extern int sceLncUtilGetAppIdOfRunningBigApp(void);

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

#define NSFS_CONTROL_DEVICE "/dev/nsfsctl"
#define NSFS_IOCTL_CREATE_REDIRECT 0xC0406E00UL
#define NSFS_IOCTL_DELETE_REDIRECT 0xC0406E01UL
#define NSFS_REDIRECT_OVERLAY 1u
#define NSFS_REDIRECT_PLAIN 2u
#define NSFS_SCOPE_UNCONDITIONAL 0u
#define NSFS_BUDGET_BIGAPP 0
#define NSFS_MAX_DIRECTORY_DEPTH 64u

typedef struct {
    const char *source;
    const char *destination;
    uint64_t aux0;
    uint32_t type;
    uint32_t scope;
    int32_t budget_id;
    uint32_t reserved0;
    uint8_t opaque[0x18];
} nsfs_redirect_desc_t;

typedef struct {
    uint64_t reserved0;
    const char *destination;
    uint8_t zero[0x30];
} nsfs_delete_redirect_t;

_Static_assert(sizeof(nsfs_redirect_desc_t) == 0x40,
               "unexpected NSFS redirect descriptor size");
_Static_assert(sizeof(nsfs_delete_redirect_t) == 0x40,
               "unexpected NSFS delete descriptor size");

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
    mounted_path_t *app0_redirects;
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

static int create_nsfs_redirect(int fd, mounted_path_t **redirects,
                                const char *src, const char *dst,
                                uint32_t type) {
    nsfs_redirect_desc_t request = {0};
    request.source = src;
    request.destination = dst;
    request.type = type;
    request.scope = NSFS_SCOPE_UNCONDITIONAL;
    request.budget_id = NSFS_BUDGET_BIGAPP;

    if (ioctl(fd, NSFS_IOCTL_CREATE_REDIRECT, &request) != 0) {
        return -1;
    }
    if (remember_mount(redirects, dst) != 0) {
        nsfs_delete_redirect_t rollback = {0};
        rollback.destination = dst;
        ioctl(fd, NSFS_IOCTL_DELETE_REDIRECT, &rollback);
        errno = ENOMEM;
        return -1;
    }

    printf("[INFO] Created NSFS redirect %s -> %s\n", dst, src);
    return 0;
}

static int create_nsfs_child_redirects(int fd, mounted_path_t **redirects,
                                       const char *src_dir,
                                       const char *dst_dir,
                                       int source_root, unsigned depth) {
    if (depth >= NSFS_MAX_DIRECTORY_DEPTH) {
        errno = ELOOP;
        return -1;
    }

    DIR *dir = opendir(src_dir);
    if (!dir) {
        return -1;
    }

    int result = 0;
    int saved_errno = 0;
    struct dirent *entry;
    for (;;) {
        errno = 0;
        entry = readdir(dir);
        if (!entry) {
            if (errno != 0) {
                saved_errno = errno;
                result = -1;
            }
            break;
        }
        if (strcmp(entry->d_name, ".") == 0 ||
            strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        if (source_root &&
            (strcmp(entry->d_name, "fakelib") == 0 ||
             strcmp(entry->d_name, "fakelib2") == 0)) {
            continue;
        }

        char src[PATH_MAX];
        char dst[PATH_MAX];
        int src_len = snprintf(src, sizeof(src), "%s/%s", src_dir, entry->d_name);
        int dst_len = snprintf(dst, sizeof(dst), "%s/%s", dst_dir, entry->d_name);
        if (src_len < 0 || src_len >= sizeof(src) ||
            dst_len < 0 || dst_len >= sizeof(dst)) {
            saved_errno = ENAMETOOLONG;
            result = -1;
            break;
        }

        struct stat src_st;
        if (lstat(src, &src_st) != 0) {
            saved_errno = errno;
            result = -1;
            break;
        }

        if (S_ISREG(src_st.st_mode)) {
            if (create_nsfs_redirect(fd, redirects, src, dst,
                                     NSFS_REDIRECT_PLAIN) != 0) {
                saved_errno = errno;
                result = -1;
                break;
            }
            continue;
        }
        if (!S_ISDIR(src_st.st_mode)) {
            continue;
        }

        struct stat dst_st;
        if (stat(dst, &dst_st) == 0) {
            if (!S_ISDIR(dst_st.st_mode)) {
                saved_errno = ENOTDIR;
                result = -1;
                break;
            }
            if (create_nsfs_child_redirects(fd, redirects, src, dst, 0,
                                            depth + 1) != 0) {
                saved_errno = errno;
                result = -1;
                break;
            }
        } else if (errno == ENOENT) {
            if (create_nsfs_redirect(fd, redirects, src, dst,
                                     NSFS_REDIRECT_OVERLAY) != 0) {
                saved_errno = errno;
                result = -1;
                break;
            }
        } else {
            saved_errno = errno;
            result = -1;
            break;
        }
    }

    if (closedir(dir) != 0 && result == 0) {
        saved_errno = errno;
        result = -1;
    }
    if (result != 0) {
        errno = saved_errno ? saved_errno : EIO;
    }
    return result;
}

static void delete_nsfs_redirects(mounted_path_t **redirects) {
    if (!*redirects) {
        return;
    }

    int fd = open(NSFS_CONTROL_DEVICE, O_RDWR);
    if (fd < 0) {
        printf("[WARNING] Failed to open %s for redirect cleanup: %s\n",
               NSFS_CONTROL_DEVICE, strerror(errno));
    }
    mounted_path_t *redirect = *redirects;
    while (redirect) {
        mounted_path_t *next = redirect->next;
        if (fd >= 0) {
            nsfs_delete_redirect_t request = {0};
            request.destination = redirect->path;
            if (ioctl(fd, NSFS_IOCTL_DELETE_REDIRECT, &request) != 0 &&
                errno != ENOENT && errno != EINVAL) {
                printf("[WARNING] Failed to remove NSFS redirect %s: %s\n",
                       redirect->path, strerror(errno));
            }
        }
        free(redirect);
        redirect = next;
    }
    if (fd >= 0) {
        close(fd);
    }
    *redirects = NULL;
}

static int mount_app_root_backport(const char *sandbox_id, const char *backport_path,
                                   mounted_path_t **mounts,
                                   mounted_path_t **redirects) {
    char app0_path[PATH_MAX];
    int app0_len = snprintf(app0_path, sizeof(app0_path),
                            "/mnt/sandbox/%s/app0", sandbox_id);
    if (app0_len < 0 || app0_len >= sizeof(app0_path)) {
        errno = ENAMETOOLONG;
        return 0;
    }

    struct statfs app0_fs;
    if (statfs(app0_path, &app0_fs) == 0 &&
        strcmp(app0_fs.f_fstypename, "nsfs") == 0) {
        int fd = open(NSFS_CONTROL_DEVICE, O_RDWR);
        if (fd < 0) {
            printf("[WARNING] Failed to open %s: %s\n",
                   NSFS_CONTROL_DEVICE, strerror(errno));
            return 0;
        }

        int result = create_nsfs_child_redirects(
            fd, redirects, backport_path, app0_path, 1, 0);
        int redirect_errno = errno;
        close(fd);
        if (result != 0) {
            printf("[WARNING] Failed to create package backport redirects: %s\n",
                   strerror(redirect_errno));
            delete_nsfs_redirects(redirects);
            errno = redirect_errno;
            return 0;
        }

        int count = 0;
        for (mounted_path_t *redirect = *redirects;
             redirect; redirect = redirect->next) {
            count++;
        }
        return count;
    }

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

static void cleanup_game(backport_mounts_t *mounts) {
    // Drop redirects and the fakelib mount immediately so the sandbox can
    // be removed by the system. Leave the sandbox directory itself alone.
    delete_nsfs_redirects(&mounts->app0_redirects);

    if (mounts->fakelib_path) {
        printf("[INFO] Unmounting %s\n", mounts->fakelib_path);
        if (unmount(mounts->fakelib_path, 0) != 0) {
            printf("[WARNING] Failed to unmount %s: %s\n",
                   mounts->fakelib_path, strerror(errno));
        }
        free(mounts->fakelib_path);
    }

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

    const char *active_path = fake_path ? fake_path : backport_path;
    notify("%s is running, backporting from %s...", title_id,
           active_path && strncmp(active_path, "/data/", 6)
               ? "game sandbox" : "user data");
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
            sandbox_id, backport_path, &mounts->app0_paths,
            &mounts->app0_redirects);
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
static pid_t find_pid(const char *name, const char *alternate_name) {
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
        if ((!strcmp(name, ki_tdname) ||
             (alternate_name && !strcmp(alternate_name, ki_tdname))) &&
            ki_pid != mypid) {
            pid = ki_pid;
        }
    }

    free(buf);

    return pid;
}

pid_t find_pid_by_name(const char *name, bool exclude_self) {
    (void)exclude_self;
    return find_pid(name, NULL);
}

static pid_t find_shellcore_pid(void) {
    return find_pid("SceShellCore", "SceShellCore.elf");
}

static bool is_pid_shellcore(pid_t pid) {
    if (pid <= 0)
        return false;

    int mib[4] = {1, 14, 8, 0};
    size_t buf_size;
    if (sysctl(mib, 4, NULL, &buf_size, NULL, 0) != 0)
        return false;

    uint8_t *buf = malloc(buf_size);
    if (!buf)
        return false;

    if (sysctl(mib, 4, buf, &buf_size, NULL, 0) != 0) {
        free(buf);
        return false;
    }

    bool is_shellcore = false;
    for (uint8_t *ptr = buf; ptr < buf + buf_size;) {
        int ki_structsize = *(int *)ptr;
        pid_t ki_pid = *(pid_t *)&ptr[72];
        if (ki_pid == pid) {
            const char *ki_tdname = (const char *)&ptr[447];
            is_shellcore = strcmp(ki_tdname, "SceShellCore") == 0 ||
                           strcmp(ki_tdname, "SceShellCore.elf") == 0;
            break;
        }
        ptr += ki_structsize;
    }

    free(buf);
    return is_shellcore;
}

static volatile sig_atomic_t g_stop_requested;

static void on_stop_signal(int sig) {
    (void)sig;
    g_stop_requested = 1;
}

void install_signal_handlers(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_stop_signal;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGHUP, &sa, NULL);
    sa.sa_handler = SIG_IGN;
    sigaction(SIGPIPE, &sa, NULL);
}

bool should_stop_requested(void) {
    return g_stop_requested != 0;
}

static int parse_fan_target(const char *text, unsigned *target_c_out) {
    const char *cursor = text;
    char *end = NULL;
    unsigned long value;
    int fahrenheit = 0;

    while (*cursor == ' ' || *cursor == '\t' || *cursor == '\r' ||
           *cursor == '\n')
        cursor++;
    if (*cursor < '0' || *cursor > '9')
        return -1;

    errno = 0;
    value = strtoul(cursor, &end, 10);
    if (end == cursor || errno == ERANGE || value > 999ul)
        return -1;

    cursor = end;
    while (*cursor == ' ' || *cursor == '\t')
        cursor++;
    if (*cursor == 'F' || *cursor == 'f') {
        fahrenheit = 1;
        cursor++;
    } else if (*cursor == 'C' || *cursor == 'c') {
        cursor++;
    }
    while (*cursor == ' ' || *cursor == '\t' || *cursor == '\r' ||
           *cursor == '\n')
        cursor++;
    if (*cursor != '\0')
        return -1;

    if (fahrenheit) {
        if (value < 32ul)
            return -1;
        value = ((value - 32ul) * 5ul + 4ul) / 9ul;
    }

    *target_c_out = (unsigned)value;
    return 0;
}

static int read_fan_target(unsigned *target_c_out) {
    char text[32];
    int fd = open(FAN_TARGET_PATH, O_RDONLY);
    int count;
    int saved_errno;

    if (fd < 0)
        return -1;

    count = read(fd, text, sizeof(text) - 1);
    saved_errno = errno;
    close(fd);
    if (count < 0) {
        errno = saved_errno;
        return -1;
    }
    if (count == (int)sizeof(text) - 1) {
        errno = EMSGSIZE;
        return -1;
    }

    text[count] = '\0';
    if (parse_fan_target(text, target_c_out) != 0) {
        errno = EINVAL;
        return -1;
    }
    return 0;
}

static void apply_running_game_fan_target(const char *title_id) {
    unsigned target_c;

    if (read_fan_target(&target_c) != 0) {
        if (errno != ENOENT)
            printf("[WARNING] Failed to read fan target: %s\n", strerror(errno));
        return;
    }

    if (sm_fan_apply_game_target(title_id, target_c) == 0) {
        unsigned target_f = (target_c * 9u + 2u) / 5u + 32u;
        notify("%s fan target %uC/%uF", title_id, target_c, target_f);
    }
}


static time_t fan_target_sec(void) {
    struct stat st;

    if (stat(FAN_TARGET_PATH, &st) != 0) {
        return -1;
    }

    return st.st_mtim.tv_sec;
}

static void process_game(int option, pid_t pid, int delay, const char *title_id,
                         time_t fan_sec) {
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

    void *state_handle = NULL;
    uint64_t state_pattern = 0;
    int state_poll_warned = 0;
    if (fan_sec >= 0) {
        int open_ret = sceKernelOpenEventFlag(&state_handle, "SceSystemStateMgrInfo");
        if (open_ret != 0) {
            printf("[WARNING] sceKernelOpenEventFlag error %08x\n", open_ret);
            state_handle = NULL;
        } else if (sceKernelPollEventFlag(state_handle, 0xFFFF, 0x02,
                                          &state_pattern) != 0) {
            state_pattern = 0;
        }
    }

    int counter = 0;
    int fan_apply_pending = fan_sec >= 0;
    if (fan_apply_pending)
        printf("[INFO] %s fan target pending: game started\n", title_id);

    while (!should_stop_requested()) {
        struct kevent event;
        struct timespec tout = {1, 0};
        int nev = kevent(kq, NULL, 0, &event, 1,  &tout);

        if (nev < 0) {
            if (errno == EINTR)
                continue;
            printf("[WARNING] kevent wait failed: %s\n", strerror(errno));
            if (state_handle)
                sceKernelCloseEventFlag(state_handle);
            close(kq);
            return;
        }

        if (nev > 0 && event.fflags & NOTE_EXIT) {
            printf("[INFO] Process %d exited\n", pid);
            break;
        }

        if (nev == 0) {
            if (state_handle) {
                uint64_t pattern = 0;
                int poll_ret = sceKernelPollEventFlag(state_handle, 0xFFFF, 0x02,
                                                      &pattern);
                if (poll_ret == 0) {
                    if (pattern != state_pattern &&
                        (pattern & 0xFFFF) == SYSTEM_STATE_MGR_STATE_WORKING) {
                        printf("[INFO] %s fan target pending: system state working\n",
                               title_id);
                        fan_apply_pending = 1;
                    }
                    state_pattern = pattern;
                } else if (!state_poll_warned) {
                    printf("[WARNING] sceKernelPollEventFlag error %08x\n", poll_ret);
                    state_poll_warned = 1;
                }
            }

            if (fan_sec >= 0) {
                time_t sec = fan_target_sec();
                if (sec >= 0 && sec != fan_sec) {
                    printf("[INFO] %s fan target pending: %s timestamp changed\n",
                           title_id, FAN_TARGET_PATH);
                    fan_apply_pending = 1;
                }
                fan_sec = sec;
            }

            if (fan_apply_pending) {
                int app_id = sceLncUtilGetAppIdOfRunningBigApp();
                if (app_id > 0) {
                    apply_running_game_fan_target(title_id);
                    fan_apply_pending = 0;
                }
            }

            if (delay > 0 && counter >= 0 && ++counter == delay) {
                kstuff_toggle(option, 0);
                counter = -1;
            }
        }
    }

    if (state_handle)
        sceKernelCloseEventFlag(state_handle);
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

static int copy_game_title(char dest[10], const char *title_id) {
    if (!title_id || strnlen(title_id, 10) < 9)
        return 0;
    memcpy(dest, title_id, 9);
    dest[9] = '\0';
    return strncmp(dest, "PPSA", 4) == 0 || strncmp(dest, "CUSA", 4) == 0;
}

static backport_mounts_t *build_backport_mounts(pid_t child_pid, const char *title_id,
                                                const char *sandbox_id) {
    struct stat st;
    char fakelib_src_path[PATH_MAX];
    char backport_src_path[PATH_MAX];
    int has_fakelib = 0;
    int has_app_root = 0;

    if (stat("/data/autokstuff/backport.off", &st) == 0)
        return NULL;

    snprintf(fakelib_src_path, sizeof(fakelib_src_path),
             "/data/autokstuff/fakelib/%s.off", title_id);
    if (stat(fakelib_src_path, &st) == 0)
        return NULL;

    // Locate fakelib. Default order: sandbox, then /data. An enabled
    // backport's fakelib takes priority over both locations.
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

    if (!has_fakelib && !has_app_root)
        return NULL;

    return backport(child_pid, title_id,
                    has_fakelib ? fakelib_src_path : NULL,
                    has_app_root ? backport_src_path : NULL,
                    sandbox_id);
}

#define READY_BACKPORT_SLOTS 4

typedef struct ready_backport {
    int valid;
    char title_id[10];
    char sandbox_id[14];
    backport_mounts_t *mounts;
} ready_backport_t;

static pthread_mutex_t g_backport_mu = PTHREAD_MUTEX_INITIALIZER;
static ready_backport_t g_ready_backports[READY_BACKPORT_SLOTS];

static ready_backport_t *find_ready_backport_locked(const char *title_id) {
    for (int i = 0; i < READY_BACKPORT_SLOTS; i++) {
        if (g_ready_backports[i].valid &&
            strcmp(g_ready_backports[i].title_id, title_id) == 0)
            return &g_ready_backports[i];
    }
    return NULL;
}

static void store_ready_backport(const char *title_id, const char *sandbox_id,
                                 backport_mounts_t *mounts) {
    ready_backport_t replaced = {0};

    pthread_mutex_lock(&g_backport_mu);
    ready_backport_t *slot = find_ready_backport_locked(title_id);
    if (!slot) {
        for (int i = 0; i < READY_BACKPORT_SLOTS; i++) {
            if (!g_ready_backports[i].valid) {
                slot = &g_ready_backports[i];
                break;
            }
        }
    }
    if (!slot)
        slot = &g_ready_backports[0];
    if (slot->valid)
        replaced = *slot;

    memset(slot, 0, sizeof(*slot));
    slot->valid = 1;
    snprintf(slot->title_id, sizeof(slot->title_id), "%s", title_id);
    snprintf(slot->sandbox_id, sizeof(slot->sandbox_id), "%s", sandbox_id);
    slot->mounts = mounts;
    pthread_mutex_unlock(&g_backport_mu);

    if (replaced.valid && replaced.mounts && replaced.mounts != mounts)
        cleanup_game(replaced.mounts);
}

static int take_ready_backport(const char *title_id, char sandbox_id[14],
                               backport_mounts_t **mounts) {
    int found = 0;

    pthread_mutex_lock(&g_backport_mu);
    ready_backport_t *slot = find_ready_backport_locked(title_id);
    if (slot) {
        snprintf(sandbox_id, 14, "%s", slot->sandbox_id);
        *mounts = slot->mounts;
        memset(slot, 0, sizeof(*slot));
        found = 1;
    }
    pthread_mutex_unlock(&g_backport_mu);
    return found;
}

static char *read_whole_file(const char *path, size_t *size_out) {
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return NULL;

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_size < 0 || st.st_size > 1024 * 1024) {
        close(fd);
        return NULL;
    }

    size_t size = (size_t)st.st_size;
    char *data = malloc(size > 0 ? size : 1);
    if (!data) {
        close(fd);
        return NULL;
    }

    size_t done = 0;
    while (done < size) {
        ssize_t n = read(fd, data + done, size - done);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            free(data);
            close(fd);
            return NULL;
        }
        if (n == 0)
            break;
        done += (size_t)n;
    }
    close(fd);
    if (done != size) {
        free(data);
        return NULL;
    }

    *size_out = size;
    return data;
}

static int file_matches(const char *path, const char *data, size_t size) {
    size_t other_size = 0;
    char *other = read_whole_file(path, &other_size);
    if (!other)
        return 0;
    int same = other_size == size &&
               (size == 0 || memcmp(other, data, size) == 0);
    free(other);
    return same;
}

static int replace_file(const char *path, const char *data, size_t size) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0777);
    if (fd < 0)
        return -1;

    size_t done = 0;
    while (done < size) {
        ssize_t n = write(fd, data + done, size - done);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            close(fd);
            return -1;
        }
        done += (size_t)n;
    }
    if (close(fd) != 0)
        return -1;
    return 0;
}

static void sync_backport_appmeta(const char *title) {
    struct stat st;
    char path[PATH_MAX];

    if (stat("/data/autokstuff/backport.off", &st) == 0)
        return;
    snprintf(path, sizeof(path), "/data/autokstuff/fakelib/%s.off", title);
    if (stat(path, &st) == 0)
        return;
    snprintf(path, sizeof(path), "/data/autokstuff/backport/%s.override", title);
    if (stat(path, &st) != 0)
        return;

    snprintf(path, sizeof(path),
             "/data/autokstuff/backport/%s/sce_sys/param.json", title);
    size_t source_size = 0;
    char *source = read_whole_file(path, &source_size);
    if (!source)
        return;

    const char *destinations[] = {
        "/user/appmeta/%s/param.json",
        "/system_data/priv/appmeta/%s/param.json",
    };
    for (size_t i = 0; i < sizeof(destinations) / sizeof(destinations[0]); i++) {
        char dest[PATH_MAX];
        int dest_len = snprintf(dest, sizeof(dest), destinations[i], title);
        if (dest_len < 0 || dest_len >= (int)sizeof(dest))
            continue;
        if (file_matches(dest, source, source_size))
            continue;
        if (replace_file(dest, source, source_size) != 0) {
            printf("[WARNING] Failed to replace %s: %s\n", dest, strerror(errno));
            continue;
        }
        printf("[INFO] Replaced %s from backport param.json\n", dest);
    }
    free(source);
}

static int on_shellcore_launch(const char *title_id) {
    char title[10];
    if (!copy_game_title(title, title_id))
        return 0;
    printf("[INFO] Launch request for %s\n", title);
    sync_backport_appmeta(title);
    return 0;
}

static int on_shellcore_launch_failed(const char *title_id) {
    char title[10];
    char sandbox_id[14];
    backport_mounts_t *mounts = NULL;

    if (!copy_game_title(title, title_id))
        return 0;
    if (!take_ready_backport(title, sandbox_id, &mounts))
        return 0;
    printf("[INFO] Launch failed for %s, releasing backport\n", title);
    if (mounts)
        cleanup_game(mounts);
    return 0;
}

static int on_shellcore_sandbox_ready(const char *title_id) {
    char title[10];
    char sandbox_id[14];
    int sandbox_num;
    backport_mounts_t *mounts;

    if (!copy_game_title(title, title_id))
        return 0;

    sandbox_num = find_highest_sandbox_number(title);
    if (sandbox_num == -1) {
        printf("[WARNING] No sandbox found for %s\n", title);
        return ENOENT;
    }

    snprintf(sandbox_id, sizeof(sandbox_id), "%s_%03d", title, sandbox_num);
    mounts = build_backport_mounts(0, title, sandbox_id);
    store_ready_backport(title, sandbox_id, mounts);
    return 0;
}

static void kstuff_toggle_game(int option, pid_t child_pid, const char *title_id) {
    int do_kstuff_toggle = 1;
    char sandbox_id[14];
    backport_mounts_t *mounts = NULL;
    int prepared = take_ready_backport(title_id, sandbox_id, &mounts);

    if (!prepared) {
        int sandbox_num = find_highest_sandbox_number(title_id);
        if (sandbox_num == -1) {
            printf("[WARNING] No sandbox found for %s\n", title_id);
            return;
        }
        snprintf(sandbox_id, sizeof(sandbox_id), "%s_%03d", title_id, sandbox_num);
        mounts = build_backport_mounts(child_pid, title_id, sandbox_id);
    }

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

    if (do_kstuff_toggle) {
        notify("%s is running, auto disable kstuff in %ds...", title_id, delay);
        printf("[INFO] %s is running (pid %d) in sandbox %s, auto disable kstuff in %ds...\n", title_id, child_pid, sandbox_id, delay);
    }

    time_t sec = fan_target_sec();
    if (do_kstuff_toggle || mounts || sec >= 0)
        process_game(option, child_pid, delay, title_id, sec);

    if (mounts) {
        cleanup_game(mounts);
    }
}

static void handle_new_process(const struct kevent *event, pid_t *child_pid) {
    if (event->fflags & NOTE_CHILD) {
        *child_pid = event->ident;
    }

    if (event->fflags & NOTE_EXEC && *child_pid != -1 &&
        event->ident == *child_pid) {
        app_info_t appinfo = {0};
        if (sceKernelGetAppInfo(*child_pid, &appinfo) != 0) {
            *child_pid = -1;
            return;
        }

        char title_id[10] = {0};
        memcpy(title_id, appinfo.title_id, 9);

        // Check if it's a PPSA/CUSA game
        int option = strncmp(title_id, "PPSA", 4) == 0 ? 1 : (strncmp(title_id, "CUSA", 4) == 0 ? 2 : 0);
        if (!option) {
            *child_pid = -1;
            return;
        }

        kstuff_toggle_game(option, *child_pid, title_id);
        *child_pid = -1;
    }
}

static void refresh_shellcore_hooks(pid_t *shellcore_pid) {
    if (is_pid_shellcore(*shellcore_pid))
        return;

    pid_t current_shellcore_pid = find_shellcore_pid();
    if (current_shellcore_pid > 0 &&
        current_shellcore_pid != *shellcore_pid) {
        printf("[INFO] ShellCore pid changed from %d to %d, refreshing hooks\n",
               *shellcore_pid, current_shellcore_pid);
        if (sm_shellcore_hooks_refresh()) {
            *shellcore_pid = current_shellcore_pid;
        } else {
            printf("[WARNING] ShellCore hook refresh failed\n");
        }
    }
}

int main() {
    syscall(SYS_thr_set_name, -1, PAYLOAD_NAME);

    int pid;
    while ((pid = find_pid(PAYLOAD_NAME, NULL)) > 0) {
        if (kill(pid, SIGKILL)) {
            return -1;
        }
        printf("[INFO] Killed old instance\n");
        sleep(1);
    }

    pid_t syscore_pid = find_pid("SceSysCore.elf", NULL);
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

    install_signal_handlers();

    notify("autokstuff v" APP_VERSION " By SunnyQeen");
    printf("[INFO] Monitoring SceSysCore.elf (pid %d) for game launches...\n", syscore_pid);

    static const sm_shellcore_service_callbacks_t shellcore_callbacks = {
        .on_launch = on_shellcore_launch,
        .on_launch_failed = on_shellcore_launch_failed,
        .on_sandbox_ready = on_shellcore_sandbox_ready,
    };

    printf("[INFO] Waiting for kstuff before starting ShellCore service...\n");
    while (!sm_kstuff_is_loaded() && !should_stop_requested()) {
        sleep(1);
    }

    if (should_stop_requested()) {
        close(kq);
        return 0;
    }

    printf("[INFO] kstuff loaded, starting ShellCore service\n");
    sm_shellcore_service_set_callbacks(&shellcore_callbacks);
    if (!sm_shellcore_service_start()) {
        printf("[WARNING] ShellCore backport service failed to start: %s\n",
               strerror(errno));
    }
    if (!sm_shellcore_hooks_start()) {
        printf("[WARNING] ShellCore hook failed to start: %s\n",
               strerror(errno));
    }

    pid_t shellcore_pid = find_shellcore_pid();
    pid_t child_pid = -1;

    while (!should_stop_requested()) {
        struct kevent event;
        int nev = kevent(kq, NULL, 0, &event, 1, NULL);

        if (nev < 0) {
            if (errno == EINTR)
                continue;
            perror("kevent");
            continue;
        }

        if (nev == 0) continue;
        handle_new_process(&event, &child_pid);
        if (event.fflags & NOTE_EXEC)
            refresh_shellcore_hooks(&shellcore_pid);
    }

    printf("[INFO] Shutdown requested, stopping ShellCore hook and service\n");
    sm_shellcore_hooks_stop();
    sm_shellcore_service_stop();
    close(kq);
    return 0;
}

