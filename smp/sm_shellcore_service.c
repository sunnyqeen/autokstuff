#include <errno.h>
#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <sys/socket.h>
#include <sys/un.h>

#include "sm_shellcore_protocol.h"
#include "sm_shellcore_service.h"

_Static_assert(sizeof(sm_shellcore_request_t) == SM_SHELLCORE_REQUEST_SIZE,
               "unexpected ShellCore request size");
_Static_assert(offsetof(sm_shellcore_request_t, title_id) == 8,
               "unexpected ShellCore request title id offset");
_Static_assert(sizeof(sm_shellcore_response_t) == SM_SHELLCORE_RESPONSE_SIZE,
               "unexpected ShellCore response size");
_Static_assert(sizeof(SM_SHELLCORE_SOCKET_PATH) <=
                   sizeof(((struct sockaddr_un *)0)->sun_path),
               "ShellCore socket path is too long");

typedef struct {
  pthread_t thread;
  pthread_mutex_t mutex;
  bool started;
  bool stop_requested;
  int listen_fd;
  int client_fd;
  // launchApp reports the title. The later sandbox hook does not.
  char pending_title_id[SM_SHELLCORE_REQUEST_TITLE_ID_SIZE];
  bool sandbox_ready_handled;
  sm_shellcore_service_callbacks_t callbacks;
} shellcore_service_state_t;

static shellcore_service_state_t g_service = {
    .mutex = PTHREAD_MUTEX_INITIALIZER,
    .listen_fd = -1,
    .client_fd = -1,
};

static bool copy_title_id(char *dest, size_t dest_size, const char *title_id) {
  size_t length;
  if (!title_id)
    return false;
  length = strnlen(title_id, dest_size);
  if (length == 0 || length >= dest_size)
    return false;
  memset(dest, 0, dest_size);
  memcpy(dest, title_id, length);
  return true;
}

static bool read_full(int fd, void *buffer, size_t size) {
  uint8_t *out = buffer;
  size_t done = 0;
  while (done < size) {
    ssize_t n = read(fd, out + done, size - done);
    if (n == 0)
      return false;
    if (n < 0) {
      if (errno == EINTR)
        continue;
      return false;
    }
    done += (size_t)n;
  }
  return true;
}

static bool write_full(int fd, const void *buffer, size_t size) {
  const uint8_t *in = buffer;
  size_t done = 0;
  while (done < size) {
    ssize_t n = write(fd, in + done, size - done);
    if (n < 0) {
      if (errno == EINTR)
        continue;
      return false;
    }
    done += (size_t)n;
  }
  return true;
}

static bool client_active(int fd) {
  bool active;
  pthread_mutex_lock(&g_service.mutex);
  active = !g_service.stop_requested && g_service.client_fd == fd;
  pthread_mutex_unlock(&g_service.mutex);
  return active;
}

static int handle_launch_request(const char *title_id) {
  sm_shellcore_title_fn callback;
  char title[SM_SHELLCORE_REQUEST_TITLE_ID_SIZE];

  if (!copy_title_id(title, sizeof(title), title_id))
    return EINVAL;

  pthread_mutex_lock(&g_service.mutex);
  memcpy(g_service.pending_title_id, title, sizeof(g_service.pending_title_id));
  g_service.sandbox_ready_handled = false;
  callback = g_service.callbacks.on_launch;
  pthread_mutex_unlock(&g_service.mutex);

  printf("[INFO] ShellCore launch request: %s\n", title);
  return callback ? callback(title) : 0;
}

static int handle_launch_failed_request(const char *title_id) {
  sm_shellcore_title_fn callback;
  char title[SM_SHELLCORE_REQUEST_TITLE_ID_SIZE];

  if (!title_id || title_id[0] == '\0')
    return 0;
  if (!copy_title_id(title, sizeof(title), title_id))
    return EINVAL;

  pthread_mutex_lock(&g_service.mutex);
  if (strcmp(g_service.pending_title_id, title) == 0) {
    g_service.pending_title_id[0] = '\0';
    g_service.sandbox_ready_handled = false;
  }
  callback = g_service.callbacks.on_launch_failed;
  pthread_mutex_unlock(&g_service.mutex);

  printf("[INFO] ShellCore launch failed: %s\n", title);
  return callback ? callback(title) : 0;
}

static int handle_sandbox_ready_request(const char *title_id) {
  sm_shellcore_title_fn callback;
  char effective[SM_SHELLCORE_REQUEST_TITLE_ID_SIZE];
  int status;

  pthread_mutex_lock(&g_service.mutex);
  effective[0] = '\0';
  if (!copy_title_id(effective, sizeof(effective), title_id))
    copy_title_id(effective, sizeof(effective), g_service.pending_title_id);
  if (effective[0] == '\0' ||
      (g_service.sandbox_ready_handled &&
       strcmp(g_service.pending_title_id, effective) == 0)) {
    pthread_mutex_unlock(&g_service.mutex);
    return 0;
  }
  callback = g_service.callbacks.on_sandbox_ready;
  pthread_mutex_unlock(&g_service.mutex);

  printf("[INFO] ShellCore sandbox ready: %s\n", effective);
  status = callback ? callback(effective) : 0;
  if (status == 0) {
    pthread_mutex_lock(&g_service.mutex);
    if (g_service.pending_title_id[0] == '\0' ||
        strcmp(g_service.pending_title_id, effective) == 0)
      g_service.sandbox_ready_handled = true;
    pthread_mutex_unlock(&g_service.mutex);
  }
  return status;
}

static void handle_client(int fd) {
  sm_shellcore_request_t request;
  sm_shellcore_response_t response;

  if (!client_active(fd))
    return;
  if (!read_full(fd, &request, sizeof(request)))
    return;
  if (!client_active(fd))
    return;

  if (request.magic != SM_SHELLCORE_PROTOCOL_MAGIC ||
      request.version != SM_SHELLCORE_PROTOCOL_VERSION ||
      ((request.operation == SM_SHELLCORE_REQUEST_LAUNCH ||
        request.operation == SM_SHELLCORE_REQUEST_LAUNCH_FAILED ||
        request.operation == SM_SHELLCORE_REQUEST_SANDBOX_READY) &&
       strnlen(request.title_id, sizeof(request.title_id)) ==
           sizeof(request.title_id))) {
    response.status = EPROTO;
  } else if (request.operation == SM_SHELLCORE_REQUEST_LAUNCH) {
    response.status = handle_launch_request(request.title_id);
  } else if (request.operation == SM_SHELLCORE_REQUEST_LAUNCH_FAILED) {
    response.status = handle_launch_failed_request(request.title_id);
  } else if (request.operation == SM_SHELLCORE_REQUEST_SANDBOX_READY) {
    response.status = handle_sandbox_ready_request(request.title_id);
  } else {
    response.status = ENOTSUP;
  }

  if (client_active(fd))
    (void)write_full(fd, &response, sizeof(response));
}

static int open_listener(void) {
  int fd = socket(AF_UNIX, SOCK_STREAM, 0);
  struct sockaddr_un address;

  if (fd < 0)
    return -1;

  memset(&address, 0, sizeof(address));
  address.sun_family = AF_UNIX;
  memcpy(address.sun_path, SM_SHELLCORE_SOCKET_PATH,
         sizeof(SM_SHELLCORE_SOCKET_PATH));
  (void)unlink(SM_SHELLCORE_SOCKET_PATH);
  if (bind(fd, (struct sockaddr *)&address, sizeof(address)) != 0 ||
      listen(fd, 4) != 0) {
    int saved = errno;
    close(fd);
    (void)unlink(SM_SHELLCORE_SOCKET_PATH);
    errno = saved;
    return -1;
  }
  return fd;
}

// Publish a new listener. The previous fd is closed only when it is still the
// service listener, so a concurrent stop cannot be double-closed.
static bool replace_listener(int *listen_fd) {
  int fd = open_listener();
  int previous = -1;

  if (fd < 0) {
    printf("[WARNING] ShellCore listener restore failed: %s\n", strerror(errno));
    return false;
  }

  pthread_mutex_lock(&g_service.mutex);
  if (g_service.stop_requested) {
    pthread_mutex_unlock(&g_service.mutex);
    close(fd);
    (void)unlink(SM_SHELLCORE_SOCKET_PATH);
    return false;
  }
  if (g_service.listen_fd == *listen_fd)
    previous = g_service.listen_fd;
  g_service.listen_fd = fd;
  *listen_fd = fd;
  pthread_mutex_unlock(&g_service.mutex);

  if (previous >= 0)
    close(previous);
  return true;
}

static void *service_thread_main(void *arg) {
  int listen_fd = g_service.listen_fd;
  (void)arg;

  while (1) {
    int client;
    struct timeval timeout = {.tv_sec = 2, .tv_usec = 0};

    client = accept(listen_fd, NULL, NULL);
    if (client < 0) {
      int accept_error = errno;

      if (accept_error == EINTR)
        continue;

      pthread_mutex_lock(&g_service.mutex);
      if (g_service.stop_requested) {
        pthread_mutex_unlock(&g_service.mutex);
        break;
      }
      pthread_mutex_unlock(&g_service.mutex);

      printf("[WARNING] ShellCore accept failed: %s\n", strerror(accept_error));
      sleep(1);
      if (replace_listener(&listen_fd)) {
        printf("[INFO] ShellCore service listening on %s\n",
               SM_SHELLCORE_SOCKET_PATH);
      }
      continue;
    }

    (void)setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    (void)setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));

    pthread_mutex_lock(&g_service.mutex);
    if (g_service.stop_requested) {
      pthread_mutex_unlock(&g_service.mutex);
      close(client);
      break;
    }
    g_service.client_fd = client;
    pthread_mutex_unlock(&g_service.mutex);

    handle_client(client);

    pthread_mutex_lock(&g_service.mutex);
    if (g_service.client_fd == client)
      g_service.client_fd = -1;
    pthread_mutex_unlock(&g_service.mutex);
    close(client);
  }

  return NULL;
}

void sm_shellcore_service_set_callbacks(
    const sm_shellcore_service_callbacks_t *callbacks) {
  pthread_mutex_lock(&g_service.mutex);
  if (callbacks)
    g_service.callbacks = *callbacks;
  else
    memset(&g_service.callbacks, 0, sizeof(g_service.callbacks));
  pthread_mutex_unlock(&g_service.mutex);
}

bool sm_shellcore_service_start(void) {
  int fd;
  int rc;

  if (g_service.started)
    return true;

  fd = open_listener();
  if (fd < 0)
    return false;

  g_service.listen_fd = fd;
  g_service.client_fd = -1;
  g_service.stop_requested = false;
  g_service.pending_title_id[0] = '\0';
  g_service.sandbox_ready_handled = false;

  rc = pthread_create(&g_service.thread, NULL, service_thread_main, NULL);
  if (rc != 0) {
    close(fd);
    g_service.listen_fd = -1;
    (void)unlink(SM_SHELLCORE_SOCKET_PATH);
    errno = rc;
    return false;
  }

  g_service.started = true;
  printf("[INFO] ShellCore service listening on %s\n", SM_SHELLCORE_SOCKET_PATH);
  return true;
}

void sm_shellcore_service_stop(void) {
  if (!g_service.started)
    return;

  pthread_mutex_lock(&g_service.mutex);
  g_service.stop_requested = true;
  if (g_service.client_fd >= 0)
    (void)shutdown(g_service.client_fd, SHUT_RDWR);
  if (g_service.listen_fd >= 0) {
    (void)shutdown(g_service.listen_fd, SHUT_RDWR);
    close(g_service.listen_fd);
    g_service.listen_fd = -1;
  }
  pthread_mutex_unlock(&g_service.mutex);

  pthread_join(g_service.thread, NULL);

  pthread_mutex_lock(&g_service.mutex);
  g_service.started = false;
  g_service.stop_requested = false;
  g_service.client_fd = -1;
  g_service.pending_title_id[0] = '\0';
  g_service.sandbox_ready_handled = false;
  pthread_mutex_unlock(&g_service.mutex);
  (void)unlink(SM_SHELLCORE_SOCKET_PATH);
}
