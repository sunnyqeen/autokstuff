#ifndef SM_SHELLCORE_SERVICE_H
#define SM_SHELLCORE_SERVICE_H

#include <stdbool.h>

// Return 0 on success or a positive errno. NULL callbacks are skipped.
// on_sandbox_ready runs before SceShellCore spawns the game, so backport
// mounts must be created there. The sandbox request itself carries no title
// id; the service passes the title captured by on_launch.
typedef int (*sm_shellcore_title_fn)(const char *title_id);

typedef struct sm_shellcore_service_callbacks {
  sm_shellcore_title_fn on_launch;
  sm_shellcore_title_fn on_launch_failed;
  sm_shellcore_title_fn on_sandbox_ready;
} sm_shellcore_service_callbacks_t;

void sm_shellcore_service_set_callbacks(
    const sm_shellcore_service_callbacks_t *callbacks);
bool sm_shellcore_service_start(void);
void sm_shellcore_service_stop(void);

#endif
