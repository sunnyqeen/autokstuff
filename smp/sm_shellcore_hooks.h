#ifndef SM_SHELLCORE_HOOKS_H
#define SM_SHELLCORE_HOOKS_H

#include <stdbool.h>

// Install/remove the fail-open SceShellCore lifecycle bridge.
bool sm_shellcore_hooks_start(void);
void sm_shellcore_hooks_stop(void);

// Check/repair previously installed hooks; disabled hooks remain disabled.
bool sm_shellcore_hooks_refresh(void);

#endif
