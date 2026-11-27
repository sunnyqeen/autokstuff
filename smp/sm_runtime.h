#ifndef SM_RUNTIME_H
#define SM_RUNTIME_H

#include <stdbool.h>
#include <sys/types.h>

// Return the process pid with the given name, or -1 if not found.
pid_t find_pid_by_name(const char *name, bool exclude_self);
// Install handlers that request shutdown on SIGINT, SIGTERM, and SIGHUP.
void install_signal_handlers(void);
// Return true after a shutdown signal has been received.
bool should_stop_requested(void);

#endif
