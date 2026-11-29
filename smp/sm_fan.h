#ifndef SM_FAN_H
#define SM_FAN_H

// Apply an explicit Celsius target for a confirmed running game.
// Returns 0 when the target changes, 1 when it is already set, and -1 when
// the target is rejected or the fan controller update fails.
int sm_fan_apply_game_target(const char *title_id, uint32_t target_c);

#endif
