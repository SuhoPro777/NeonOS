#ifndef NEON_LOCKDOWN_H
#define NEON_LOCKDOWN_H
typedef enum {
    LOCKDOWN_NORMAL    = 0,
    LOCKDOWN_ELEVATED  = 1,
    LOCKDOWN_LOCKDOWN  = 2,
    LOCKDOWN_EMERGENCY = 3,
} lockdown_level_t;
int              lockdown_set(lockdown_level_t level, const char *reason);
lockdown_level_t lockdown_get(void);
int              lockdown_check(const char *action);
void             lockdown_status(void);
#endif
