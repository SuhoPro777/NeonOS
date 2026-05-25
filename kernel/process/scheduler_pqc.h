#ifndef NEON_SCHEDULER_V2_H
#define NEON_SCHEDULER_V2_H
#include <stdint.h>
#include <stdbool.h>
typedef int pid_t;
typedef struct sched_v2_entity sched_v2_entity_t;
int  sched_v2_init(uint64_t tsc_freq_hz);
int  sched_v2_add_task(pid_t pid, int sched_class, int nice,
                        uint32_t sec_level, const uint8_t pqc_token[32]);
void sched_v2_remove_task(pid_t pid);
sched_v2_entity_t *sched_v2_pick_next_task(void);
void sched_v2_context_switch(sched_v2_entity_t *prev, sched_v2_entity_t *next);
void sched_v2_tick(void);
void sched_v2_dump_stats(void);
#define SCHED_NORMAL   0
#define SCHED_FIFO     1
#define SCHED_RR       2
#define SCHED_DEADLINE 3
#endif
