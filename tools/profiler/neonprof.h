#ifndef NEONPROF_H
#define NEONPROF_H
#include <stdint.h>
#include <stdio.h>
void     neonprof_init(void);
int      neonprof_register(const char *name);
uint64_t neonprof_enter(int func_id);
void     neonprof_exit(int func_id, uint64_t start_tsc);
void     neonprof_report(void);
void     neonprof_flamegraph(FILE *out);
void     neonprof_syscall_enter(int nr);
void     neonprof_syscall_exit(int nr);
void     neonprof_syscall_report(void);
/* Qulay makro */
#define PROF_START(id)  uint64_t _prof_t = neonprof_enter(id)
#define PROF_END(id)    neonprof_exit(id, _prof_t)
#endif
