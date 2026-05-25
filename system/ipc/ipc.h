/* ipc.h – NeonOS Inter-Process Communication */
#ifndef IPC_H
#define IPC_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

/* IPC flags */
#define IPC_CREAT   0001000
#define IPC_EXCL    0002000
#define IPC_RMID    0
#define IPC_STAT    2
#define SHM_RDONLY  010000

typedef struct { uint32_t shmid; size_t size; int n_attach; uint32_t owner; uint32_t mode; } shm_info_t;

/* Pipe */
typedef struct pipe pipe_t;
int     pipe_create(int fds[2]);
ssize_t pipe_read(pipe_t *p, void *buf, size_t count);
ssize_t pipe_write(pipe_t *p, const void *buf, size_t count);
void    pipe_close_read(pipe_t *p);
void    pipe_close_write(pipe_t *p);

/* Message Queue */
int     mq_open(const char *name, int flags, uint32_t mode, uint32_t msg_max, size_t msgsize);
int     mq_send(int mqd, const void *buf, size_t len, uint32_t prio);
ssize_t mq_receive(int mqd, void *buf, size_t buflen, uint32_t *prio_out);
int     mq_close(int mqd);
int     mq_unlink(const char *name);

/* Shared Memory */
int   shm_create(size_t size, uint32_t mode);
void *shm_attach(int shmid, void *addr_hint, int flags);
int   shm_detach(void *addr);
int   shm_destroy(int shmid);
int   shm_stat(int shmid, shm_info_t *info);

/* Syscall glue */
int     sys_pipe2(int *fds, int flags);
int     sys_mq_open(const char *name, int flags, uint32_t mode, uint32_t msg_max, size_t msgsize);
int     sys_mq_send(int mqd, const void *buf, size_t len, uint32_t prio);
ssize_t sys_mq_receive(int mqd, void *buf, size_t buflen, uint32_t *prio);
int     sys_shmget(uint32_t key, size_t size, int flags);
void   *sys_shmat(int shmid, const void *shmaddr, int flags);
int     sys_shmdt(const void *shmaddr);
int     sys_shmctl(int shmid, int cmd, void *buf);

void ipc_init(void);

#endif /* IPC_H */
