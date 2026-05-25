/*
 * ipc/ipc_server.h — NeonOS IPC Server API  (v2)
 */
#ifndef NEON_IPC_SERVER_H
#define NEON_IPC_SERVER_H

#include "../neon_desktop.h"
#include <stdbool.h>

/*
 * ipc_server_init:
 *   Encrypted mode bilan ishga tushiradi (tavsiya etiladi).
 *   Muvaffaqiyatsiz bo'lsa -1 qaytaradi — FATAL, davom etma.
 */
int  ipc_server_init(const char *path);

/*
 * ipc_server_init_ex:
 *   encrypt=false → plain mode (faqat test uchun).
 */
int  ipc_server_init_ex(const char *path, bool encrypt);

void ipc_server_shutdown(void);
void ipc_broadcast(NeonIPCType type, const void *payload, uint32_t len);

#endif
