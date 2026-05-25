/* tmpfs.h – NeonOS in-memory filesystem */
#ifndef TMPFS_H
#define TMPFS_H

#include "vfs.h"
#include <stdint.h>
#include <stdbool.h>

/* Public API */
void     tmpfs_register(void);
int      tmpfs_get_stats(superblock_t *sb, size_t *used, size_t *max);
inode_t *tmpfs_inode_to_vfs(superblock_t *sb, struct tmpfs_inode *ti);

#endif /* TMPFS_H */
