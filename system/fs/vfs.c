/*
 * NeonOS Virtual Filesystem Layer (VFS)
 * Provides unified interface for all filesystem types
 */

#include "vfs.h"
#include "../syscall/syscalls.h"
#include "../../kernel/core/kernel.h"
#include "../../kernel/memory/heap.h"

#define MAX_FILESYSTEMS  32
#define MAX_MOUNTS       64
#define MAX_OPEN_FILES   4096
#define PATH_MAX         4096

/* Registered filesystem types */
static fs_type_t *fs_types[MAX_FILESYSTEMS];
static int        fs_count = 0;

/* Mount table */
static mount_t mounts[MAX_MOUNTS];
static int     mount_count = 0;

/* Global open file table */
static file_t *open_files[MAX_OPEN_FILES];

/* Root inode */
static inode_t *root_inode = NULL;

/*
 * vfs_init - Initialize virtual filesystem
 */
void vfs_init(void) {
    memset(fs_types, 0, sizeof(fs_types));
    memset(mounts, 0, sizeof(mounts));
    memset(open_files, 0, sizeof(open_files));
}

/*
 * vfs_register_fs - Register a filesystem type
 */
int vfs_register_fs(fs_type_t *fs_type) {
    if (fs_count >= MAX_FILESYSTEMS) return -ENOMEM;
    fs_types[fs_count++] = fs_type;
    return 0;
}

/*
 * vfs_mount - Mount a filesystem
 */
int vfs_mount(const char *device, const char *mountpoint,
               const char *fs_name, uint32_t flags) {
    /* Find filesystem type */
    fs_type_t *fs = NULL;
    for (int i = 0; i < fs_count; i++) {
        if (strcmp(fs_types[i]->name, fs_name) == 0) {
            fs = fs_types[i];
            break;
        }
    }
    if (!fs) return -ENODEV;

    /* Check if mountpoint exists (skip for root) */
    if (mount_count > 0) {
        inode_t *mp_inode = vfs_path_to_inode(mountpoint);
        if (!mp_inode) return -ENOENT;
        if (!S_ISDIR(mp_inode->mode)) return -ENOTDIR;
    }

    /* Initialize the filesystem */
    superblock_t *sb = fs->mount(device, flags);
    if (!sb) return -EINVAL;

    /* Add to mount table */
    if (mount_count >= MAX_MOUNTS) return -EMFILE;

    mount_t *m = &mounts[mount_count++];
    strncpy(m->mountpoint, mountpoint, PATH_MAX);
    strncpy(m->device, device, 256);
    m->fs    = fs;
    m->sb    = sb;
    m->flags = flags;

    /* Set root inode */
    if (mount_count == 1) {
        root_inode = sb->root;
    }

    return 0;
}

/*
 * vfs_open - Open a file
 */
file_t *vfs_open(const char *path, int flags, mode_t mode) {
    inode_t *inode = vfs_path_to_inode(path);

    if (!inode) {
        if (!(flags & O_CREAT)) return NULL;

        /* Create new file */
        inode = vfs_create(path, mode);
        if (!inode) return NULL;
    }

    /* Check permissions */
    if (!check_permissions(inode, flags)) {
        errno = EACCES;
        return NULL;
    }

    /* Allocate file structure */
    file_t *file = (file_t *)kmalloc(sizeof(file_t));
    if (!file) return NULL;

    file->inode   = inode;
    file->offset  = (flags & O_APPEND) ? inode->size : 0;
    file->flags   = flags;
    file->ref_count = 1;

    if (flags & O_TRUNC) {
        inode->ops->truncate(inode, 0);
    }

    /* Call filesystem open hook */
    if (inode->ops->open) {
        int err = inode->ops->open(inode, file);
        if (err < 0) { kfree(file); return NULL; }
    }

    inode->ref_count++;
    return file;
}

/*
 * vfs_read - Read from file
 */
ssize_t vfs_read(file_t *file, void *buf, size_t count) {
    if (!file || !buf) return -EINVAL;
    if (!(file->flags & (O_RDONLY | O_RDWR))) return -EBADF;
    if (!file->inode->ops->read) return -EPERM;

    ssize_t bytes = file->inode->ops->read(file->inode, buf,
                                             count, file->offset);
    if (bytes > 0) file->offset += bytes;
    return bytes;
}

/*
 * vfs_write - Write to file
 */
ssize_t vfs_write(file_t *file, const void *buf, size_t count) {
    if (!file || !buf) return -EINVAL;
    if (!(file->flags & (O_WRONLY | O_RDWR))) return -EBADF;
    if (!file->inode->ops->write) return -EPERM;

    ssize_t bytes = file->inode->ops->write(file->inode, buf,
                                              count, file->offset);
    if (bytes > 0) {
        file->offset += bytes;
        if (file->offset > file->inode->size) {
            file->inode->size = file->offset;
        }
    }
    return bytes;
}

/*
 * vfs_close - Close a file
 */
int vfs_close(file_t *file) {
    if (!file) return -EINVAL;

    file->ref_count--;
    if (file->ref_count == 0) {
        if (file->inode->ops->release) {
            file->inode->ops->release(file->inode, file);
        }
        file->inode->ref_count--;
        if (file->inode->ref_count == 0) {
            inode_destroy(file->inode);
        }
        kfree(file);
    }
    return 0;
}

/*
 * vfs_mkdir - Create directory
 */
int vfs_mkdir(const char *path, mode_t mode) {
    char parent_path[PATH_MAX];
    char dirname[256];

    split_path(path, parent_path, dirname);

    inode_t *parent = vfs_path_to_inode(parent_path);
    if (!parent) return -ENOENT;
    if (!S_ISDIR(parent->mode)) return -ENOTDIR;

    return parent->ops->mkdir(parent, dirname, mode | S_IFDIR);
}

/*
 * vfs_stat - Get file info
 */
int vfs_stat(const char *path, stat_t *st) {
    inode_t *inode = vfs_path_to_inode(path);
    if (!inode) return -ENOENT;

    st->st_ino   = inode->ino;
    st->st_mode  = inode->mode;
    st->st_nlink = inode->nlink;
    st->st_uid   = inode->uid;
    st->st_gid   = inode->gid;
    st->st_size  = inode->size;
    st->st_atime = inode->atime;
    st->st_mtime = inode->mtime;
    st->st_ctime = inode->ctime;

    return 0;
}
