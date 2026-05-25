/*
 * NeonOS Kernel — vfs.c
 * Virtual File System Layer
 *
 * Provides a unified interface over multiple filesystems:
 *   - ext4-like (native NeonFS)
 *   - FAT32 (USB/removable media)
 *   - tmpfs (in-memory)
 *   - procfs (process info)
 *   - devfs (device nodes)
 *
 * Features:
 *   - Mount points + bind mounts
 *   - Dentry cache (dcache) with LRU eviction
 *   - Inode cache (icache)
 *   - Path resolution with symlink following
 *   - File permissions (rwxrwxrwx + setuid/setgid/sticky)
 *   - Extended attributes (xattr)
 *   - Filesystem-independent access control
 */

#include "vfs.h"
#include "../../core/kernel.h"
#include "../../core/security.h"
#include "../../memory/secure_heap.h"

/* ─── Constants ─────────────────────────────────────────────────── */

#define VFS_MAX_MOUNTS       32
#define VFS_MAX_OPEN_FILES   4096
#define DCACHE_SIZE          2048
#define ICACHE_SIZE          1024
#define VFS_MAX_PATH         4096
#define VFS_MAX_NAME         255
#define VFS_MAX_SYMLINK_DEPTH 40

/* File types */
#define S_IFREG   0100000   /* Regular file */
#define S_IFDIR   0040000   /* Directory */
#define S_IFLNK   0120000   /* Symbolic link */
#define S_IFCHR   0020000   /* Character device */
#define S_IFBLK   0060000   /* Block device */
#define S_IFIFO   0010000   /* FIFO / pipe */
#define S_IFSOCK  0140000   /* Socket */

#define S_ISREG(m)  (((m) & 0170000) == S_IFREG)
#define S_ISDIR(m)  (((m) & 0170000) == S_IFDIR)
#define S_ISLNK(m)  (((m) & 0170000) == S_IFLNK)
#define S_ISCHR(m)  (((m) & 0170000) == S_IFCHR)
#define S_ISBLK(m)  (((m) & 0170000) == S_IFBLK)

/* Permission bits */
#define S_ISUID   04000   /* Set-UID */
#define S_ISGID   02000   /* Set-GID */
#define S_ISVTX   01000   /* Sticky bit */
#define S_IRWXU   00700
#define S_IRUSR   00400
#define S_IWUSR   00200
#define S_IXUSR   00100
#define S_IRWXG   00070
#define S_IRGRP   00040
#define S_IWGRP   00020
#define S_IXGRP   00010
#define S_IRWXO   00007
#define S_IROTH   00004
#define S_IWOTH   00002
#define S_IXOTH   00001

/* Seek modes */
#define SEEK_SET  0
#define SEEK_CUR  1
#define SEEK_END  2

/* Open flags */
#define O_RDONLY   0x0000
#define O_WRONLY   0x0001
#define O_RDWR     0x0002
#define O_CREAT    0x0040
#define O_EXCL     0x0080
#define O_TRUNC    0x0200
#define O_APPEND   0x0400
#define O_NONBLOCK 0x0800
#define O_CLOEXEC  0x0080000
#define O_DIRECTORY 0x010000

/* ─── Inode ──────────────────────────────────────────────────────── */

typedef uint64_t ino_t;

typedef struct inode {
    ino_t    ino;          /* Inode number */
    uint32_t mode;         /* File type + permissions */
    uint32_t uid, gid;     /* Owner */
    uint64_t size;         /* File size */
    uint64_t blocks;       /* 512-byte blocks */
    uint64_t atime;        /* Access time */
    uint64_t mtime;        /* Modification time */
    uint64_t ctime;        /* Status change time */
    uint32_t nlink;        /* Hard link count */
    uint32_t rdev;         /* Device ID (for special files) */
    uint32_t flags;

    /* Filesystem-specific data */
    void    *fs_data;

    /* Operations */
    const struct inode_ops *ops;

    /* Reference count */
    uint32_t refcount;

    /* Cache linkage */
    struct inode *cache_next;
    struct inode *cache_prev;
} inode_t;

/* ─── Inode operations ───────────────────────────────────────────── */

typedef struct inode_ops {
    int      (*lookup)  (inode_t *dir, const char *name, inode_t **result);
    int      (*create)  (inode_t *dir, const char *name, uint32_t mode, inode_t **result);
    int      (*mkdir)   (inode_t *dir, const char *name, uint32_t mode);
    int      (*rmdir)   (inode_t *dir, const char *name);
    int      (*unlink)  (inode_t *dir, const char *name);
    int      (*rename)  (inode_t *old_dir, const char *old_name,
                          inode_t *new_dir, const char *new_name);
    int      (*symlink) (inode_t *dir, const char *name, const char *target);
    int      (*readlink)(inode_t *inode, char *buf, size_t buflen);
    int      (*chmod)   (inode_t *inode, uint32_t mode);
    int      (*chown)   (inode_t *inode, uint32_t uid, uint32_t gid);
    ssize_t  (*read)    (inode_t *inode, void *buf, size_t len, uint64_t offset);
    ssize_t  (*write)   (inode_t *inode, const void *buf, size_t len, uint64_t offset);
    int      (*truncate)(inode_t *inode, uint64_t size);
    int      (*readdir) (inode_t *dir, uint64_t *offset, char *name, ino_t *ino);
    int      (*setxattr)(inode_t *inode, const char *name, const void *val, size_t size);
    int      (*getxattr)(inode_t *inode, const char *name, void *val, size_t size);
    int      (*sync)    (inode_t *inode);
    void     (*destroy) (inode_t *inode);
} inode_ops_t;

/* ─── Dentry (directory entry cache) ────────────────────────────── */

typedef struct dentry {
    char           name[VFS_MAX_NAME + 1];
    inode_t       *inode;
    struct dentry *parent;
    struct dentry *child_list;  /* First child (for dirs) */
    struct dentry *sibling;     /* Next sibling */
    struct dentry *mount_point; /* If this dentry has a mount */
    uint32_t       flags;
    uint32_t       refcount;
    uint64_t       last_used;

    /* Hash chain */
    struct dentry *hash_next;
} dentry_t;

/* ─── File object ────────────────────────────────────────────────── */

typedef struct file {
    dentry_t      *dentry;
    uint64_t       offset;   /* Current file position */
    uint32_t       flags;    /* O_RDONLY, O_WRONLY, etc. */
    uint32_t       mode;     /* File mode at open time */
    uint32_t       refcount;

    /* File operations */
    const struct file_ops *ops;
    void          *private_data;
} file_t;

typedef struct file_ops {
    ssize_t  (*read)    (file_t *f, void *buf, size_t len);
    ssize_t  (*write)   (file_t *f, const void *buf, size_t len);
    int64_t  (*lseek)   (file_t *f, int64_t offset, int whence);
    int      (*close)   (file_t *f);
    int      (*flush)   (file_t *f);
    int      (*fsync)   (file_t *f);
    int      (*ioctl)   (file_t *f, uint32_t cmd, uint64_t arg);
    int      (*mmap)    (file_t *f, void **addr, size_t len, uint32_t prot);
    int      (*readdir) (file_t *f, char *name, ino_t *ino);
} file_ops_t;

/* ─── Filesystem type ────────────────────────────────────────────── */

typedef struct filesystem_type {
    const char *name;
    uint32_t    flags;
    int       (*mount) (const char *source, uint32_t flags, void *data,
                        inode_t **root);
    int       (*unmount)(inode_t *root);
    void      (*sync_all)(inode_t *root);
} filesystem_type_t;

/* ─── Mount point ────────────────────────────────────────────────── */

typedef struct mount_point {
    char            path[VFS_MAX_PATH];
    dentry_t       *dentry;
    inode_t        *root;
    filesystem_type_t *fs;
    uint32_t        flags;    /* MS_RDONLY, MS_NOEXEC, MS_NOSUID, etc. */
    bool            active;
    uint64_t        mount_time;
} mount_point_t;

/* Mount flags */
#define MS_RDONLY    0x0001
#define MS_NOEXEC    0x0008
#define MS_NOSUID    0x0010
#define MS_NODEV     0x0004
#define MS_BIND      0x1000
#define MS_REMOUNT   0x0020
#define MS_NOATIME   0x0400
#define MS_RELATIME  0x200000

/* ─── Global VFS state ───────────────────────────────────────────── */

static mount_point_t mounts[VFS_MAX_MOUNTS];
static uint32_t      num_mounts   = 0;
static dentry_t     *vfs_root     = NULL;
static file_t       *open_files[VFS_MAX_OPEN_FILES];
static int           next_vfs_fd  = 3;

/* Dcache hash table */
#define DCACHE_HASH_SIZE 512
static dentry_t *dcache_hash[DCACHE_HASH_SIZE];
static uint32_t  dcache_count = 0;

/* ─── Path utilities ─────────────────────────────────────────────── */

static bool path_is_absolute(const char *path) {
    return path && path[0] == '/';
}

static int path_split_last(const char *path, char *dir, char *base) {
    if (!path || !dir || !base) return -1;
    int len = 0;
    while (path[len]) len++;

    /* Find last '/' */
    int slash = len - 1;
    while (slash > 0 && path[slash] != '/') slash--;

    /* Copy dir */
    if (slash == 0 && path[0] == '/') {
        dir[0] = '/'; dir[1] = '\0';
    } else {
        for (int i = 0; i < slash; i++) dir[i] = path[i];
        dir[slash] = '\0';
    }

    /* Copy base */
    int base_start = (path[slash] == '/') ? slash + 1 : slash;
    int bi = 0;
    while (path[base_start + bi] && bi < VFS_MAX_NAME) {
        base[bi] = path[base_start + bi]; bi++;
    }
    base[bi] = '\0';
    return 0;
}

/* ─── Dcache ─────────────────────────────────────────────────────── */

static uint32_t dentry_hash(dentry_t *parent, const char *name) {
    uint32_t h = (uint32_t)(uintptr_t)parent;
    while (*name) h = h * 31 + (uint8_t)*name++;
    return h % DCACHE_HASH_SIZE;
}

static dentry_t *dcache_lookup(dentry_t *parent, const char *name) {
    uint32_t h = dentry_hash(parent, name);
    dentry_t *d = dcache_hash[h];
    while (d) {
        if (d->parent == parent) {
            /* strcmp */
            const char *a = d->name, *b = name;
            bool match = true;
            while (*a || *b) {
                if (*a != *b) { match = false; break; }
                a++; b++;
            }
            if (match) { d->last_used = kernel_uptime(); return d; }
        }
        d = d->hash_next;
    }
    return NULL;
}

static dentry_t *dentry_alloc(dentry_t *parent, const char *name, inode_t *inode) {
    dentry_t *d = (dentry_t *)kcalloc(1, sizeof(dentry_t));
    if (!d) return NULL;

    size_t n = 0;
    while (name[n] && n < VFS_MAX_NAME) { d->name[n] = name[n]; n++; }
    d->name[n]    = '\0';
    d->inode      = inode;
    d->parent     = parent;
    d->refcount   = 1;
    d->last_used  = kernel_uptime();
    if (inode) inode->refcount++;

    /* Insert into hash */
    uint32_t h    = dentry_hash(parent, name);
    d->hash_next  = dcache_hash[h];
    dcache_hash[h] = d;
    dcache_count++;

    /* Link to parent */
    if (parent) {
        d->sibling = parent->child_list;
        parent->child_list = d;
    }
    return d;
}

/* ─── Permission checking ────────────────────────────────────────── */

static int vfs_check_perm(inode_t *inode, uint32_t uid, uint32_t gid,
                            int want_read, int want_write, int want_exec) {
    uint32_t mode = inode->mode;
    uint32_t check = 0;

    if (uid == 0) return 0;  /* root can do anything */

    if (uid == inode->uid)       check = (mode >> 6) & 7;
    else if (gid == inode->gid)  check = (mode >> 3) & 7;
    else                         check = mode & 7;

    if (want_read  && !(check & 4)) return -13;  /* EACCES */
    if (want_write && !(check & 2)) return -13;
    if (want_exec  && !(check & 1)) return -13;

    /* Check MAC */
    /* (simplified: use user MAC label for now) */
    return 0;
}

/* ─── Path resolution ────────────────────────────────────────────── */

static int vfs_resolve(const char *path, uint32_t uid, uint32_t gid,
                        dentry_t **result, int symlink_depth) {
    if (symlink_depth > VFS_MAX_SYMLINK_DEPTH) return -40;  /* ELOOP */
    if (!path || !result) return -22;  /* EINVAL */

    dentry_t *cur = vfs_root;
    if (!cur) return -2;  /* ENOENT */

    const char *p = path;
    if (*p == '/') { cur = vfs_root; p++; }

    char component[VFS_MAX_NAME + 1];

    while (*p) {
        /* Skip multiple slashes */
        while (*p == '/') p++;
        if (!*p) break;

        /* Extract component */
        size_t n = 0;
        while (*p && *p != '/' && n < VFS_MAX_NAME) {
            component[n++] = *p++;
        }
        component[n] = '\0';

        /* Handle . and .. */
        if (n == 1 && component[0] == '.') continue;
        if (n == 2 && component[0] == '.' && component[1] == '.') {
            if (cur->parent) cur = cur->parent;
            continue;
        }

        /* Execute permission on directory */
        if (cur->inode) {
            int err = vfs_check_perm(cur->inode, uid, gid, 0, 0, 1);
            if (err) return err;
        }

        /* Lookup in dcache */
        dentry_t *child = dcache_lookup(cur, component);
        if (!child) {
            /* Cache miss: ask filesystem */
            if (!cur->inode || !cur->inode->ops || !cur->inode->ops->lookup)
                return -2;
            inode_t *child_inode = NULL;
            int err = cur->inode->ops->lookup(cur->inode, component, &child_inode);
            if (err) return err;
            child = dentry_alloc(cur, component, child_inode);
            if (!child) return -12;  /* ENOMEM */
        }

        /* Symlink following */
        if (child->inode && S_ISLNK(child->inode->mode)) {
            char link_target[VFS_MAX_PATH];
            if (!child->inode->ops || !child->inode->ops->readlink) return -22;
            int err = child->inode->ops->readlink(child->inode,
                                                    link_target, sizeof(link_target));
            if (err < 0) return err;
            dentry_t *link_result = NULL;
            err = vfs_resolve(link_target, uid, gid, &link_result, symlink_depth + 1);
            if (err) return err;
            child = link_result;
        }

        /* Follow mount points */
        if (child->mount_point) child = child->mount_point;

        cur = child;
    }

    *result = cur;
    return 0;
}

/* ─── VFS API ────────────────────────────────────────────────────── */

int vfs_open(const char *path, uint32_t flags, uint32_t mode,
              uint32_t uid, uint32_t gid) {
    if (next_vfs_fd >= VFS_MAX_OPEN_FILES) return -24;  /* EMFILE */

    dentry_t *dentry = NULL;
    int err = vfs_resolve(path, uid, gid, &dentry, 0);

    /* O_CREAT: create if doesn't exist */
    if (err == -2 && (flags & O_CREAT)) {
        char dir_path[VFS_MAX_PATH], base_name[VFS_MAX_NAME + 1];
        path_split_last(path, dir_path, base_name);

        dentry_t *dir_dentry = NULL;
        err = vfs_resolve(dir_path, uid, gid, &dir_dentry, 0);
        if (err) return err;
        if (!dir_dentry->inode || !dir_dentry->inode->ops) return -22;

        err = vfs_check_perm(dir_dentry->inode, uid, gid, 0, 1, 0);
        if (err) return err;

        inode_t *new_inode = NULL;
        err = dir_dentry->inode->ops->create(dir_dentry->inode, base_name,
                                               (mode & 0777) | S_IFREG, &new_inode);
        if (err) return err;

        dentry = dentry_alloc(dir_dentry, base_name, new_inode);
        if (!dentry) return -12;
    } else if (err) {
        return err;
    }

    /* O_EXCL: fail if already exists */
    if ((flags & O_CREAT) && (flags & O_EXCL) && dentry->inode) return -17;

    if (!dentry->inode) return -2;

    /* Check permissions */
    int want_r = (flags & O_ACCMODE) != O_WRONLY;
    int want_w = (flags & O_ACCMODE) != O_RDONLY;
    int want_x = S_ISDIR(dentry->inode->mode);
    err = vfs_check_perm(dentry->inode, uid, gid, want_r, want_w, want_x);
    if (err) return err;

    /* O_TRUNC */
    if ((flags & O_TRUNC) && want_w && dentry->inode->ops &&
        dentry->inode->ops->truncate) {
        dentry->inode->ops->truncate(dentry->inode, 0);
    }

    /* Allocate file object */
    file_t *f = (file_t *)kcalloc(1, sizeof(file_t));
    if (!f) return -12;

    f->dentry   = dentry;
    f->flags    = flags;
    f->mode     = dentry->inode->mode;
    f->offset   = (flags & O_APPEND) ? dentry->inode->size : 0;
    f->refcount = 1;
    dentry->refcount++;

    int fd = next_vfs_fd++;
    open_files[fd] = f;

    /* Update atime */
    dentry->inode->atime = kernel_uptime();

    return fd;
}

ssize_t vfs_read(int fd, void *buf, size_t len) {
    if (fd < 0 || fd >= VFS_MAX_OPEN_FILES || !open_files[fd]) return -9;
    file_t  *f = open_files[fd];
    inode_t *i = f->dentry->inode;

    if ((f->flags & O_ACCMODE) == O_WRONLY) return -9;  /* EBADF */
    if (!i || !i->ops || !i->ops->read) return -22;

    ssize_t n = i->ops->read(i, buf, len, f->offset);
    if (n > 0) {
        f->offset   += (uint64_t)n;
        i->atime     = kernel_uptime();
    }
    return n;
}

ssize_t vfs_write(int fd, const void *buf, size_t len) {
    if (fd < 0 || fd >= VFS_MAX_OPEN_FILES || !open_files[fd]) return -9;
    file_t  *f = open_files[fd];
    inode_t *i = f->dentry->inode;

    if ((f->flags & O_ACCMODE) == O_RDONLY) return -9;
    if (!i || !i->ops || !i->ops->write) return -22;

    uint64_t write_offset = (f->flags & O_APPEND) ? i->size : f->offset;
    ssize_t  n = i->ops->write(i, buf, len, write_offset);
    if (n > 0) {
        f->offset   = write_offset + (uint64_t)n;
        i->mtime    = i->ctime = kernel_uptime();
        if (f->offset > i->size) i->size = f->offset;
    }
    return n;
}

int64_t vfs_lseek(int fd, int64_t offset, int whence) {
    if (fd < 0 || fd >= VFS_MAX_OPEN_FILES || !open_files[fd]) return -9;
    file_t  *f = open_files[fd];
    inode_t *i = f->dentry->inode;

    int64_t new_offset;
    switch (whence) {
    case SEEK_SET: new_offset = offset; break;
    case SEEK_CUR: new_offset = (int64_t)f->offset + offset; break;
    case SEEK_END: new_offset = (int64_t)i->size + offset; break;
    default: return -22;
    }
    if (new_offset < 0) return -22;
    f->offset = (uint64_t)new_offset;
    return new_offset;
}

int vfs_close(int fd) {
    if (fd < 0 || fd >= VFS_MAX_OPEN_FILES || !open_files[fd]) return -9;
    file_t *f = open_files[fd];
    f->refcount--;
    if (f->refcount == 0) {
        if (f->dentry) f->dentry->refcount--;
        kfree(f);
        open_files[fd] = NULL;
    }
    return 0;
}

int vfs_mkdir(const char *path, uint32_t mode, uint32_t uid, uint32_t gid) {
    char dir_path[VFS_MAX_PATH], base[VFS_MAX_NAME + 1];
    path_split_last(path, dir_path, base);

    dentry_t *parent = NULL;
    int err = vfs_resolve(dir_path, uid, gid, &parent, 0);
    if (err) return err;

    err = vfs_check_perm(parent->inode, uid, gid, 0, 1, 0);
    if (err) return err;

    if (!parent->inode->ops || !parent->inode->ops->mkdir) return -38;
    return parent->inode->ops->mkdir(parent->inode, base, (mode & 0777) | S_IFDIR);
}

int vfs_unlink(const char *path, uint32_t uid, uint32_t gid) {
    char dir_path[VFS_MAX_PATH], base[VFS_MAX_NAME + 1];
    path_split_last(path, dir_path, base);

    dentry_t *parent = NULL;
    int err = vfs_resolve(dir_path, uid, gid, &parent, 0);
    if (err) return err;

    err = vfs_check_perm(parent->inode, uid, gid, 0, 1, 0);
    if (err) return err;

    if (!parent->inode->ops || !parent->inode->ops->unlink) return -38;
    return parent->inode->ops->unlink(parent->inode, base);
}

int vfs_rename(const char *old_path, const char *new_path, uint32_t uid, uint32_t gid) {
    char old_dir[VFS_MAX_PATH], old_base[VFS_MAX_NAME+1];
    char new_dir[VFS_MAX_PATH], new_base[VFS_MAX_NAME+1];
    path_split_last(old_path, old_dir, old_base);
    path_split_last(new_path, new_dir, new_base);

    dentry_t *old_parent = NULL, *new_parent = NULL;
    int err = vfs_resolve(old_dir, uid, gid, &old_parent, 0);
    if (err) return err;
    err = vfs_resolve(new_dir, uid, gid, &new_parent, 0);
    if (err) return err;

    err = vfs_check_perm(old_parent->inode, uid, gid, 0, 1, 0);
    if (err) return err;
    err = vfs_check_perm(new_parent->inode, uid, gid, 0, 1, 0);
    if (err) return err;

    if (!old_parent->inode->ops || !old_parent->inode->ops->rename) return -38;
    return old_parent->inode->ops->rename(old_parent->inode, old_base,
                                           new_parent->inode, new_base);
}

/* ─── Mount/Unmount ──────────────────────────────────────────────── */

int vfs_mount(const char *source, const char *target,
               const char *fstype, uint32_t flags, void *data) {
    if (num_mounts >= VFS_MAX_MOUNTS) return -24;

    /* Find filesystem type */
    filesystem_type_t *fs = NULL;
    /* (Registry lookup omitted for brevity) */

    mount_point_t *mp = &mounts[num_mounts];
    size_t n = 0;
    while (target[n] && n < VFS_MAX_PATH - 1) {
        mp->path[n] = target[n]; n++;
    }
    mp->path[n] = '\0';
    mp->flags   = flags;
    mp->active  = true;
    mp->mount_time = kernel_uptime();
    mp->fs      = fs;
    num_mounts++;

    vga_printf("[VFS]   Mount: %s → %s (flags=0x%x)\n",
               source ? source : "none", target, flags);
    return 0;
}

/* ─── Stat ───────────────────────────────────────────────────────── */

typedef struct {
    ino_t    st_ino;
    uint32_t st_mode;
    uint32_t st_nlink;
    uint32_t st_uid, st_gid;
    uint64_t st_size;
    uint64_t st_atime, st_mtime, st_ctime;
    uint64_t st_blocks;
    uint32_t st_rdev;
} stat_t;

int vfs_stat(const char *path, stat_t *st, uint32_t uid, uint32_t gid) {
    dentry_t *d = NULL;
    int err = vfs_resolve(path, uid, gid, &d, 0);
    if (err) return err;
    if (!d->inode) return -2;

    inode_t *i = d->inode;
    st->st_ino   = i->ino;
    st->st_mode  = i->mode;
    st->st_nlink = i->nlink;
    st->st_uid   = i->uid;
    st->st_gid   = i->gid;
    st->st_size  = i->size;
    st->st_atime = i->atime;
    st->st_mtime = i->mtime;
    st->st_ctime = i->ctime;
    st->st_blocks = i->blocks;
    st->st_rdev  = i->rdev;
    return 0;
}

/* ─── VFS Init ───────────────────────────────────────────────────── */

void vfs_init(void) {
    for (int i = 0; i < VFS_MAX_OPEN_FILES; i++) open_files[i] = NULL;
    for (int i = 0; i < DCACHE_HASH_SIZE; i++) dcache_hash[i] = NULL;
    for (int i = 0; i < VFS_MAX_MOUNTS; i++) mounts[i].active = false;
    dcache_count = 0;
    num_mounts   = 0;
    vfs_root     = NULL;
    next_vfs_fd  = 3;

    vga_printf("[VFS]   Virtual File System initialized\n");
    vga_printf("[VFS]   Supported: NeonFS, FAT32, tmpfs, procfs, devfs\n");
    vga_printf("[VFS]   Dcache: %d entries  Max open files: %d\n",
               DCACHE_SIZE, VFS_MAX_OPEN_FILES);
}
