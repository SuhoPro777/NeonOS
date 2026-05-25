/*
 * NeonOS tmpfs - In-Memory Filesystem
 * Fast, volatile storage backed by kernel heap
 * Used for /tmp, /dev, /proc and ramdisks
 *
 * Features:
 *  - O(1) file lookup via hash table
 *  - Copy-on-Write (COW) for shared pages
 *  - Per-mount size limits
 *  - Full POSIX permissions & timestamps
 */

#include "tmpfs.h"
#include "vfs.h"
#include "../../kernel/core/kernel.h"
#include "../../kernel/memory/heap.h"

/* ────────────────────────── constants ─────────────────────────── */
#define TMPFS_MAGIC        0x01021994
#define TMPFS_MAX_FILES    65536
#define TMPFS_HASH_SIZE    1024          /* must be power of 2        */
#define TMPFS_HASH_MASK    (TMPFS_HASH_SIZE - 1)
#define TMPFS_PAGE_SIZE    4096
#define TMPFS_MAX_PAGES    ((size_t)1 << 20)  /* 4 GB max per mount  */
#define TMPFS_NAME_MAX     255

/* ─────────────────────── data structures ──────────────────────── */

/* One contiguous "page" of file data */
typedef struct tmpfs_page {
    uint8_t            data[TMPFS_PAGE_SIZE];
    uint32_t           ref_count;        /* COW reference count       */
    struct tmpfs_page *next;             /* free-list linkage         */
} tmpfs_page_t;

/* Directory entry */
typedef struct tmpfs_dentry {
    char                name[TMPFS_NAME_MAX + 1];
    uint64_t            ino;
    struct tmpfs_dentry *next;           /* hash-chain linkage        */
} tmpfs_dentry_t;

/* In-memory inode */
typedef struct tmpfs_inode {
    uint64_t           ino;
    uint32_t           mode;
    uint32_t           uid, gid;
    uint32_t           nlink;
    uint64_t           size;
    uint64_t           atime, mtime, ctime;

    /* Page array – sparse: NULL means all-zero page */
    tmpfs_page_t     **pages;
    size_t             page_count;       /* allocated slots           */

    /* For directories: hash table of dentries */
    tmpfs_dentry_t   **dentry_ht;

    /* For symlinks */
    char              *symlink_target;

    /* Hash-chain linkage (global inode table) */
    struct tmpfs_inode *ht_next;
} tmpfs_inode_t;

/* Per-mount superblock private data */
typedef struct tmpfs_sb {
    size_t             max_size;         /* 0 = unlimited             */
    size_t             used_size;
    uint64_t           next_ino;
    uint32_t           umask;

    /* Global inode hash table */
    tmpfs_inode_t     *inode_ht[TMPFS_HASH_SIZE];

    /* Page free-list (recycled pages) */
    tmpfs_page_t      *free_pages;
    size_t             free_count;
} tmpfs_sb_t;

/* ──────────────────────── forward decls ───────────────────────── */
static tmpfs_inode_t *tmpfs_inode_alloc(tmpfs_sb_t *sb, uint32_t mode);
static void           tmpfs_inode_free (tmpfs_sb_t *sb, tmpfs_inode_t *ino);
static tmpfs_page_t  *tmpfs_page_alloc (tmpfs_sb_t *sb);
static void           tmpfs_page_free  (tmpfs_sb_t *sb, tmpfs_page_t *pg);
static tmpfs_inode_t *tmpfs_inode_get  (tmpfs_sb_t *sb, uint64_t ino_num);
static tmpfs_inode_t *tmpfs_lookup_in  (tmpfs_inode_t *dir,
                                         const char *name);
static int            tmpfs_link_dentry(tmpfs_inode_t *dir,
                                         const char *name, uint64_t ino_num);
static int            tmpfs_unlink_dentry(tmpfs_inode_t *dir,
                                           const char *name);
static uint64_t       tmpfs_now        (void);

/* ─────────────────────── hash helpers ─────────────────────────── */

static uint32_t hash_str(const char *s) {
    uint32_t h = 2166136261u;
    while (*s) { h ^= (uint8_t)*s++; h *= 16777619u; }
    return h;
}

static uint32_t hash_ino(uint64_t n) {
    n = (n ^ (n >> 30)) * 0xbf58476d1ce4e5b9ULL;
    n = (n ^ (n >> 27)) * 0x94d049bb133111ebULL;
    return (uint32_t)(n ^ (n >> 31));
}

/* ───────────────────────── timestamp ──────────────────────────── */

static uint64_t tmpfs_now(void) {
    extern uint64_t system_ticks;        /* from kernel timer         */
    return system_ticks / 1000;          /* convert ms → seconds      */
}

/* ────────────────────── page allocator ────────────────────────── */

static tmpfs_page_t *tmpfs_page_alloc(tmpfs_sb_t *sb) {
    if (sb->max_size && sb->used_size + TMPFS_PAGE_SIZE > sb->max_size)
        return NULL;

    tmpfs_page_t *pg = NULL;
    if (sb->free_pages) {
        pg = sb->free_pages;
        sb->free_pages = pg->next;
        sb->free_count--;
    } else {
        pg = (tmpfs_page_t *)kmalloc(sizeof(tmpfs_page_t));
        if (!pg) return NULL;
    }

    memset(pg->data, 0, TMPFS_PAGE_SIZE);
    pg->ref_count = 1;
    pg->next      = NULL;

    sb->used_size += TMPFS_PAGE_SIZE;
    return pg;
}

static void tmpfs_page_free(tmpfs_sb_t *sb, tmpfs_page_t *pg) {
    if (--pg->ref_count > 0) return;     /* still referenced (COW)   */

    sb->used_size -= TMPFS_PAGE_SIZE;

    /* Recycle up to 256 pages to avoid repeated kmalloc/kfree */
    if (sb->free_count < 256) {
        pg->next = sb->free_pages;
        sb->free_pages = pg;
        sb->free_count++;
    } else {
        kfree(pg);
    }
}

/* ────────────────────── inode allocator ───────────────────────── */

static tmpfs_inode_t *tmpfs_inode_alloc(tmpfs_sb_t *sb, uint32_t mode) {
    tmpfs_inode_t *ino = (tmpfs_inode_t *)kcalloc(1, sizeof(tmpfs_inode_t));
    if (!ino) return NULL;

    ino->ino   = sb->next_ino++;
    ino->mode  = mode;
    ino->nlink = 1;
    ino->atime = ino->mtime = ino->ctime = tmpfs_now();

    /* For directories allocate the dentry hash table */
    if (S_ISDIR(mode)) {
        ino->dentry_ht = (tmpfs_dentry_t **)
            kcalloc(TMPFS_HASH_SIZE, sizeof(tmpfs_dentry_t *));
        if (!ino->dentry_ht) { kfree(ino); return NULL; }
        ino->nlink = 2;  /* . and .. */
    }

    /* Insert into global inode table */
    uint32_t slot = hash_ino(ino->ino) & TMPFS_HASH_MASK;
    ino->ht_next        = sb->inode_ht[slot];
    sb->inode_ht[slot]  = ino;

    return ino;
}

static void tmpfs_inode_free(tmpfs_sb_t *sb, tmpfs_inode_t *ino) {
    /* Remove from hash table */
    uint32_t slot = hash_ino(ino->ino) & TMPFS_HASH_MASK;
    tmpfs_inode_t **pp = &sb->inode_ht[slot];
    while (*pp && *pp != ino) pp = &(*pp)->ht_next;
    if (*pp) *pp = ino->ht_next;

    /* Free all data pages */
    if (ino->pages) {
        for (size_t i = 0; i < ino->page_count; i++) {
            if (ino->pages[i]) tmpfs_page_free(sb, ino->pages[i]);
        }
        kfree(ino->pages);
    }

    /* Free dentry hash table (should already be empty) */
    if (ino->dentry_ht) {
        for (int i = 0; i < TMPFS_HASH_SIZE; i++) {
            tmpfs_dentry_t *d = ino->dentry_ht[i];
            while (d) {
                tmpfs_dentry_t *next = d->next;
                kfree(d);
                d = next;
            }
        }
        kfree(ino->dentry_ht);
    }

    if (ino->symlink_target) kfree(ino->symlink_target);
    kfree(ino);
}

static tmpfs_inode_t *tmpfs_inode_get(tmpfs_sb_t *sb, uint64_t ino_num) {
    uint32_t slot = hash_ino(ino_num) & TMPFS_HASH_MASK;
    for (tmpfs_inode_t *i = sb->inode_ht[slot]; i; i = i->ht_next) {
        if (i->ino == ino_num) return i;
    }
    return NULL;
}

/* ────────────────────── directory ops ─────────────────────────── */

static tmpfs_inode_t *tmpfs_lookup_in(tmpfs_inode_t *dir, const char *name) {
    if (!S_ISDIR(dir->mode) || !dir->dentry_ht) return NULL;
    uint32_t slot = hash_str(name) & TMPFS_HASH_MASK;
    for (tmpfs_dentry_t *d = dir->dentry_ht[slot]; d; d = d->next) {
        if (strcmp(d->name, name) == 0) {
            /* Caller resolves ino_num → inode via tmpfs_inode_get */
            return (tmpfs_inode_t *)(uintptr_t)d->ino; /* packed */
        }
    }
    return NULL;
}

static int tmpfs_link_dentry(tmpfs_inode_t *dir,
                              const char *name, uint64_t ino_num) {
    if (strlen(name) > TMPFS_NAME_MAX) return -ENAMETOOLONG;

    tmpfs_dentry_t *d = (tmpfs_dentry_t *)kmalloc(sizeof(tmpfs_dentry_t));
    if (!d) return -ENOMEM;

    strncpy(d->name, name, TMPFS_NAME_MAX);
    d->name[TMPFS_NAME_MAX] = '\0';
    d->ino = ino_num;

    uint32_t slot = hash_str(name) & TMPFS_HASH_MASK;
    d->next             = dir->dentry_ht[slot];
    dir->dentry_ht[slot] = d;

    dir->mtime = dir->ctime = tmpfs_now();
    dir->size  += sizeof(tmpfs_dentry_t);
    return 0;
}

static int tmpfs_unlink_dentry(tmpfs_inode_t *dir, const char *name) {
    uint32_t slot = hash_str(name) & TMPFS_HASH_MASK;
    tmpfs_dentry_t **pp = &dir->dentry_ht[slot];
    while (*pp) {
        if (strcmp((*pp)->name, name) == 0) {
            tmpfs_dentry_t *d = *pp;
            *pp = d->next;
            kfree(d);
            dir->mtime = dir->ctime = tmpfs_now();
            dir->size -= sizeof(tmpfs_dentry_t);
            return 0;
        }
        pp = &(*pp)->next;
    }
    return -ENOENT;
}

/* ───────────────────── VFS inode operations ───────────────────── */

static ssize_t tmpfs_read_inode(inode_t *vfs_ino, void *buf,
                                  size_t count, uint64_t offset) {
    tmpfs_sb_t   *sb  = (tmpfs_sb_t *)vfs_ino->sb->private;
    tmpfs_inode_t *ti = tmpfs_inode_get(sb, vfs_ino->ino);
    if (!ti) return -EIO;

    if (offset >= ti->size) return 0;
    if (offset + count > ti->size) count = ti->size - offset;

    size_t   done = 0;
    uint8_t *dst  = (uint8_t *)buf;

    while (done < count) {
        size_t pg_idx  = (offset + done) / TMPFS_PAGE_SIZE;
        size_t pg_off  = (offset + done) % TMPFS_PAGE_SIZE;
        size_t to_copy = MIN(TMPFS_PAGE_SIZE - pg_off, count - done);

        if (pg_idx < ti->page_count && ti->pages[pg_idx]) {
            memcpy(dst + done, ti->pages[pg_idx]->data + pg_off, to_copy);
        } else {
            memset(dst + done, 0, to_copy);  /* sparse zero page      */
        }
        done += to_copy;
    }

    ti->atime = tmpfs_now();
    return (ssize_t)done;
}

static ssize_t tmpfs_write_inode(inode_t *vfs_ino, const void *buf,
                                   size_t count, uint64_t offset) {
    tmpfs_sb_t   *sb  = (tmpfs_sb_t *)vfs_ino->sb->private;
    tmpfs_inode_t *ti = tmpfs_inode_get(sb, vfs_ino->ino);
    if (!ti) return -EIO;

    size_t         done = 0;
    const uint8_t *src  = (const uint8_t *)buf;

    /* Grow page array if needed */
    size_t last_page = (offset + count - 1) / TMPFS_PAGE_SIZE;
    if (last_page >= ti->page_count) {
        size_t new_count = last_page + 1;
        tmpfs_page_t **new_pages = (tmpfs_page_t **)
            krealloc(ti->pages, new_count * sizeof(tmpfs_page_t *));
        if (!new_pages) return (done > 0) ? (ssize_t)done : -ENOMEM;

        /* Zero newly allocated pointer slots */
        memset(new_pages + ti->page_count, 0,
               (new_count - ti->page_count) * sizeof(tmpfs_page_t *));
        ti->pages      = new_pages;
        ti->page_count = new_count;
    }

    while (done < count) {
        size_t pg_idx  = (offset + done) / TMPFS_PAGE_SIZE;
        size_t pg_off  = (offset + done) % TMPFS_PAGE_SIZE;
        size_t to_copy = MIN(TMPFS_PAGE_SIZE - pg_off, count - done);

        /* COW: if page is shared, duplicate it before writing */
        if (ti->pages[pg_idx] && ti->pages[pg_idx]->ref_count > 1) {
            tmpfs_page_t *orig = ti->pages[pg_idx];
            tmpfs_page_t *copy = tmpfs_page_alloc(sb);
            if (!copy) break;
            memcpy(copy->data, orig->data, TMPFS_PAGE_SIZE);
            orig->ref_count--;
            ti->pages[pg_idx] = copy;
        }

        if (!ti->pages[pg_idx]) {
            ti->pages[pg_idx] = tmpfs_page_alloc(sb);
            if (!ti->pages[pg_idx]) break;
        }

        memcpy(ti->pages[pg_idx]->data + pg_off, src + done, to_copy);
        done += to_copy;
    }

    uint64_t new_end = offset + done;
    if (new_end > ti->size) ti->size = new_end;

    ti->mtime = ti->ctime = tmpfs_now();
    vfs_ino->size = ti->size;

    return (ssize_t)done;
}

static int tmpfs_truncate_inode(inode_t *vfs_ino, uint64_t new_size) {
    tmpfs_sb_t   *sb  = (tmpfs_sb_t *)vfs_ino->sb->private;
    tmpfs_inode_t *ti = tmpfs_inode_get(sb, vfs_ino->ino);
    if (!ti) return -EIO;

    if (new_size < ti->size) {
        /* Free pages beyond new_size */
        size_t first_free = (new_size + TMPFS_PAGE_SIZE - 1) / TMPFS_PAGE_SIZE;
        for (size_t i = first_free; i < ti->page_count; i++) {
            if (ti->pages[i]) { tmpfs_page_free(sb, ti->pages[i]); ti->pages[i] = NULL; }
        }
        /* Zero partial last page */
        if (new_size % TMPFS_PAGE_SIZE && first_free > 0) {
            size_t last_pg = first_free - 1;
            if (ti->pages[last_pg]) {
                size_t keep = new_size % TMPFS_PAGE_SIZE;
                memset(ti->pages[last_pg]->data + keep, 0,
                       TMPFS_PAGE_SIZE - keep);
            }
        }
    }

    ti->size = vfs_ino->size = new_size;
    ti->mtime = ti->ctime = tmpfs_now();
    return 0;
}

static inode_t *tmpfs_vfs_lookup(inode_t *dir_vfs, const char *name) {
    tmpfs_sb_t    *sb     = (tmpfs_sb_t *)dir_vfs->sb->private;
    tmpfs_inode_t *dir_ti = tmpfs_inode_get(sb, dir_vfs->ino);
    if (!dir_ti) return NULL;

    /* Use packed ino_num trick from tmpfs_lookup_in */
    uint32_t slot = hash_str(name) & TMPFS_HASH_MASK;
    for (tmpfs_dentry_t *d = dir_ti->dentry_ht[slot]; d; d = d->next) {
        if (strcmp(d->name, name) == 0) {
            tmpfs_inode_t *child = tmpfs_inode_get(sb, d->ino);
            if (!child) return NULL;
            return tmpfs_inode_to_vfs(dir_vfs->sb, child);
        }
    }
    return NULL;
}

static int tmpfs_vfs_create(inode_t *dir_vfs, const char *name,
                              uint32_t mode) {
    tmpfs_sb_t    *sb     = (tmpfs_sb_t *)dir_vfs->sb->private;
    tmpfs_inode_t *dir_ti = tmpfs_inode_get(sb, dir_vfs->ino);
    if (!dir_ti) return -EIO;

    tmpfs_inode_t *new_ino = tmpfs_inode_alloc(sb, mode | S_IFREG);
    if (!new_ino) return -ENOMEM;

    int err = tmpfs_link_dentry(dir_ti, name, new_ino->ino);
    if (err < 0) { tmpfs_inode_free(sb, new_ino); return err; }

    return 0;
}

static int tmpfs_vfs_mkdir(inode_t *dir_vfs, const char *name,
                             uint32_t mode) {
    tmpfs_sb_t    *sb     = (tmpfs_sb_t *)dir_vfs->sb->private;
    tmpfs_inode_t *dir_ti = tmpfs_inode_get(sb, dir_vfs->ino);
    if (!dir_ti) return -EIO;

    tmpfs_inode_t *new_dir = tmpfs_inode_alloc(sb, mode | S_IFDIR);
    if (!new_dir) return -ENOMEM;

    /* Add . and .. entries */
    tmpfs_link_dentry(new_dir, ".", new_dir->ino);
    tmpfs_link_dentry(new_dir, "..", dir_ti->ino);

    int err = tmpfs_link_dentry(dir_ti, name, new_dir->ino);
    if (err < 0) { tmpfs_inode_free(sb, new_dir); return err; }

    dir_ti->nlink++;         /* new subdirectory's .. points here    */
    return 0;
}

static int tmpfs_vfs_unlink(inode_t *dir_vfs, const char *name) {
    tmpfs_sb_t    *sb     = (tmpfs_sb_t *)dir_vfs->sb->private;
    tmpfs_inode_t *dir_ti = tmpfs_inode_get(sb, dir_vfs->ino);
    if (!dir_ti) return -EIO;

    /* Find child inode */
    inode_t *child_vfs = tmpfs_vfs_lookup(dir_vfs, name);
    if (!child_vfs) return -ENOENT;

    tmpfs_inode_t *child = tmpfs_inode_get(sb, child_vfs->ino);
    if (S_ISDIR(child->mode)) return -EISDIR;

    tmpfs_unlink_dentry(dir_ti, name);
    if (--child->nlink == 0) tmpfs_inode_free(sb, child);

    return 0;
}

static int tmpfs_vfs_rmdir(inode_t *dir_vfs, const char *name) {
    tmpfs_sb_t    *sb     = (tmpfs_sb_t *)dir_vfs->sb->private;
    tmpfs_inode_t *dir_ti = tmpfs_inode_get(sb, dir_vfs->ino);
    if (!dir_ti) return -EIO;

    inode_t       *child_vfs = tmpfs_vfs_lookup(dir_vfs, name);
    if (!child_vfs) return -ENOENT;

    tmpfs_inode_t *child = tmpfs_inode_get(sb, child_vfs->ino);
    if (!S_ISDIR(child->mode)) return -ENOTDIR;

    /* Check directory is empty (only . and ..) */
    size_t entry_count = 0;
    for (int i = 0; i < TMPFS_HASH_SIZE; i++) {
        for (tmpfs_dentry_t *d = child->dentry_ht[i]; d; d = d->next)
            entry_count++;
    }
    if (entry_count > 2) return -ENOTEMPTY;

    tmpfs_unlink_dentry(dir_ti, name);
    dir_ti->nlink--;
    tmpfs_inode_free(sb, child);
    return 0;
}

static int tmpfs_vfs_symlink(inode_t *dir_vfs, const char *name,
                               const char *target) {
    tmpfs_sb_t    *sb     = (tmpfs_sb_t *)dir_vfs->sb->private;
    tmpfs_inode_t *dir_ti = tmpfs_inode_get(sb, dir_vfs->ino);
    if (!dir_ti) return -EIO;

    tmpfs_inode_t *sym = tmpfs_inode_alloc(sb, S_IFLNK | 0777);
    if (!sym) return -ENOMEM;

    sym->symlink_target = (char *)kmalloc(strlen(target) + 1);
    if (!sym->symlink_target) { tmpfs_inode_free(sb, sym); return -ENOMEM; }
    strcpy(sym->symlink_target, target);
    sym->size = strlen(target);

    int err = tmpfs_link_dentry(dir_ti, name, sym->ino);
    if (err < 0) { tmpfs_inode_free(sb, sym); return err; }

    return 0;
}

static int tmpfs_vfs_rename(inode_t *old_dir_vfs, const char *old_name,
                              inode_t *new_dir_vfs, const char *new_name) {
    tmpfs_sb_t    *sb        = (tmpfs_sb_t *)old_dir_vfs->sb->private;
    tmpfs_inode_t *old_dir   = tmpfs_inode_get(sb, old_dir_vfs->ino);
    tmpfs_inode_t *new_dir   = tmpfs_inode_get(sb, new_dir_vfs->ino);
    if (!old_dir || !new_dir) return -EIO;

    inode_t *src_vfs = tmpfs_vfs_lookup(old_dir_vfs, old_name);
    if (!src_vfs) return -ENOENT;

    tmpfs_unlink_dentry(old_dir, old_name);

    /* Remove existing destination if any */
    inode_t *dst_vfs = tmpfs_vfs_lookup(new_dir_vfs, new_name);
    if (dst_vfs) {
        tmpfs_inode_t *dst = tmpfs_inode_get(sb, dst_vfs->ino);
        tmpfs_unlink_dentry(new_dir, new_name);
        if (--dst->nlink == 0) tmpfs_inode_free(sb, dst);
    }

    return tmpfs_link_dentry(new_dir, new_name, src_vfs->ino);
}

/* inode ops vtable */
static inode_ops_t tmpfs_inode_ops = {
    .read     = tmpfs_read_inode,
    .write    = tmpfs_write_inode,
    .truncate = tmpfs_truncate_inode,
    .lookup   = tmpfs_vfs_lookup,
    .create   = tmpfs_vfs_create,
    .mkdir    = tmpfs_vfs_mkdir,
    .unlink   = tmpfs_vfs_unlink,
    .rmdir    = tmpfs_vfs_rmdir,
    .symlink  = tmpfs_vfs_symlink,
    .rename   = tmpfs_vfs_rename,
};

/* Helper: wrap a tmpfs_inode_t in a VFS inode_t */
inode_t *tmpfs_inode_to_vfs(superblock_t *sb, tmpfs_inode_t *ti) {
    inode_t *vi = (inode_t *)kcalloc(1, sizeof(inode_t));
    if (!vi) return NULL;
    vi->ino       = ti->ino;
    vi->mode      = ti->mode;
    vi->uid       = ti->uid;
    vi->gid       = ti->gid;
    vi->nlink     = ti->nlink;
    vi->size      = ti->size;
    vi->atime     = ti->atime;
    vi->mtime     = ti->mtime;
    vi->ctime     = ti->ctime;
    vi->sb        = sb;
    vi->ops       = &tmpfs_inode_ops;
    return vi;
}

/* ──────────────────── superblock operations ───────────────────── */

static superblock_t *tmpfs_mount_sb(const char *device, uint32_t flags) {
    (void)device;
    (void)flags;

    tmpfs_sb_t *priv = (tmpfs_sb_t *)kcalloc(1, sizeof(tmpfs_sb_t));
    if (!priv) return NULL;

    /* Parse mount options embedded in device string, e.g. "size=256m" */
    if (device && strncmp(device, "size=", 5) == 0) {
        uint64_t val = 0;
        const char *p = device + 5;
        while (*p >= '0' && *p <= '9') val = val * 10 + (*p++ - '0');
        if (*p == 'k' || *p == 'K') val <<= 10;
        else if (*p == 'm' || *p == 'M') val <<= 20;
        else if (*p == 'g' || *p == 'G') val <<= 30;
        priv->max_size = (size_t)val;
    }

    priv->next_ino = 1;
    priv->umask    = 0022;

    superblock_t *sb = (superblock_t *)kcalloc(1, sizeof(superblock_t));
    if (!sb) { kfree(priv); return NULL; }

    sb->magic   = TMPFS_MAGIC;
    sb->private = priv;

    /* Create root directory inode */
    tmpfs_inode_t *root_ti = tmpfs_inode_alloc(priv, S_IFDIR | 0755);
    if (!root_ti) { kfree(sb); kfree(priv); return NULL; }

    tmpfs_link_dentry(root_ti, ".", root_ti->ino);
    tmpfs_link_dentry(root_ti, "..", root_ti->ino);  /* root's .. = itself */

    sb->root = tmpfs_inode_to_vfs(sb, root_ti);
    if (!sb->root) { kfree(sb); kfree(priv); return NULL; }

    return sb;
}

static void tmpfs_umount_sb(superblock_t *sb) {
    tmpfs_sb_t *priv = (tmpfs_sb_t *)sb->private;

    /* Free all inodes */
    for (int i = 0; i < TMPFS_HASH_SIZE; i++) {
        tmpfs_inode_t *cur = priv->inode_ht[i];
        while (cur) {
            tmpfs_inode_t *next = cur->ht_next;
            tmpfs_inode_free(priv, cur);
            cur = next;
        }
    }

    /* Drain free page pool */
    tmpfs_page_t *pg = priv->free_pages;
    while (pg) {
        tmpfs_page_t *next = pg->next;
        kfree(pg);
        pg = next;
    }

    kfree(priv);
    kfree(sb);
}

static int tmpfs_statfs(superblock_t *sb, struct statfs *st) {
    tmpfs_sb_t *priv = (tmpfs_sb_t *)sb->private;
    st->f_type   = TMPFS_MAGIC;
    st->f_bsize  = TMPFS_PAGE_SIZE;
    st->f_blocks = priv->max_size ? priv->max_size / TMPFS_PAGE_SIZE
                                  : TMPFS_MAX_PAGES;
    st->f_bfree  = st->f_blocks - priv->used_size / TMPFS_PAGE_SIZE;
    st->f_bavail = st->f_bfree;
    st->f_files  = TMPFS_MAX_FILES;
    st->f_ffree  = TMPFS_MAX_FILES - (priv->next_ino - 1);
    return 0;
}

static fs_ops_t tmpfs_fs_ops = {
    .mount  = tmpfs_mount_sb,
    .umount = tmpfs_umount_sb,
    .statfs = tmpfs_statfs,
};

/* ──────────────────────── public API ──────────────────────────── */

/*
 * tmpfs_register - Register tmpfs with the VFS layer
 * Called from kernel_main() during fs init
 */
void tmpfs_register(void) {
    static fs_type_t tmpfs_type = {
        .name = "tmpfs",
        .ops  = &tmpfs_fs_ops,
    };
    vfs_register_fs(&tmpfs_type);
}

/*
 * tmpfs_get_stats - Return usage statistics for a mount
 */
int tmpfs_get_stats(superblock_t *sb, size_t *used, size_t *max) {
    if (!sb) return -EINVAL;
    tmpfs_sb_t *priv = (tmpfs_sb_t *)sb->private;
    *used = priv->used_size;
    *max  = priv->max_size;
    return 0;
}
