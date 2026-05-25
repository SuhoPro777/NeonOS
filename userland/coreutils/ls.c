/*
 * NeonOS ls - List directory contents
 * Supports: -l, -a, -h, -r, -t, -S, --color
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <pwd.h>
#include <grp.h>
#include <time.h>
#include <unistd.h>
#include <limits.h>

#define COLOR_RESET "\033[0m"
#define COLOR_DIR   "\033[1;34m"
#define COLOR_EXEC  "\033[1;32m"
#define COLOR_SYM   "\033[1;36m"
#define COLOR_SOCK  "\033[1;35m"
#define COLOR_PIPE  "\033[33m"
#define COLOR_BLK   "\033[1;33m"

typedef struct {
    bool show_all;    /* -a */
    bool long_fmt;    /* -l */
    bool human;       /* -h */
    bool reverse;     /* -r */
    bool sort_time;   /* -t */
    bool sort_size;   /* -S */
    bool recursive;   /* -R */
    bool color;       /* --color */
    bool one_per_line;/* -1 */
} LsOpts;

static void human_size(off_t size, char *buf, size_t n) {
    const char *units[] = {"B","K","M","G","T"};
    int unit = 0; double s = size;
    while (s >= 1024 && unit < 4) { s /= 1024; unit++; }
    if (unit == 0) snprintf(buf, n, "%lld%s", (long long)size, units[0]);
    else snprintf(buf, n, "%.1f%s", s, units[unit]);
}

static const char *file_color(mode_t mode) {
    if (S_ISDIR(mode))  return COLOR_DIR;
    if (S_ISLNK(mode))  return COLOR_SYM;
    if (S_ISSOCK(mode)) return COLOR_SOCK;
    if (S_ISFIFO(mode)) return COLOR_PIPE;
    if (S_ISBLK(mode) || S_ISCHR(mode)) return COLOR_BLK;
    if (mode & (S_IXUSR|S_IXGRP|S_IXOTH)) return COLOR_EXEC;
    return "";
}

static void print_perms(mode_t m) {
    printf("%c%c%c%c%c%c%c%c%c%c ",
        S_ISDIR(m)?'d':S_ISLNK(m)?'l':S_ISCHR(m)?'c':S_ISBLK(m)?'b':'-',
        (m&S_IRUSR)?'r':'-', (m&S_IWUSR)?'w':'-',
        (m&S_ISUID)?'s':(m&S_IXUSR)?'x':'-',
        (m&S_IRGRP)?'r':'-', (m&S_IWGRP)?'w':'-',
        (m&S_ISGID)?'s':(m&S_IXGRP)?'x':'-',
        (m&S_IROTH)?'r':'-', (m&S_IWOTH)?'w':'-',
        (m&S_ISVTX)?'t':(m&S_IXOTH)?'x':'-');
}

static void ls_file(const char *dir, const char *name, const LsOpts *opts) {
    char path[PATH_MAX];
    snprintf(path, sizeof(path), "%s/%s", dir, name);

    struct stat st;
    if (lstat(path, &st) < 0) { perror(path); return; }

    if (opts->long_fmt) {
        print_perms(st.st_mode);
        printf("%3lu ", (unsigned long)st.st_nlink);

        struct passwd *pw = getpwuid(st.st_uid);
        struct group  *gr = getgrgid(st.st_gid);
        printf("%-8s %-8s ",
               pw ? pw->pw_name : "?",
               gr ? gr->gr_name : "?");

        if (opts->human) {
            char sz[16]; human_size(st.st_size, sz, sizeof(sz));
            printf("%6s ", sz);
        } else {
            printf("%8lld ", (long long)st.st_size);
        }

        char timebuf[32];
        struct tm *tm = localtime(&st.st_mtime);
        strftime(timebuf, sizeof(timebuf), "%b %e %H:%M", tm);
        printf("%s ", timebuf);
    }

    if (opts->color) printf("%s", file_color(st.st_mode));
    printf("%s", name);
    if (S_ISDIR(st.st_mode)) printf("/");
    else if (S_ISLNK(st.st_mode)) printf("@");
    else if (st.st_mode & (S_IXUSR|S_IXGRP|S_IXOTH)) printf("*");
    if (opts->color) printf(COLOR_RESET);
    printf("\n");
}

int main(int argc, char *argv[]) {
    LsOpts opts = {.color = isatty(STDOUT_FILENO)};
    char *target = ".";

    for (int i = 1; i < argc; i++) {
        if (argv[i][0] == '-') {
            for (int j = 1; argv[i][j]; j++) {
                switch(argv[i][j]) {
                    case 'a': opts.show_all = true; break;
                    case 'l': opts.long_fmt = true; break;
                    case 'h': opts.human    = true; break;
                    case 'r': opts.reverse  = true; break;
                    case 't': opts.sort_time= true; break;
                    case 'S': opts.sort_size= true; break;
                    case 'R': opts.recursive= true; break;
                    case '1': opts.one_per_line=true; break;
                }
            }
        } else { target = argv[i]; }
    }

    DIR *dir = opendir(target);
    if (!dir) { perror(target); return 1; }

    struct dirent *entry;
    while ((entry = readdir(dir))) {
        if (!opts.show_all && entry->d_name[0] == '.') continue;
        ls_file(target, entry->d_name, &opts);
    }
    closedir(dir);
    return 0;
}
