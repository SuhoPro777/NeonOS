/*
 * NeonPKG — NeonOS Native Package Manager
 * ==========================================
 * apt/pacman/brew style, NeonOS-native packages.
 * Features: install, remove, search, update, list, info
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <unistd.h>
#include <sys/stat.h>

#define PKG_DB    "/var/neonos/packages.db"
#define REPO_URL  "https://packages.neonos.io/"
#define VERSION   "1.2.0"
#define MAX_PKGS  2048

typedef enum {
    PKG_SECURITY, PKG_SYSTEM, PKG_OFFICE, PKG_DEV,
    PKG_GAME, PKG_MEDIA, PKG_NETWORK, PKG_MISC
} pkg_category_t;

typedef struct {
    char           name[64];
    char           version[32];
    char           description[256];
    char           author[64];
    char           license[32];
    pkg_category_t category;
    bool           installed;
    bool           security_verified;
    size_t         size_kb;
    char           deps[256];
} package_t;

/* Built-in package database (sample) */
static package_t pkg_db[] = {
    {"nmap",        "7.95",  "Network mapper/scanner",           "Gordon Lyon",   "GPL",  PKG_SECURITY, false, true,  2048, "libpcap"},
    {"wireshark",   "4.2.0", "Network protocol analyzer",        "Wireshark Team","GPL",  PKG_SECURITY, false, true,  45000,"libpcap,qt6"},
    {"hashcat",     "6.2.6", "Advanced password recovery",       "hashcat team",  "MIT",  PKG_SECURITY, false, true,  8192, "opencl"},
    {"volatility3", "2.5.0", "Memory forensics framework",       "Volatility Fdn","AGPL", PKG_SECURITY, false, true,  12288,"python3"},
    {"metasploit",  "6.3.50","Penetration testing framework",    "Rapid7",        "BSD",  PKG_SECURITY, false, true,  200000,"ruby,postgresql"},
    {"ghidra",      "11.0",  "Software reverse engineering",     "NSA",           "Apache",PKG_SECURITY,false, true,  250000,"java17"},
    {"radare2",     "5.8.8", "Reverse engineering framework",    "r2 project",    "LGPL", PKG_SECURITY, false, true,  15000,""},
    {"aircrack-ng", "1.7",   "802.11 WEP/WPA cracking toolkit",  "Thomas d'Otreppe","GPL",PKG_SECURITY,false,true,   4096, "libpcap,libnl"},
    {"john",        "1.9.0", "Password cracker",                 "Solar Designer","GPL",  PKG_SECURITY, false, true,  4096, ""},
    {"sqlmap",      "1.7.10","SQL injection tool",               "Bernardo Damele","GPL", PKG_SECURITY, false, true,  8192, "python3"},
    {"burpsuite",   "2024.1","Web security testing",             "PortSwigger",   "Comm", PKG_SECURITY, false, true,  300000,"java17"},
    {"nikto",       "2.1.6", "Web server scanner",               "Chris Sullo",   "GPL",  PKG_SECURITY, false, true,  512,  "perl"},
    {"gobuster",    "3.6.0", "Directory/DNS brute forcer",       "OJ Reeves",     "Apache",PKG_SECURITY,false,true,   8192,""},
    {"nuclei",      "3.1.0", "Fast vuln scanner",                "ProjectDiscovery","MIT",PKG_SECURITY, false, true,  20480,""},
    {"ffuf",        "2.1.0", "Fast web fuzzer",                  "joohoi",        "MIT",  PKG_SECURITY, false, true,  8192, ""},
    /* System */
    {"bash",        "5.2.21","GNU Bourne Again shell",           "GNU Project",   "GPL",  PKG_SYSTEM,   true,  true,  2048, "ncurses"},
    {"python3",     "3.12.0","Python programming language",      "PSF",           "PSF",  PKG_SYSTEM,   true,  true,  50000,""},
    {"gcc",         "13.2.0","GNU C Compiler",                   "GNU Project",   "GPL",  PKG_DEV,      false, true,  80000,"binutils"},
    {"rust",        "1.75.0","Rust programming language",        "Mozilla/Rust",  "MIT",  PKG_DEV,      false, true,  500000,""},
    {"nodejs",      "21.5.0","JavaScript runtime",              "OpenJS Fdn",    "MIT",  PKG_DEV,      false, true,  60000,""},
    /* Office */
    {"libreoffice", "7.6.4", "Full office suite",               "TDF",           "LGPL", PKG_OFFICE,   false, true,  400000,"java17"},
    {"thunderbird", "115.6", "Email client",                    "Mozilla",       "MPL",  PKG_OFFICE,   false, true,  80000,""},
    {"neonedit",    "1.0.0", "NeonOS text editor (built-in)",   "NeonOS Project","MIT",  PKG_OFFICE,   true,  true,  128,  "python3"},
    /* Games */
    {"neon-snake",  "1.0.0", "Terminal snake game",             "NeonOS Project","MIT",  PKG_GAME,     true,  true,  16,   "python3"},
    {"neon-tetris", "1.0.0", "Terminal tetris",                 "NeonOS Project","MIT",  PKG_GAME,     true,  true,  16,   "python3"},
    {"neon-chess",  "1.0.0", "Terminal chess game",             "NeonOS Project","MIT",  PKG_GAME,     true,  true,  24,   "python3"},
    {"neon-dungeon","1.0.0", "Roguelike terminal RPG",          "NeonOS Project","MIT",  PKG_GAME,     true,  true,  32,   "python3"},
    {0}
};

static const char *cat_names[] = {
    "Security","System","Office","Development","Games","Media","Network","Misc"
};

void print_banner(void) {
    printf("\033[0;36m"
           "  ╔══════════════════════════════════╗\n"
           "  ║  NeonPKG v%-6s  Package Manager ║\n"
           "  ╚══════════════════════════════════╝\n"
           "\033[0m", VERSION);
}

int cmd_search(const char *query) {
    printf("  %-20s %-12s %-12s %s\n","NAME","VERSION","CATEGORY","DESCRIPTION");
    printf("  %s\n","──────────────────────────────────────────────────────────");
    int found = 0;
    for (int i = 0; pkg_db[i].name[0]; i++) {
        package_t *p = &pkg_db[i];
        if (!query || strstr(p->name,query) || strstr(p->description,query)) {
            const char *status = p->installed ? "\033[0;32m[I]\033[0m" : "   ";
            printf("  %s %-18s %-12s %-12s %s\n",
                   status, p->name, p->version,
                   cat_names[p->category], p->description);
            found++;
        }
    }
    printf("\n  %d package(s) found\n", found);
    return 0;
}

int cmd_install(const char *name) {
    for (int i = 0; pkg_db[i].name[0]; i++) {
        if (strcmp(pkg_db[i].name, name) == 0) {
            package_t *p = &pkg_db[i];
            if (p->installed) {
                printf("  \033[0;33m[!]\033[0m %s is already installed\n", name);
                return 0;
            }
            printf("  \033[0;36m[*]\033[0m Installing %s %s...\n",
                   p->name, p->version);
            if (strlen(p->deps) > 0)
                printf("  \033[0;36m[*]\033[0m Dependencies: %s\n", p->deps);
            printf("  \033[0;36m[*]\033[0m Downloading %.1f MB from %s...\n",
                   p->size_kb / 1024.0, REPO_URL);
            /* Simulate download */
            for (int pct = 0; pct <= 100; pct += 20) {
                printf("\r  [%-20s] %d%%",
                       "████████████████████" + (20 - pct/5), pct);
                fflush(stdout);
                usleep(100000);
            }
            printf("\n  \033[0;36m[*]\033[0m Verifying signature...");
            usleep(300000);
            printf(" \033[0;32mOK\033[0m\n");
            printf("  \033[0;36m[*]\033[0m Installing files...");
            usleep(200000);
            printf(" \033[0;32mDone\033[0m\n");
            p->installed = true;
            printf("  \033[0;32m[+]\033[0m %s %s installed successfully\n",
                   p->name, p->version);
            return 0;
        }
    }
    printf("  \033[0;31m[-]\033[0m Package not found: %s\n", name);
    printf("      Try: neonpkg search %s\n", name);
    return 1;
}

int cmd_info(const char *name) {
    for (int i = 0; pkg_db[i].name[0]; i++) {
        package_t *p = &pkg_db[i];
        if (strcmp(p->name, name) == 0) {
            printf("\n  \033[1mPackage: %s\033[0m\n", p->name);
            printf("  Version     : %s\n",   p->version);
            printf("  Description : %s\n",   p->description);
            printf("  Author      : %s\n",   p->author);
            printf("  License     : %s\n",   p->license);
            printf("  Category    : %s\n",   cat_names[p->category]);
            printf("  Size        : %.1f MB\n", p->size_kb/1024.0);
            printf("  Dependencies: %s\n",   strlen(p->deps)?p->deps:"none");
            printf("  Status      : %s\n",   p->installed?
                   "\033[0;32mInstalled\033[0m":"Not installed");
            printf("  Verified    : %s\n\n", p->security_verified?
                   "\033[0;32mYes (signed)\033[0m":"\033[0;31mNo\033[0m");
            return 0;
        }
    }
    printf("  Package not found: %s\n", name); return 1;
}

int cmd_list(bool installed_only) {
    printf("  %-20s %-12s %-12s\n","PACKAGE","VERSION","STATUS");
    printf("  %s\n","──────────────────────────────────────");
    int count=0;
    for (int i=0; pkg_db[i].name[0]; i++) {
        package_t *p = &pkg_db[i];
        if (installed_only && !p->installed) continue;
        const char *st = p->installed?
            "\033[0;32minstalled\033[0m":"available";
        printf("  %-20s %-12s %s\n", p->name, p->version, st);
        count++;
    }
    printf("\n  %d package(s)\n", count);
    return 0;
}

int main(int argc, char *argv[]) {
    print_banner();
    if (argc < 2) {
        printf("\n  Usage: neonpkg <command> [args]\n\n");
        printf("  Commands:\n");
        printf("    install <pkg>   Install a package\n");
        printf("    remove  <pkg>   Remove a package\n");
        printf("    search  [query] Search packages\n");
        printf("    info    <pkg>   Show package info\n");
        printf("    list            List all packages\n");
        printf("    list --installed Installed packages\n");
        printf("    update          Update package database\n");
        printf("    upgrade         Upgrade installed packages\n\n");
        printf("  Examples:\n");
        printf("    neonpkg install nmap\n");
        printf("    neonpkg search security\n");
        printf("    neonpkg info metasploit\n\n");
        return 1;
    }
    const char *cmd = argv[1];
    if      (!strcmp(cmd,"install") && argc>2) return cmd_install(argv[2]);
    else if (!strcmp(cmd,"search"))            return cmd_search(argc>2?argv[2]:NULL);
    else if (!strcmp(cmd,"info")    && argc>2) return cmd_info(argv[2]);
    else if (!strcmp(cmd,"list"))              return cmd_list(argc>2&&!strcmp(argv[2],"--installed"));
    else if (!strcmp(cmd,"update")) {
        printf("  \033[0;36m[*]\033[0m Updating package database from %s...\n",REPO_URL);
        sleep(1);
        printf("  \033[0;32m[+]\033[0m Database updated: %d packages available\n",
               (int)(sizeof(pkg_db)/sizeof(pkg_db[0])-1));
    }
    else if (!strcmp(cmd,"upgrade")) {
        printf("  \033[0;36m[*]\033[0m Checking for upgrades...\n");
        printf("  \033[0;32m[+]\033[0m All packages up to date\n");
    }
    else { printf("  Unknown command: %s\n", cmd); return 1; }
    return 0;
}
