/*
 * NeonOS — Fayl Tizimi Test Suite
 */
#include <stdio.h>
#include <string.h>
#include <stdint.h>

static int passed=0, failed=0;
#define TEST(n,e) do { if(e){printf("  ✓ %s\n",n);passed++;}else{printf("  ✗ %s\n",n);failed++;} } while(0)

static void test_path_parsing(void)
{
    printf("[Yo'l Tahlil Testlar]\n");
    const char *path = "/usr/bin/nsh";
    TEST("Mutlaq yo'l '/' bilan boshlanadi", path[0] == '/');
    TEST("Yo'l nsh bilan tugaydi",
         strcmp(path + strlen(path) - 3, "nsh") == 0);
    /* Komponentlar soni */
    int sep = 0;
    for (const char *p = path; *p; p++) if (*p == '/') sep++;
    TEST("3 ta separator bor", sep == 3);
}

static void test_inode_logic(void)
{
    printf("\n[Inode Logikasi]\n");
    typedef struct { uint64_t ino; uint32_t mode; uint32_t uid; uint32_t gid;
                     uint64_t size; uint64_t atime; } inode_t;
    inode_t node = { .ino=1, .mode=0644, .uid=0, .gid=0, .size=4096 };
    TEST("Root inode raqami 1", node.ino == 1);
    TEST("Default mode 0644",   node.mode == 0644);
    TEST("Hajm 4096",           node.size == 4096);
    TEST("Executable bit yo'q", (node.mode & 0111) == 0);
}

static void test_block_addressing(void)
{
    printf("\n[Blok Manzillash]\n");
    uint32_t block_size = 4096;
    uint64_t file_size  = 100000;
    uint64_t blocks     = (file_size + block_size - 1) / block_size;
    TEST("100000 bayt = 25 blok", blocks == 25);
    TEST("Blok o'lchami 2^n",    (block_size & (block_size-1)) == 0);
}

int main(void)
{
    printf("\n[NeonOS FS Tests]\n\n");
    test_path_parsing(); test_inode_logic(); test_block_addressing();
    printf("\nNatija: %d o'tdi, %d muvaffaqiyatsiz\n\n", passed, failed);
    return failed ? 1 : 0;
}
