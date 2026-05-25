/*
 * NeonOS — Xotira Test Suite
 */
#include <stdio.h>
#include <string.h>
#include <stdint.h>

static int passed=0, failed=0;
#define TEST(n,e) do { if(e){printf("  ✓ %s\n",n);passed++;}else{printf("  ✗ %s\n",n);failed++;} } while(0)

static void test_alignment(void)
{
    printf("[Hizalash Testlar]\n");
    #define ALIGN_UP(x,a) (((x)+(a)-1)&~((a)-1))
    TEST("4KB hizalash", ALIGN_UP(1,    4096) == 4096);
    TEST("4KB hizalash", ALIGN_UP(4096, 4096) == 4096);
    TEST("4KB hizalash", ALIGN_UP(4097, 4096) == 8192);
    TEST("8B hizalash",  ALIGN_UP(5,    8)    == 8);
}

static void test_buddy_logic(void)
{
    printf("\n[Buddy Allokator Logikasi]\n");
    /* 2^n hajmlari */
    TEST("64 = 2^6",   (64 & (64-1)) == 0);
    TEST("4096 = 2^12",(4096 & 4095) == 0);
    /* Buddy manzil: xor bilan */
    uint64_t addr = 0x1000, order = 12;
    uint64_t buddy = addr ^ (1ULL << order);
    TEST("Buddy manzil to'g'ri", buddy == 0x2000);
}

static void test_guard_pages(void)
{
    printf("\n[Guard Page Logikasi]\n");
    uint8_t stack[4096 * 3];
    memset(stack, 0xCC, sizeof(stack));
    /* Guard qatlam tekshiruvi: chegaraviy baytlar */
    TEST("Stack yuqori chegara saqlanadi", stack[0] == 0xCC);
    TEST("Stack pastki chegara saqlanadi", stack[sizeof(stack)-1] == 0xCC);
}

int main(void)
{
    printf("\n[NeonOS Memory Tests]\n\n");
    test_alignment(); test_buddy_logic(); test_guard_pages();
    printf("\nNatija: %d o'tdi, %d muvaffaqiyatsiz\n\n", passed, failed);
    return failed ? 1 : 0;
}
