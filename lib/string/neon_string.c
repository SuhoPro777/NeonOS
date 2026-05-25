/*
 * ╔══════════════════════════════════════════════════════════╗
 * ║   NeonOS — String Kutubxona (libc-siz freestanding)     ║
 * ╚══════════════════════════════════════════════════════════╝
 */
#include "neon_string.h"
#include <stdint.h>
#include <stddef.h>

size_t neon_strlen(const char *s)
{ const char *p = s; while (*p) p++; return p - s; }

int neon_strcmp(const char *a, const char *b)
{ while (*a && (*a == *b)) { a++; b++; } return (unsigned char)*a - (unsigned char)*b; }

int neon_strncmp(const char *a, const char *b, size_t n)
{
    while (n && *a && (*a == *b)) { a++; b++; n--; }
    return n ? ((unsigned char)*a - (unsigned char)*b) : 0;
}

char *neon_strcpy(char *dst, const char *src)
{ char *r = dst; while ((*dst++ = *src++)); return r; }

char *neon_strncpy(char *dst, const char *src, size_t n)
{
    char *r = dst;
    while (n && (*dst++ = *src++)) n--;
    while (n--) *dst++ = '\0';
    return r;
}

char *neon_strcat(char *dst, const char *src)
{
    char *r = dst;
    while (*dst) dst++;
    while ((*dst++ = *src++));
    return r;
}

char *neon_strchr(const char *s, int c)
{
    while (*s) { if (*s == (char)c) return (char*)s; s++; }
    return (c == 0) ? (char*)s : NULL;
}

char *neon_strstr(const char *hay, const char *needle)
{
    size_t nl = neon_strlen(needle);
    if (!nl) return (char*)hay;
    for (; *hay; hay++)
        if (*hay == *needle && neon_strncmp(hay, needle, nl) == 0)
            return (char*)hay;
    return NULL;
}

void *neon_memset(void *dst, int c, size_t n)
{ uint8_t *p = dst; while (n--) *p++ = (uint8_t)c; return dst; }

void *neon_memcpy(void *dst, const void *src, size_t n)
{ uint8_t *d = dst; const uint8_t *s = src; while (n--) *d++ = *s++; return dst; }

int neon_memcmp(const void *a, const void *b, size_t n)
{
    const uint8_t *p = a, *q = b;
    while (n--) if (*p != *q) return *p - *q; else { p++; q++; }
    return 0;
}

/* Xavfsiz memcmp: constant-time (yon kanal hujumiga qarshi) */
int neon_memcmp_ct(const void *a, const void *b, size_t n)
{
    const volatile uint8_t *p = a, *q = b;
    volatile uint8_t diff = 0;
    while (n--) diff |= (*p++ ^ *q++);
    return (int)diff;
}

/* uint64 -> string */
void neon_u64tostr(uint64_t val, char *buf, int base)
{
    static const char digits[] = "0123456789abcdef";
    char tmp[65]; int i = 0;
    if (val == 0) { buf[0]='0'; buf[1]='\0'; return; }
    while (val) { tmp[i++] = digits[val % base]; val /= base; }
    for (int j = 0; j < i; j++) buf[j] = tmp[i-1-j];
    buf[i] = '\0';
}
