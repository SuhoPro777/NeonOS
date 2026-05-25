#ifndef NEON_STRING_H
#define NEON_STRING_H
#include <stddef.h>
#include <stdint.h>
size_t neon_strlen(const char *s);
int    neon_strcmp(const char *a, const char *b);
int    neon_strncmp(const char *a, const char *b, size_t n);
char  *neon_strcpy(char *dst, const char *src);
char  *neon_strncpy(char *dst, const char *src, size_t n);
char  *neon_strcat(char *dst, const char *src);
char  *neon_strchr(const char *s, int c);
char  *neon_strstr(const char *hay, const char *needle);
void  *neon_memset(void *dst, int c, size_t n);
void  *neon_memcpy(void *dst, const void *src, size_t n);
int    neon_memcmp(const void *a, const void *b, size_t n);
int    neon_memcmp_ct(const void *a, const void *b, size_t n);
void   neon_u64tostr(uint64_t val, char *buf, int base);
#endif
