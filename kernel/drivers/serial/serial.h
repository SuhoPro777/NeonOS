#ifndef NEON_SERIAL_H
#define NEON_SERIAL_H

#include <stdint.h>

#ifndef SERIAL_COM1
#define SERIAL_COM1 0x3F8
#define SERIAL_COM2 0x2F8
#endif

void serial_init(uint16_t port);
void serial_write_char(char c);
void serial_write_str(const char *str);

#endif /* NEON_SERIAL_H */
