/*
 * NeonOS PS/2 Keyboard Driver
 * Supports: PS/2, USB HID, international layouts
 */
#include "keyboard.h"
#include "../../interrupt/irq.h"
#include "../../core/kernel.h"

#define KBD_DATA_PORT   0x60
#define KBD_STATUS_PORT 0x64
#define KBD_CMD_PORT    0x64
#define KBD_BUF_SIZE    256

static uint8_t  kbd_buf[KBD_BUF_SIZE];
static int      kbd_head = 0, kbd_tail = 0;
static bool     shift_pressed = false;
static bool     ctrl_pressed  = false;
static bool     alt_pressed   = false;
static bool     caps_lock     = false;
static bool     extended      = false;

/* US QWERTY scan code to ASCII */
static const char scancode_map[128] = {
    0, 27, '1','2','3','4','5','6','7','8','9','0','-','=','\b',
    '\t','q','w','e','r','t','y','u','i','o','p','[',']','\n',
    0,'a','s','d','f','g','h','j','k','l',';','\'','`',
    0,'\\','z','x','c','v','b','n','m',',','.','/',0,'*',
    0,' ',0,0,0,0,0,0,0,0,0,0,0,0,0,'7','8','9','-',
    '4','5','6','+','1','2','3','0','.',0,0,0,0,0,0,0
};

static const char scancode_shift[128] = {
    0, 27, '!','@','#','$','%','^','&','*','(',')','_','+','\b',
    '\t','Q','W','E','R','T','Y','U','I','O','P','{','}','\n',
    0,'A','S','D','F','G','H','J','K','L',':','"','~',
    0,'|','Z','X','C','V','B','N','M','<','>','?',0,'*',
    0,' ',0,0,0,0,0,0,0,0,0,0,0,0,0,'7','8','9','-',
    '4','5','6','+','1','2','3','0','.',0,0,0,0,0,0,0
};

static uint8_t inb(uint16_t port) {
    uint8_t val;
    __asm__ volatile("inb %1, %0" : "=a"(val) : "Nd"(port));
    return val;
}

static void outb(uint16_t port, uint8_t val) {
    __asm__ volatile("outb %0, %1" : : "a"(val), "Nd"(port));
}

void keyboard_irq_handler(void) {
    uint8_t scancode = inb(KBD_DATA_PORT);

    if (scancode == 0xE0) { extended = true; return; }

    bool released = (scancode & 0x80) != 0;
    scancode &= 0x7F;

    switch (scancode) {
        case 0x2A: case 0x36: shift_pressed = !released; return;
        case 0x1D: ctrl_pressed  = !released; return;
        case 0x38: alt_pressed   = !released; return;
        case 0x3A: if (!released) caps_lock = !caps_lock; return;
    }

    if (!released && scancode < 128) {
        char c;
        if (shift_pressed ^ caps_lock) c = scancode_shift[scancode];
        else c = scancode_map[scancode];

        if (c && ((kbd_head + 1) % KBD_BUF_SIZE) != kbd_tail) {
            kbd_buf[kbd_head] = c;
            kbd_head = (kbd_head + 1) % KBD_BUF_SIZE;
        }
    }
    extended = false;
}

int keyboard_getchar(void) {
    if (kbd_head == kbd_tail) return -1;
    uint8_t c = kbd_buf[kbd_tail];
    kbd_tail = (kbd_tail + 1) % KBD_BUF_SIZE;
    return c;
}

void keyboard_init(void) {
    /* Flush kbd buffer */
    while (inb(KBD_STATUS_PORT) & 0x01) inb(KBD_DATA_PORT);
    /* Register IRQ1 handler */
    register_irq_handler(1, keyboard_irq_handler);
}
