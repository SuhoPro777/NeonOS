#ifndef NEON_HOTKEYS_H
#define NEON_HOTKEYS_H
#include <stdint.h>
typedef void (*hk_callback)(uint32_t mods, uint32_t key, void *ud);
int  hotkey_register(uint32_t mods, uint32_t key, hk_callback cb,
                     void *ud, const char *desc);
int  hotkey_dispatch(uint32_t mods, uint32_t key);
void hotkey_list(void);
void hotkey_unregister(int id);
#define HK_CTRL  (1u<<0)
#define HK_ALT   (1u<<1)
#define HK_SHIFT (1u<<2)
#define HK_SUPER (1u<<3)
#endif
