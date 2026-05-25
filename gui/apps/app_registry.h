#ifndef NEON_APP_REGISTRY_H
#define NEON_APP_REGISTRY_H
void app_registry_init(void);
int  app_register(const char *name, const char *exec,
                  const char *icon, const char *cat);
void app_list(const char *filter_cat);
int  app_launch(const char *name);
#endif
