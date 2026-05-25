# NeonOS API Reference

## System Calls (256 total)

### File I/O
| # | Name | Signature | Description |
|---|------|-----------|-------------|
| 0 | read | `ssize_t read(int fd, void *buf, size_t n)` | Read from fd |
| 1 | write | `ssize_t write(int fd, const void *buf, size_t n)` | Write to fd |
| 2 | open | `int open(const char *path, int flags, mode_t mode)` | Open file |
| 3 | close | `int close(int fd)` | Close file descriptor |
| 4 | stat | `int stat(const char *path, struct stat *sb)` | File info |
| 8 | lseek | `off_t lseek(int fd, off_t off, int whence)` | Seek file |
| 9 | mmap | `void* mmap(void *addr, size_t len, int prot, int flags, int fd, off_t off)` | Map memory |

### Process
| # | Name | Signature | Description |
|---|------|-----------|-------------|
| 57 | fork | `pid_t fork(void)` | Create child process |
| 59 | execve | `int execve(const char *path, char **argv, char **envp)` | Execute program |
| 60 | exit | `void exit(int status)` | Terminate process |
| 61 | wait4 | `pid_t wait4(pid_t pid, int *status, int options, ...)` | Wait for child |
| 39 | getpid | `pid_t getpid(void)` | Get process ID |
| 62 | kill | `int kill(pid_t pid, int sig)` | Send signal |

### Network
| # | Name | Signature | Description |
|---|------|-----------|-------------|
| 41 | socket | `int socket(int domain, int type, int proto)` | Create socket |
| 42 | connect | `int connect(int fd, struct sockaddr *addr, socklen_t len)` | Connect |
| 43 | accept | `int accept(int fd, struct sockaddr *addr, socklen_t *len)` | Accept conn |
| 44 | sendto | `ssize_t sendto(int fd, void *buf, size_t n, int flags, ...)` | Send data |
| 45 | recvfrom | `ssize_t recvfrom(int fd, void *buf, size_t n, int flags, ...)` | Receive data |
| 49 | bind | `int bind(int fd, struct sockaddr *addr, socklen_t len)` | Bind socket |
| 50 | listen | `int listen(int fd, int backlog)` | Listen for connections |

### NeonOS-Specific (200-255)
| # | Name | Description |
|---|------|-------------|
| 200 | neon_lockdown | Activate lockdown level |
| 201 | neon_trust_query | Query process trust score |
| 202 | neon_usb_control | USB device control |
| 203 | neon_fw_rule | Add/remove firewall rule |
| 204 | neon_ids_query | Query IDS alert queue |
| 205 | neon_sandbox_enter | Enter process sandbox |
| 206 | neon_integrity_check | Check file/system integrity |
| 207 | neon_capability_set | Set process capabilities |

## Kernel API (for drivers/modules)

```c
/* Memory */
void *kmalloc(size_t size);
void  kfree(void *ptr);
void *kcalloc(size_t n, size_t size);
void *krealloc(void *ptr, size_t size);

/* Logging */
int kprintf(const char *fmt, ...);

/* Interrupts */
void cli(void);
void sti(void);
void register_irq_handler(int irq, void (*handler)(void));

/* Timers */
uint64_t kernel_uptime(void);
void     register_timer_callback(void (*cb)(void));

/* Process */
pid_t    get_current_pid(void);
void     schedule(void);
void     sched_yield(void);

/* Disk */
int disk_read(int fd, uint64_t offset, void *buf, size_t len);
int disk_write(int fd, uint64_t offset, const void *buf, size_t len);

/* Network */
int ip_send(uint32_t dst_ip, uint8_t proto, const void *data, uint16_t len);
void ip_register_protocol(uint8_t proto, void (*handler)(uint32_t, void *, uint16_t));

/* Security */
void security_monitoring_enable(uint32_t flags);
void usb_storage_block(void);
void firewall_add_block_ip(uint32_t ip, const char *reason);
void netfilter_lockdown_rules(void);
void process_whitelist_enable(int whitelist_id);
void vfs_remount_readonly(const char *path);
```

## NeonOS Python API

```python
# Lockdown
from system.lockdown.lockdown_mode import LockdownManager, Level
mgr = LockdownManager()
mgr.activate(Level.LOCKDOWN, reason="API call")
mgr.status()

# Trust Score
from system.trust_score.app_trust_score import TrustScoreEngine, AppProfile
engine = TrustScoreEngine()
profiles = engine.scan_all()

# File Check
from system.file_check.instant_file_check import check_file
result = check_file("/path/to/file")
print(result.risk_level, result.risk_score)

# USB Security
from security_tools.usb_security.usb_behavior_analyzer import USBAnalyzer
az = USBAnalyzer()
threats = az.scan("/media/usb0")
snap    = az.snapshot("/media/usb0")

# Anomaly Detection
from system.anomaly_engine.anomaly_prediction import AnomalyPredictionEngine
engine = AnomalyPredictionEngine()
alerts = engine.analyze_auth_log(open("/var/log/auth.log").readlines())
preds  = engine.predict_next_attack()

# Permission Firewall
from system.permission_firewall.permission_firewall import PermissionFirewall
fw = PermissionFirewall()
result = fw.check("firefox", "network", "google.com:443")  # "allow" | "deny" | "ask"
fw.set_rule("unknown_app", "network", "deny")

# Self-Healing
from system.self_healing.self_healing import SelfHealingCore
sh = SelfHealingCore()
sh.take_snapshot("baseline")
issues = sh.check_integrity()
sh.auto_heal()
```

## Hotkey API

```python
from userland.hotkey_daemon.neon_hotkeys import HotkeyDaemon
daemon = HotkeyDaemon(neon_dir="/opt/neonos")
daemon.execute_action("L")    # Lockdown
daemon.execute_action("S")    # Scan
daemon.interactive_mode()
```

## Error Codes

| Code | Name | Description |
|------|------|-------------|
| 0 | SUCCESS | Operation successful |
| -1 | EPERM | Permission denied |
| -2 | ENOENT | File not found |
| -5 | EIO | I/O error |
| -12 | ENOMEM | Out of memory |
| -13 | EACCES | Access denied |
| -17 | EEXIST | Already exists |
| -22 | EINVAL | Invalid argument |
| -28 | ENOSPC | No space left |
| -38 | ENOSYS | Not implemented |

## Build System

```makefile
# Build targets
make all         # Full build (kernel + userland + iso)
make kernel      # Kernel only
make userland    # Userland only
make iso         # Bootable ISO
make run         # Run in QEMU
make test        # Run test suite
make clean       # Clean build artifacts

# Build variables
ARCH=x86_64      # or arm64
DEBUG=1          # Enable debug symbols
LOCKDOWN=2       # Boot with lockdown level
```
