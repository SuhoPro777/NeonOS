# NeonOS Architecture Overview

## System Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                     USER APPLICATIONS                        │
│  Web Browser | Office Suite | Terminal | Security Tools      │
├─────────────────────────────────────────────────────────────┤
│                     SYSTEM LIBRARIES                         │
│  libc | libm | libssl | libcrypto | neon_std                 │
├─────────────────────────────────────────────────────────────┤
│                   SYSTEM CALL INTERFACE                       │
│  int 0x80 / syscall instruction (256 system calls)           │
├──────────────────┬──────────────────────────────────────────┤
│   VFS LAYER      │  NETWORK STACK   │  SECURITY MODULE       │
│  ext4/fat32/tmpfs│  TCP/UDP/IP/ICMP │  Sandbox/Caps/Crypto   │
├──────────────────┴──────────────────┴──────────────────────┤
│                      KERNEL CORE                             │
│  ┌───────────┐ ┌───────────┐ ┌───────────┐ ┌───────────┐   │
│  │  Memory   │ │ Scheduler │ │Interrupts │ │  Drivers  │   │
│  │ PMM/VMM   │ │ Round-Rob │ │  IDT/IRQ  │ │ Disk/Net  │   │
│  │ Paging    │ │ Priority  │ │ Exceptions│ │ KB/Mouse  │   │
│  └───────────┘ └───────────┘ └───────────┘ └───────────┘   │
├─────────────────────────────────────────────────────────────┤
│                     HARDWARE LAYER                           │
│  x86_64 CPU | RAM | NVMe/SSD | Network Card | USB | PCIe    │
└─────────────────────────────────────────────────────────────┘
```

## Key Design Principles

### 1. Security-First Design
- Mandatory Access Control (MAC) at kernel level
- Capability-based security model
- All processes run in sandboxed environments
- Cryptographic verification of system binaries
- KASLR, SMEP, SMAP, Stack Canaries, NX bits

### 2. Microkernel-Inspired Modularity
- Kernel provides only essential services
- Drivers can run in user space
- IPC via message passing
- Clean separation of concerns

### 3. Performance
- O(1) scheduler with priority queues
- Lock-free data structures where possible
- NUMA-aware memory allocation
- Zero-copy I/O with DMA
- NVMe async I/O support

## Memory Layout (x86_64)

```
Virtual Address Space:
0x0000000000000000 - 0x00007FFFFFFFFFFF  User space (128TB)
  0x400000         Program start
  0x7FFE0000       User stack (grows down)

0xFFFF800000000000 - 0xFFFFFFFFFFFFFFFF  Kernel space (128TB)
  0xFFFF800000000000  Direct physical mapping
  0xFFFF888000000000  vmalloc area
  0xFFFFFF8000000000  Kernel modules
  0xFFFFFFFF80000000  Kernel code/data
  0xFFFFFFFF90000000  Kernel heap (64MB initial)
```

## Process Model

```
Process States:
  NEW ──→ READY ──→ RUNNING ──→ ZOMBIE
              ↑         │
              └── BLOCKED ←─── I/O Wait
                         └─→ SLEEPING (timer)

Scheduling:
  - 8 priority levels (0=lowest, 7=RT)
  - Round-robin within each priority
  - Time slice: 10ms (adjustable)
  - Preemptive with voluntary yield
  - O(1) scheduler complexity
```

## Filesystem Hierarchy

```
/
├── boot/        Bootloader, kernel image
├── bin/         Essential user binaries
├── sbin/        System admin binaries
├── lib/         Shared libraries
├── etc/         Configuration files
├── dev/         Device files
├── proc/        Process information (procfs)
├── sys/         Kernel/hardware info (sysfs)
├── tmp/         Temporary files (tmpfs)
├── home/        User home directories
├── root/        Root user home
├── usr/
│   ├── bin/     User programs
│   ├── lib/     User libraries
│   ├── share/   Architecture-independent data
│   └── local/   Locally installed software
├── var/
│   ├── log/     Log files
│   ├── spool/   Spool directories
│   └── cache/   Application caches
├── opt/         Optional software packages
├── security/    Security tools (NeonOS-specific)
└── neon/        NeonOS-specific tools and configs
```

## Security Architecture

### Capability System
- Each process has a set of capabilities
- Fine-grained permissions (not just root/user)
- Capabilities: NET_ADMIN, SYS_PTRACE, CAP_AUDIT, etc.

### Sandbox Levels
- Level 0: Full system access (root)
- Level 1: Limited syscalls (no raw sockets, no ptrace)
- Level 2: Restricted (no fork, limited FS)
- Level 3: Extreme isolation (seccomp, namespaces)

### Crypto Primitives
- AES-256-GCM for symmetric encryption
- ChaCha20-Poly1305 for streaming
- RSA-4096 / Ed25519 for asymmetric
- SHA-256/512, BLAKE3 for hashing
- Argon2id for password hashing
- Secure random: hardware RDRAND + ChaCha20

## Network Stack

```
Application Layer: HTTP, HTTPS, SSH, DNS, FTP
         ↓↑
Transport Layer:   TCP (full RFC 793), UDP, SCTP
         ↓↑
Network Layer:     IP, IPv6, ICMP, ARP
         ↓↑
Data Link Layer:   Ethernet, WiFi (802.11)
         ↓↑
Physical Layer:    NIC Drivers (virtio, e1000, rtl8169)
```
