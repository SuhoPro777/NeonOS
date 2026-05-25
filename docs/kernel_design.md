# NeonOS Kernel Design Document

## Overview
NeonOS uses a monolithic kernel architecture with modular design principles.
The kernel is written in C11 and x86_64 Assembly.

## Boot Process
1. BIOS/UEFI loads stage1 bootloader from MBR (512 bytes)
2. Stage1 loads stage2 from disk sectors 2-17
3. Stage2 enables A20, sets up GDT, enters protected mode
4. Stage2 loads kernel ELF from disk into physical memory
5. Stage2 sets up initial page tables, jumps to kernel
6. Kernel initializes in 64-bit long mode
7. Memory manager, scheduler, drivers initialize
8. Init process (PID 1) starts from /sbin/init
9. Init starts system services and login manager

## Interrupt Handling
- IDT has 256 entries (0-31: exceptions, 32-47: IRQs, 48-255: software)
- Hardware IRQs remapped from 0-15 to 32-47 via 8259 PIC / APIC
- System calls via `int 0x80` or `syscall` instruction
- Each interrupt saves all registers, handles, restores, iretq

## Memory Management
### Physical Memory Manager (PMM)
- Bitmap allocator: 1 bit per 4KB page
- O(n) allocation, O(1) deallocation
- NUMA-aware: separate bitmaps per memory region

### Virtual Memory Manager (VMM)
- 4-level paging (PML4 → PDPT → PD → PT)
- On-demand paging (page faults allocate pages)
- Copy-on-Write for fork()
- Memory-mapped files via mmap()
- Huge pages (2MB) for performance-critical regions

### Heap Allocator
- Free-list based with coalescing
- slab allocator for fixed-size kernel objects
- kmalloc/kfree for variable-size allocations

## Scheduler
The scheduler uses a multi-level feedback queue:
- 8 priority levels
- Each level is a circular doubly-linked list
- Timer interrupt drives preemption (1000 Hz)
- Processes that use too much CPU are lowered in priority
- I/O-bound processes are boosted

## System Calls (256 total)
Key syscalls:
- 0: read, 1: write, 2: open, 3: close
- 4: stat, 5: fstat, 7: poll, 9: mmap
- 11: munmap, 12: brk, 14: rt_sigaction
- 22: pipe, 24: sched_yield, 32: dup, 33: dup2
- 39: getpid, 56: clone/fork, 57: fork, 59: execve
- 60: exit, 61: wait4, 63: uname, 78: getdents
- 257: openat, 292: dup3
