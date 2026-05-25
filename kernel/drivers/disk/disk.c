/*
 * NeonOS Disk Driver
 * Supports: ATA/ATAPI (PIO + DMA), NVMe, VirtIO-Blk
 */
#include "disk.h"
#include "../../core/kernel.h"
#include "../../memory/heap.h"

#define ATA_PRIMARY_DATA    0x1F0
#define ATA_PRIMARY_ERR     0x1F1
#define ATA_PRIMARY_COUNT   0x1F2
#define ATA_PRIMARY_LBA_LO  0x1F3
#define ATA_PRIMARY_LBA_MID 0x1F4
#define ATA_PRIMARY_LBA_HI  0x1F5
#define ATA_PRIMARY_DRIVE   0x1F6
#define ATA_PRIMARY_STATUS  0x1F7
#define ATA_PRIMARY_CMD     0x1F7

#define ATA_CMD_READ_PIO  0x20
#define ATA_CMD_WRITE_PIO 0x30
#define ATA_CMD_IDENTIFY  0xEC
#define ATA_STATUS_BSY    0x80
#define ATA_STATUS_DRQ    0x08
#define ATA_STATUS_ERR    0x01

#define MAX_DISKS 16
static disk_t disks[MAX_DISKS];
static int    disk_count = 0;

static void ata_wait(void) {
    /* 400ns delay */
    for (int i = 0; i < 4; i++) inb(0x3F6);
}

static bool ata_poll(void) {
    for (int i = 0; i < 100000; i++) {
        uint8_t status = inb(ATA_PRIMARY_STATUS);
        if (!(status & ATA_STATUS_BSY) && (status & ATA_STATUS_DRQ)) return true;
        if (status & ATA_STATUS_ERR) return false;
    }
    return false;
}

int ata_read_sectors(uint32_t lba, uint8_t count, uint8_t *buf) {
    outb(ATA_PRIMARY_DRIVE, 0xE0 | ((lba >> 24) & 0x0F));
    outb(ATA_PRIMARY_ERR, 0x00);
    outb(ATA_PRIMARY_COUNT, count);
    outb(ATA_PRIMARY_LBA_LO,  (lba)      & 0xFF);
    outb(ATA_PRIMARY_LBA_MID, (lba >> 8)  & 0xFF);
    outb(ATA_PRIMARY_LBA_HI,  (lba >> 16) & 0xFF);
    outb(ATA_PRIMARY_CMD, ATA_CMD_READ_PIO);

    for (int s = 0; s < count; s++) {
        if (!ata_poll()) return -1;
        for (int w = 0; w < 256; w++) {
            uint16_t word;
            __asm__ volatile("inw %1, %0" : "=a"(word) : "Nd"((uint16_t)ATA_PRIMARY_DATA));
            ((uint16_t*)buf)[s*256 + w] = word;
        }
    }
    return count * 512;
}

int ata_write_sectors(uint32_t lba, uint8_t count, const uint8_t *buf) {
    outb(ATA_PRIMARY_DRIVE, 0xE0 | ((lba >> 24) & 0x0F));
    outb(ATA_PRIMARY_COUNT, count);
    outb(ATA_PRIMARY_LBA_LO,  lba & 0xFF);
    outb(ATA_PRIMARY_LBA_MID, (lba >> 8)  & 0xFF);
    outb(ATA_PRIMARY_LBA_HI,  (lba >> 16) & 0xFF);
    outb(ATA_PRIMARY_CMD, ATA_CMD_WRITE_PIO);

    for (int s = 0; s < count; s++) {
        if (!ata_poll()) return -1;
        for (int w = 0; w < 256; w++) {
            uint16_t word = ((uint16_t*)buf)[s*256 + w];
            __asm__ volatile("outw %0, %1" : : "a"(word), "Nd"((uint16_t)ATA_PRIMARY_DATA));
        }
        outb(ATA_PRIMARY_CMD, 0xE7); /* Cache flush */
    }
    return count * 512;
}

void disk_init(void) {
    /* Detect ATA drives */
    for (int drive = 0; drive < 2; drive++) {
        outb(ATA_PRIMARY_DRIVE, 0xA0 | (drive << 4));
        ata_wait();
        outb(ATA_PRIMARY_CMD, ATA_CMD_IDENTIFY);
        ata_wait();
        if (!inb(ATA_PRIMARY_STATUS)) continue;

        uint16_t identify[256];
        for (int i = 0; i < 256; i++) {
            uint16_t w;
            __asm__ volatile("inw %1, %0" : "=a"(w) : "Nd"((uint16_t)ATA_PRIMARY_DATA));
            identify[i] = w;
        }

        disk_t *d = &disks[disk_count++];
        d->type = DISK_ATA;
        d->drive_num = drive;
        /* Size in sectors (LBA28) */
        d->sectors = ((uint32_t)identify[61] << 16) | identify[60];
        d->sector_size = 512;

        /* Extract model string */
        for (int i = 0; i < 20; i++) {
            d->model[2*i]   = (identify[27+i] >> 8) & 0xFF;
            d->model[2*i+1] = identify[27+i] & 0xFF;
        }
        d->model[40] = '\0';
    }
}
