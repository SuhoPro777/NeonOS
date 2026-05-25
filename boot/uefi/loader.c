/*
 * NeonOS UEFI Bootloader
 * EFI application that loads and boots the NeonOS kernel
 */

#include <efi.h>
#include <efilib.h>

#define NEONOS_VERSION L"1.0.0"
#define KERNEL_PATH    L"\\boot\\kernel.bin"
#define KERNEL_LOAD    ((VOID*)0x100000)

/* Memory type for OS loader */
#define NEONOS_RUNTIME_DATA 0x80000000

EFI_STATUS EFIAPI efi_main(EFI_HANDLE ImageHandle,
                             EFI_SYSTEM_TABLE *SystemTable) {
    EFI_STATUS status;
    InitializeLib(ImageHandle, SystemTable);

    /* Clear screen and print banner */
    uefi_call_wrapper(ST->ConOut->ClearScreen, 1, ST->ConOut);
    Print(L"\n");
    Print(L"  ████████╗ ██╗ NeonOS UEFI Loader v" NEONOS_VERSION L"\n");
    Print(L"  ╚══██╔══╝ ██║ \n");
    Print(L"     ██║    ██║ Loading NeonOS kernel...\n");
    Print(L"  ══════════╝  \n\n");

    /* Get memory map before loading */
    UINTN MapSize = 0, MapKey, DescriptorSize;
    UINT32 DescriptorVersion;
    EFI_MEMORY_DESCRIPTOR *MemMap = NULL;

    /* First call to get size */
    status = uefi_call_wrapper(BS->GetMemoryMap, 5,
                                &MapSize, MemMap, &MapKey,
                                &DescriptorSize, &DescriptorVersion);

    MapSize += 2 * DescriptorSize;
    status = uefi_call_wrapper(BS->AllocatePool, 3,
                                EfiLoaderData, MapSize, (VOID**)&MemMap);
    if (EFI_ERROR(status)) {
        Print(L"[-] Failed to allocate memory map buffer\n");
        return status;
    }

    /* Load kernel from disk */
    Print(L"[*] Loading kernel from " KERNEL_PATH L"...\n");

    EFI_LOADED_IMAGE *LoadedImage;
    EFI_GUID lipGuid = EFI_LOADED_IMAGE_PROTOCOL_GUID;
    status = uefi_call_wrapper(BS->HandleProtocol, 3,
                                ImageHandle, &lipGuid, (VOID**)&LoadedImage);

    EFI_FILE_IO_INTERFACE *IoVolume;
    EFI_GUID fsGuid = EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID;
    status = uefi_call_wrapper(BS->HandleProtocol, 3,
                                LoadedImage->DeviceHandle, &fsGuid,
                                (VOID**)&IoVolume);

    EFI_FILE *RootFs;
    status = uefi_call_wrapper(IoVolume->OpenVolume, 2, IoVolume, &RootFs);

    EFI_FILE *KernelFile;
    status = uefi_call_wrapper(RootFs->Open, 5, RootFs, &KernelFile,
                                KERNEL_PATH, EFI_FILE_MODE_READ, 0);
    if (EFI_ERROR(status)) {
        Print(L"[-] Cannot find kernel: " KERNEL_PATH L"\n");
        return status;
    }

    /* Get kernel file size */
    EFI_FILE_INFO *FileInfo;
    UINTN FileInfoSize = sizeof(EFI_FILE_INFO) + 512;
    EFI_GUID fileInfoGuid = EFI_FILE_INFO_ID;
    uefi_call_wrapper(BS->AllocatePool, 3,
                       EfiLoaderData, FileInfoSize, (VOID**)&FileInfo);
    uefi_call_wrapper(KernelFile->GetInfo, 4, KernelFile,
                       &fileInfoGuid, &FileInfoSize, FileInfo);

    UINTN KernelSize = FileInfo->FileSize;
    Print(L"[*] Kernel size: %llu bytes\n", KernelSize);

    /* Allocate memory for kernel */
    VOID *KernelBuffer;
    status = uefi_call_wrapper(BS->AllocatePool, 3,
                                EfiLoaderData, KernelSize, &KernelBuffer);

    /* Read kernel into memory */
    status = uefi_call_wrapper(KernelFile->Read, 3,
                                KernelFile, &KernelSize, KernelBuffer);
    uefi_call_wrapper(KernelFile->Close, 1, KernelFile);

    /* Get final memory map and exit boot services */
    status = uefi_call_wrapper(BS->GetMemoryMap, 5,
                                &MapSize, MemMap, &MapKey,
                                &DescriptorSize, &DescriptorVersion);

    Print(L"[+] Exiting UEFI boot services...\n");
    status = uefi_call_wrapper(BS->ExitBootServices, 2,
                                ImageHandle, MapKey);
    if (EFI_ERROR(status)) {
        Print(L"[-] ExitBootServices failed!\n");
        return status;
    }

    /* Jump to kernel - pass memory map as boot info */
    typedef void (*kernel_entry_t)(UINTN, EFI_MEMORY_DESCRIPTOR*, UINTN, UINT32);
    kernel_entry_t kernel_main = (kernel_entry_t)KernelBuffer;
    kernel_main(MapSize, MemMap, DescriptorSize, DescriptorVersion);

    /* Should never reach here */
    return EFI_SUCCESS;
}
