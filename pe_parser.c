#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>

#pragma pack(push,1)

// Data Directory
typedef struct {
    uint32_t VirtualAddress;
    uint32_t Size;
} IMAGE_DATA_DIRECTORY;

// Import Descriptor
typedef struct {
    uint32_t OriginalFirstThunk;
    uint32_t TimeDateStamp;
    uint32_t ForwarderChain;
    uint32_t Name;
    uint32_t FirstThunk;
} IMAGE_IMPORT_DESCRIPTOR;

// Section Header
typedef struct {
    uint8_t  Name[8];
    uint32_t VirtualAddress;
    uint32_t SizeOfRawData;
    uint32_t PointerToRawData;
    uint32_t PointerToRelocations;
    uint32_t PointerToLinenumbers;
    uint16_t NumberOfRelocations;
    uint16_t NumberOfLinenumbers;
    uint32_t Characteristics;
} IMAGE_SECTION_HEADER;

#pragma pack(pop)


// ✅ RVA → File Offset
uint32_t rva_to_offset(uint32_t rva, IMAGE_SECTION_HEADER *sections, int count) {
    for (int i = 0; i < count; i++) {
        uint32_t va = sections[i].VirtualAddress;
        uint32_t raw = sections[i].PointerToRawData;
        uint32_t size = sections[i].SizeOfRawData;

        if (rva >= va && rva < va + size) {
            return raw + (rva - va);
        }
    }
    return 0;
}


void parse_pe(const char *filename) {

    FILE *f = fopen(filename, "rb");
    if (!f) {
        printf("File open failed\n");
        return;
    }

    // ===== MZ Header =====
    uint16_t mz;
    fread(&mz, 2, 1, f);

    if (mz != 0x5A4D) {
        printf("Not a valid EXE\n");
        return;
    }

    printf("[OK] MZ Header found\n");

    // PE offset
    fseek(f, 0x3C, SEEK_SET);
    uint32_t pe_offset;
    fread(&pe_offset, 4, 1, f);

    fseek(f, pe_offset, SEEK_SET);

    // ===== PE Header =====
    uint32_t pe_sig;
    fread(&pe_sig, 4, 1, f);

    if (pe_sig != 0x4550) {
        printf("Invalid PE\n");
        return;
    }

    printf("[OK] PE Header found\n");

    // Skip COFF
    fseek(f, 20, SEEK_CUR);

    long opt_start = ftell(f);

    // Magic
    uint16_t magic;
    fread(&magic, 2, 1, f);

    printf("magic: 0x%X\n", magic);

    if (magic == 0x20B) {
        printf("[INFO] 64-bit PE\n");
        fseek(f, opt_start + 112, SEEK_SET);
    } else {
        printf("[INFO] 32-bit PE\n");
        fseek(f, opt_start + 96, SEEK_SET);
    }

    // Import Directory
    IMAGE_DATA_DIRECTORY importDir;

    // skip export
    fseek(f, sizeof(IMAGE_DATA_DIRECTORY), SEEK_CUR);

    fread(&importDir, sizeof(importDir), 1, f);

    printf("Import RVA: 0x%X\n", importDir.VirtualAddress);

    // ===== Read section headers =====
    fseek(f, pe_offset + 6, SEEK_SET);
    uint16_t sections_count;
    fread(&sections_count, 2, 1, f);

    fseek(f, pe_offset + 20, SEEK_SET);
    uint16_t opt_size;
    fread(&opt_size, 2, 1, f);

    fseek(f, pe_offset + 24 + opt_size, SEEK_SET);

    IMAGE_SECTION_HEADER sections[20];
    fread(sections, sizeof(IMAGE_SECTION_HEADER), sections_count, f);

    // ===== Convert RVA =====
    uint32_t import_offset = rva_to_offset(importDir.VirtualAddress, sections, sections_count);

    if (import_offset == 0) {
        printf("No import table\n");
        return;
    }

    fseek(f, import_offset, SEEK_SET);

    printf("\n[DLL IMPORTS]\n");

    // ===== Loop =====
    while (1) {
        IMAGE_IMPORT_DESCRIPTOR desc;
        fread(&desc, sizeof(desc), 1, f);

        if (desc.OriginalFirstThunk == 0 && desc.FirstThunk ==0)
          break;
           
        uint32_t name_offset = rva_to_offset(desc.Name, sections, sections_count);

        if (name_offset == 0) {
            printf("Invalid name offset\n");
              break;
}

        char dll[256];
        int i = 0;
        char c;

       while (i <255) {
      c = fgetc(f);
      if (c == '\0' || c == EOF)
       break;
//printable charactors only
     if (c >= 32 && c <= 126) {
      dll[i++] = c;
} else {
   break;
 }
}
dll[i] = '\0';

if (i > 0)
     printf("%s\n", dll);
    }

    fclose(f);
}
