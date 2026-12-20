#ifndef RELICT_MACHO_H
#define RELICT_MACHO_H

#include <stdbool.h>
#include <stdint.h>

struct relict_macho {
    uintptr_t code;
    uintptr_t end;
    uintptr_t entry;
    uintptr_t sites[2];
};

// Loads only the embedded build product; no file paths or imported code.
bool relict_load_macho(struct relict_macho *guest);

#endif
