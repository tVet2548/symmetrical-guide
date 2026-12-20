.section .rodata
.globl relict_macho_begin
.hidden relict_macho_begin
.globl relict_macho_end
.hidden relict_macho_end
relict_macho_begin:
.incbin RELICT_MACHO_PATH
relict_macho_end:
.section .note.GNU-stack,"",%progbits
