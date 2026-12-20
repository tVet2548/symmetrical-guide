.text
.globl _start
_start:
    // This milestone must stop inside dyld, before entering the main image.
    brk #0
