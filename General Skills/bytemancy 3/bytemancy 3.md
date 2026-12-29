# bytemancy 3 #

## Overview ##

Difficulty: Medium

Category: [General Skills](../)

Tags: `#generalskills #pwntools #elf`

## Description ##

Can you conjure the right bytes? The program's source code can be downloaded here
 and the compiled spellbook binary can be downloaded here.

## Approach ##

Inspecting the provided `app.py` source file we can see the challenge is going to request the address of 3 random spells chosen from a set of 4, that must be entered in raw little-endian byte form (not ASCII). An example of running the challenge below :

    ⊹──────[ BYTEMANCY-3 ]──────⊹
    ☍⟐☉⟊☽☈⟁⧋⟡☍⟐☉⟊☽☈⟁⧋⟡☍⟐☉⟊☽☈⟁⧋⟡☍⟐
    
    I will name four procedures hidden inside spellbook.
    Each round, send me their *raw* 4-byte addresses in little-endian form. 3 correct answers unlock the flag.
    
    ☍⟐☉⟊☽☈⟁⧋⟡☍⟐☉⟊☽☈⟁⧋⟡☍⟐☉⟊☽☈⟁⧋⟡☍⟐
    ⊹─────────────⟡─────────────⊹
    [1/3] Send the 4-byte little-endian address for procedure 'ember_sigil'.
    ==> 

Also provided is a `spellbook` binary file, that is confirmed to be an Executable and Linkable Format (ELF) file :

    $ file spellbook 
    spellbook: ELF 32-bit LSB executable, Intel 80386, version 1 (SYSV), dynamically linked, interpreter /lib/ld-linux.so.2, BuildID[sha1]=434acd34f404f28b9d8ee57a3b10216506fb533a, for GNU/Linux 3.2.0, with debug_info, not stripped

The python `app.py` source defines the set of spells via :

    SPELLBOOK_FUNCTIONS = [
        "ember_sigil",
        "glyph_conflux",
        "astral_spark",
        "binding_word",
    ]

Assuming these spell names are the actual symbols of functions within the ELF, we can use `readelf` (or `objdump`) to dump the addresses :

    $ readelf -s spellbook | grep 'ember_sigil\|glyph_conflux\|astral_spark\|binding_word'
        25: 08049156    32 FUNC    GLOBAL DEFAULT   13 ember_sigil
        30: 08049176    35 FUNC    GLOBAL DEFAULT   13 glyph_conflux
        35: 080491b7    45 FUNC    GLOBAL DEFAULT   13 binding_word
        39: 08049199    30 FUNC    GLOBAL DEFAULT   13 astral_spark

So we have all the information we need to answer the challenge questions, which we can automate (including symbol address lookup) with [pwntools](https://docs.pwntools.com/en/latest/).

## Solution ##

The final script used :

    #!/usr/bin/env python3
    
    from pwn import *
    import sys
    
    # take the challenge server address as an argument
    if len(sys.argv) < 3:
      print("Usage: python3 pwn-bm3.py <challenge-server-address> <port>")
      sys.exit(1)
    
    # load the spellbook ELF file for symbol addresses
    spellbook_elf = ELF('./spellbook')
    
    # connect to the challenge server
    p = remote(sys.argv[1], sys.argv[2])
    
    # loop through the three spells required
    spell = 1
    while spell <= 3:
      # read up to the spell name in the prompt
      p.recvuntil(b'[' + bytes(str(spell), 'utf-8') + b'/3] Send the 4-byte little-endian address for procedure ');
      # read the remainder of the line, containing the requested spell name
      requested_spell = p.readline().strip()
      spell_name = requested_spell[1:-2]
      # look up the address of the spell from the ELF symbol table
      spell_address = spellbook_elf.symbols[spell_name]
      # convert integer address to little endian 4-byte sequence
      spell_address_bytes = p32(spell_address)
      print("Spell #" + str(spell) + ": " + str(spell_name) + " @ " + hex(spell_address) + " = " + str(spell_address_bytes))
      p.send(spell_address_bytes)
      spell = spell + 1

    p.interactive()

Output from running against the challenge server :

    $ ./pwn-bm3.py chatelaine.cylabacademy.net 13589
    [*] '/home/scottw/picoCTF/bytemancy-3/spellbook'
        Arch:     i386-32-little
        RELRO:    No RELRO
        Stack:    No canary found
        NX:       NX disabled
        PIE:      No PIE (0x8048000)
        RWX:      Has RWX segments
    [+] Opening connection to chatelaine.cylabacademy.net on port 13589: Done
    Spell #1: b'binding_word' @ 0x80491b7 = b'\xb7\x91\x04\x08'
    Spell #2: b'glyph_conflux' @ 0x8049176 = b'v\x91\x04\x08'
    Spell #3: b'astral_spark' @ 0x8049199 = b'\x99\x91\x04\x08'
    [*] Switching to interactive mode
    ==> academy{...........redacted.............}
    [*] Got EOF while reading in interactive

Where the actual flag value has been redacted for the purposes of this write up.

(Having missed the picoCTF-2026 event, I'm still slowly working my way through the challenges in my own time - by this time picoCTF has moved its new CyLab Security Academy home).
