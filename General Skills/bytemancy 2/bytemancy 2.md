# bytemancy 2 #

## Overview ##

Difficulty: Medium

Category: [General Skills](../)

Tags: `#generalskills`

## Description ##

Can you conjure the right bytes? The program's source code can be downloaded here.

## Solution ##

Inspecting the provided `app.py` source file:

    import sys
    
    while(True):
      try:
        print('⊹──────[ BYTEMANCY-2 ]──────⊹')
        print("☍⟐☉⟊☽☈⟁⧋⟡☍⟐☉⟊☽☈⟁⧋⟡☍⟐☉⟊☽☈⟁⧋⟡☍⟐")
        print()
        print('Send me the HEX BYTE 0xFF 3 times, side-by-side, no space.')
        print()
        print("☍⟐☉⟊☽☈⟁⧋⟡☍⟐☉⟊☽☈⟁⧋⟡☍⟐☉⟊☽☈⟁⧋⟡☍⟐")
        print('⊹─────────────⟡─────────────⊹')
        print('==> ', end='', flush=True)
        user_input = sys.stdin.buffer.readline().rstrip(b"\n")
        if user_input == b"\xff\xff\xff":
          print(open("./flag.txt", "r").read())
          break
        else:
          print("That wasn't it. I got: " + str(user_input))
          print()
          print()
          print()
      except Exception as e:
        print(e)
        break

In the same fashion as [bytemancy 0](../bytemancy%200/bytemancy%200.md) and [bytemancy 1](../bytemancy%200/bytemancy%201.md) this challenge is expecting three `0xFF` bytes as an unbroken input string.

Using `echo` this time with escape sequence interpretation enabled (`-e`) we can construct the byte stream to send :

    $ echo -e "\xff\xff\xff" | nc chatelaine.cylabacademy.net 14994
    ⊹──────[ BYTEMANCY-2 ]──────⊹
    ☍⟐☉⟊☽☈⟁⧋⟡☍⟐☉⟊☽☈⟁⧋⟡☍⟐☉⟊☽☈⟁⧋⟡☍⟐
    
    Send me the HEX BYTE 0xFF 3 times, side-by-side, no space.
    
    ☍⟐☉⟊☽☈⟁⧋⟡☍⟐☉⟊☽☈⟁⧋⟡☍⟐☉⟊☽☈⟁⧋⟡☍⟐
    ⊹─────────────⟡─────────────⊹
    ==> academy{...........redacted.............}

Where the actual flag value has been redacted for the purposes of this write up.

(Having missed the picoCTF-2026 event, I'm still slowly working my way through the challenges in my own time - by this time picoCTF has moved its new CyLab Security Academy home).
