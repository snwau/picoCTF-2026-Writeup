# bytemancy 0 #

## Overview ##

Difficulty: Easy

Category: [General Skills](../)

Tags: `#generalskills #?`

## Description ##

Can you conjure the right bytes? The program's source code can be downloaded here.

## Solution ##

Inspecting the provided `app.py` source file:

    $ cat app.py 
    while(True):
      try:
        print('⊹──────[ BYTEMANCY-0 ]──────⊹')
        print("☍⟐☉⟊☽☈⟁⧋⟡☍⟐☉⟊☽☈⟁⧋⟡☍⟐☉⟊☽☈⟁⧋⟡☍⟐")
        print()
        print('Send me ASCII DECIMAL 101, 101, 101, side-by-side, no space.')
        print()
        print("☍⟐☉⟊☽☈⟁⧋⟡☍⟐☉⟊☽☈⟁⧋⟡☍⟐☉⟊☽☈⟁⧋⟡☍⟐")
        print('⊹─────────────⟡─────────────⊹')
        user_input = input('==> ')
        if user_input == "\x65\x65\x65":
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

The challenge is expecting three (3) `e` (`101` or `0x65`) characters as an unbroken input string.

Python can be easily use on the command-line to generate the required input:

    $ python3 -c 'print("\x65"*3)' | nc chatelaine.cylabacademy.net 18582
    ⊹──────[ BYTEMANCY-0 ]──────⊹
    ☍⟐☉⟊☽☈⟁⧋⟡☍⟐☉⟊☽☈⟁⧋⟡☍⟐☉⟊☽☈⟁⧋⟡☍⟐
    
    Send me ASCII DECIMAL 101, 101, 101, side-by-side, no space.
    
    ☍⟐☉⟊☽☈⟁⧋⟡☍⟐☉⟊☽☈⟁⧋⟡☍⟐☉⟊☽☈⟁⧋⟡☍⟐
    ⊹─────────────⟡─────────────⊹
    ==> academy{...........redacted.............}

Where the actual flag value has been redacted for the purposes of this write up.

(Having missed the picoCTF-2026 event, I'm still slowly working my way through the challenges in my own time - by this time picoCTF has moved its new CyLab Security Academy home)
