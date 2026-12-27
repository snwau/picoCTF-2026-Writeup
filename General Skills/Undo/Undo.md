# Undo #

## Overview ##

Difficulty: Easy

Category: [General Skills](../)

Tags: `#generalskills #linux #cli`

## Description ##

Can you reverse a series of Linux text transformations to recover the original flag?

## Solution ##

Connect to the challenge server and follow the instructions:

    $ nc chatelaine.cylabacademy.net 19085
    ===Welcome to the Text Transformations Challenge!===

    Your goal: step by step, recover the original flag.
    At each step, you'll see the transformed flag and a hint.
    Enter the correct Linux command to reverse the last transformation.

    --- Step 1 ---
    Current flag: KXFuMm40NjA4LWZhMDFnQHplMHNmYTRlRy1nazNnLXRhMWZlcmlyRShsenJxbnBu
    Hint: Base64 encoded the string.
    Enter the Linux command to reverse it: base64 -d
    Correct!
    
    --- Step 2 ---
    Current flag: )qn2n4608-fa01g@ze0sfa4eG-gk3g-ta1ferirE(lzrqnpn
    Hint: Reversed the text.
    Enter the Linux command to reverse it: rev
    Correct!
    
    --- Step 3 ---
    Current flag: npnqrzl(Eriref1at-g3kg-Ge4afs0ez@g10af-8064n2nq)
    Hint: Replaced underscores with dashes.
    Enter the Linux command to reverse it: tr '-' '_'
    Correct!
    
    --- Step 4 ---
    Current flag: npnqrzl(Eriref1at_g3kg_Ge4afs0ez@g10af_8064n2nq)
    Hint: Replaced curly braces with parentheses.
    Enter the Linux command to reverse it: tr '()' '{}'
    Correct!
    
    --- Step 5 ---
    Current flag: npnqrzl{Eriref1at_g3kg_Ge4afs0ez@g10af_8064n2nq}
    Hint: Applied ROT13 to letters.
    Enter the Linux command to reverse it: tr 'A-Za-z' 'N-ZA-Mn-za-m'
    Correct!
    
    Congratulations! You've recovered the original flag:
    >>> academy{...........redacted.............}

Where the actual flag value has been redacted for the purposes of this write up.

(Having missed the picoCTF-2026 event, I'm still slowly working my way through the challenges in my own time - by this time picoCTF has moved its new CyLab Security Academy home)
