# MultiCode #

## Overview ##

Difficulty: Easy

Category: [General Skills](../)

Tags: `#generalskills #base64 #rot13 #urlencode #substitution #cipher`

## Description ##

We intercepted a suspiciously encoded message, but it’s clearly hiding a flag. No encryption, just multiple layers of obfuscation. Can you peel back the layers and reveal the truth?

Download the message.

## Solution ##

Downloading and inspecting the provided `message.txt` we see what looks to be a `base64` (or similar) encoded message :

    $ cat message.txt
    NmU3MDZlNzE3MjdhNmMyNTM3NDI2MTcyNjY2NzcyNzE1ZjcyNjE3MDMwNzE3NjYxNzQ1ZjM5NzAzNDcxMzAzNTczMzcyNTM3NDQ=

Attempting to decode with `base64` was successful and we now have something that looks like a hexadecimal representation of a string (i.e. `0x6e` = `'n'`). 

    $ cat message.txt | base64 -d
    6e706e71727a6c2537426172666772715f72617030717661745f3970347130357337253744

Converting the hexadecimal representation to an ASCII string using a custom `hex2ascii` utility for convenience give us what looks to be a substitution cipher, trying the first couple of letters against ROT13 confirms the `academy` flag prefix.

    $ cat message.txt | base64 -d | ../bin/hex2ascii/hex2ascii 
    npnqrzl%7Barfgrq_rap0qvat_9p4q05s7%7D

ROT13 substituion table :

    a b c d e f g h i j k l m 
    = = = = = = = = = = = = = 
    n o p q r s t u v w x y z

But before we can perform the ROT13 conversion notice there is some characters evident that are outside of the 26 ROT13 set. On inspection these turn out to be URL encoded sequences for characters `'{'` (`'%7B'`) and `'}'` (`'%7D'`). Decoding the URL encoded sequences using another custom convenience tool :

    $ cat message.txt | base64 -d | ../bin/hex2ascii/hex2ascii | ../bin/urlencode/urlencode -d
    npnqrzl{arfgrq_rap0qvat_9p4q05s7}

Finally we can perform the ROT13 with another custom convenience tool and we have our flag :

    $ cat message.txt | base64 -d | ../bin/hex2ascii/hex2ascii | ../bin/urlencode/urlencode -d | ../bin/rotn/rotn -n13
    academy{...........redacted.............}

Where the actual flag value has been redacted for the purposes of this write up.

(Having missed the picoCTF-2026 event, I'm still slowly working my way through the challenges in my own time - by this time picoCTF has moved its new CyLab Security Academy home)
