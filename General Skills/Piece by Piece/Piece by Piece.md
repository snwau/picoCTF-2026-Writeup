# Piece by Piece #

## Overview ##

Difficulty: Easy

Category: [General Skills](../)

Tags: `#generalskills`

## Description ##

After logging in, you will find multiple file parts in your home directory. These parts need to be combined and extracted to reveal the flag.

## Solution ##

Connecting to the challenge server and listing the contents of the current folder:

    ctf-player@academy-chall$ ls
    instructions.txt  part_aa  part_ab  part_ac  part_ad  part_ae

Viewing the provided `instructions.txt` :

    ctf-player@academy-chall$ cat instructions.txt
    Hint:
    
    - The flag is split into multiple parts as a zipped file.
    - Use Linux commands to combine the parts into one file.
    - The zip file is password protected. Use this "supersecret" password to extract the zip file.
    - After unzipping, check the extracted text file for the flag.

Concatenate the binary file parts using the `cat` command with the output redirected to a new `challenge.zip` file. We are assuming file naming sort order is the order of file contents :

    ctf-player@academy-chall$ cat part_aa part_ab part_ac  part_ad part_ae > challenge.zip

Try unzipping the combined `challenge.zip` file, using the password from `instructions.txt` when promtped :

    ctf-player@academy-chall$ unzip challenge.zip 
    Archive:  challenge.zip
    [challenge.zip] flag.txt password: 
     extracting: flag.txt                

View the extracted `flag.txt` file to dump the flag :

    ctf-player@academy-chall$ cat flag.txt
    academy{...........redacted.............}

Where the actual flag value has been redacted for the purposes of this write up.

(Having missed the picoCTF-2026 event, I'm still slowly working my way through the challenges in my own time - by this time picoCTF has moved its new CyLab Security Academy home)
