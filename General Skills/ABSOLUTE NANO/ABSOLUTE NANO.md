# ABSOLUTE NANO #

## Overview ##

Difficulty: Medium

Category: [General Skills](../)

Tags: `#generalskills #sudo #sudoers #nano`

## Description ##

You have complete power with nano.

Think you can get the flag?

## Approach ##

Connecting to the challenge server and listing the home folder we can see our target `flag.txt` file, however owned by `root` and not readable by us (`ctf-player`).

    ctf-player@challenge:~$ ls -al
    total 16
    drwxr-x--- 1 ctf-player ctf-player   20 Dec 29 04:47 .
    drwxr-xr-x 1 root       root         24 Sep 23 06:56 ..
    -rw-r--r-- 1 ctf-player ctf-player  220 Mar 31  2024 .bash_logout
    -rw-r--r-- 1 ctf-player ctf-player 3771 Mar 31  2024 .bashrc
    drwx------ 2 ctf-player ctf-player   34 Dec 29 04:47 .cache
    -rw-r--r-- 1 ctf-player ctf-player  807 Mar 31  2024 .profile
    -r--r----- 1 root       root         35 Sep 23 06:56 flag.txt

Listing the available commands via `sudo`, we see we can run `nano` to edit `/etc/sudoers` without a password.

    ctf-player@challenge:~$ sudo -l
    Matching Defaults entries for ctf-player on challenge:
        env_reset, mail_badpass,
        secure_path=/usr/local/sbin\:/usr/local/bin\:/usr/sbin\:/usr/bin\:/sbin\:/bin\:/snap/bin,
        use_pty
    
    User ctf-player may run the following commands on challenge:
        (ALL) NOPASSWD: /bin/nano /etc/sudoers

At this point this challenge is looking awfully similar to [SUDO MAKE ME A SANDWICH](../SUDO%20MAKE%20ME%20A%20SANDWICH/SUDO%20MAKE%20ME%20A%20SANDWICH.md) also from [picoCTF-2026](../../).

## Solution ##

Using `sudo nano /etc/sudoers` we can modify this file to allow us to access the flag, I chose just to replicate the line and replace `/etc/sudoers` with `flag.txt` such as follows, but there are many options here :

    .
    .
    (snip)
    .
    .
    @includedir /etc/sudoers.d
    ctf-player ALL=(ALL) NOPASSWD: /bin/nano /etc/sudoers
    ctf-player ALL=(ALL) NOPASSWD: /bin/nano flag.txt

Now running `sudo nano flag.txt` from the home folder dumps the flag contents within `nano`.

    [ academy{...........redacted.............} ]

Where the actual flag value has been redacted for the purposes of this write up.

(Having missed the picoCTF-2026 event, I'm still slowly working my way through the challenges in my own time - by this time picoCTF has moved its new CyLab Security Academy home)
