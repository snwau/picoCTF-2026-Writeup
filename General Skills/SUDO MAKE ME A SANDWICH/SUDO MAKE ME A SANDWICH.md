# SUDO MAKE ME A SANDWICH #

## Overview ##

Difficulty: Easy

Category: [General Skills](../)

Tags: `#generalskills #sudo`

## Description ##

Can you read the flag? I think you can!

## Solution ##

Connecting to the challenge server and listing the contents of the current folder :

    ctf-player@challenge:~$ ls -al
    total 16
    drwxr-x--- 1 ctf-player ctf-player   20 Dec 27 23:23 .
    drwxr-xr-x 1 root       root         24 Sep 23 07:01 ..
    -rw-r--r-- 1 ctf-player ctf-player  220 Mar 31  2024 .bash_logout
    -rw-r--r-- 1 ctf-player ctf-player 3771 Mar 31  2024 .bashrc
    drwx------ 2 ctf-player ctf-player   34 Dec 27 23:23 .cache
    -rw-r--r-- 1 ctf-player ctf-player  807 Mar 31  2024 .profile
    -r--r----- 1 root       root         31 Sep 23 07:01 flag.txt

We do not have privileges to view the `flag.txt` owned by `root`.

Lets list the available commands via `sudo` :

    ctf-player@challenge:~$ sudo -l
    Matching Defaults entries for ctf-player on challenge:
        env_reset, mail_badpass,
        secure_path=/usr/local/sbin\:/usr/local/bin\:/usr/sbin\:/usr/bin\:/sbin\:/bin\:/snap/bin,
        use_pty
    
    User ctf-player may run the following commands on challenge:
        (ALL) NOPASSWD: /bin/emacs

Noticing we can use `emacs` with `sudo` without need for a password, which will show us the contents of the `flag.txt` file :

    ctf-player@challenge:~$ sudo emacs flag.txt

    [    academy{...........redacted.............}   ]

Where the actual flag value has been redacted for the purposes of this write up.

(Having missed the picoCTF-2026 event, I'm still slowly working my way through the challenges in my own time - by this time picoCTF has moved its new CyLab Security Academy home)
