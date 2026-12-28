# Printer Shares #

## Overview ##

Difficulty: Easy

Category: [General Skills](../)

Tags: `#generalskills #smb #shares`

## Description ##

Oops! Someone accidentally sent an important file to a network printer — can you retrieve it from the print server?

## Solution ##

After starting the challenge server instance we are told:

    The printer is on 41610.
    
    you can try $ nc -vz chatelaine.cylabacademy.net 41610

Connecting to the challenge server we see:

    $ nc -vz chatelaine.cylabacademy.net 41610
    Connection to chatelaine.cylabacademy.net (18.190.79.158) 41610 port [tcp/*] succeeded!

Using `smbclient` to list shares available on the server at the provided address, we use `-N` as we do not have any user credentials.

    $ smbclient -L //chatelaine.cylabacademy.net -p 41610 -N
    
      Sharename       Type      Comment
      ---------       ----      -------
      shares          Disk      Public Share With Guests
      IPC$            IPC       IPC Service (Samba 4.19.5-Ubuntu)
    SMB1 disabled -- no workgroup available

We can't see any obvious printer shares as the name of the challenge would suggest, however we do see a file share at `shares`. Listing the contents of the share with the `-c 'ls'` command, we find our `flag.txt` file:

    $ smbclient //chatelaine.cylabacademy.net/shares -p 41610 -N -c 'ls'
      .                                   D        0  Wed Sep 23 16:32:26 2026
      ..                                  D        0  Wed Sep 23 16:32:26 2026
      dummy.txt                           N     1142  Wed Sep 23 10:29:21 2026
      flag.txt                            N       37  Wed Sep 23 16:32:26 2026
     
        65536 blocks of size 1024. 56896 blocks available

Fetching the `flag.txt` file from the share using the `-c 'get flag.txt'` command we can then view the contents of the flag file locally.

    $ smbclient //chatelaine.cylabacademy.net/shares -p 41610 -N -c 'get flag.txt'
    getting file \flag.txt of size 37 as flag.txt (0.0 KiloBytes/sec) (average 0.0 KiloBytes/sec)
    
    $ cat flag.txt 
    academy{...........redacted.............}

Where the actual flag value has been redacted for the purposes of this write up.

(Having missed the picoCTF-2026 event, I'm still slowly working my way through the challenges in my own time - by this time picoCTF has moved its new CyLab Security Academy home)
