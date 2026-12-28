# Password Profiler #

## Overview ##

Difficulty: Easy

Category: [General Skills](../)

Tags: `#generalskills #password #dictionaryattack #wordlist #cupp`

## Description ##

We intercepted a suspicious file from a system, but instead of the password itself, it only contains its SHA-1 hash. Using OSINT techniques, you are provided with personal details about the target. Your task is to leverage this information to generate a custom password list and recover the original password by matching its hash.

Download the following files:

- userinfo : Contains the personal details.
- hash : Contains the SHA-1 hash of the password.
- check_password : Script to test passwords against the hash.

## Approach ##

Inspecting the provided files :

    $ ls
    check_password.py  hash.txt  userinfo.txt
    
`userinfo.txt` contains personal details about a user Alice, information that is quite commonly observed in people's passwords.

    $ cat userinfo.txt 
    First Name: Alice
    Surname: Johnson
    Nickname: AJ
    Birthdate: 15-07-1990
    Partner's Name: Bob
    Child's Name: Charlie

The hash corresponding with the password we are trying to crack is contained in `hash.txt`.

    $ cat hash.txt 
    3d92bc3071ba0fb04cf57eaabc3d23135dbce2d0

The `check_password.py` script is what we must feed a list of possible passwords in a file named `passwords.txt`. Each line is read, stripped and a SHA1 hash taken for comparison against the target hash in `hash.txt`.
   
    $ cat check_password.py 
    #!/usr/bin/env python3
    import hashlib
    
    HASH_FILE = "hash.txt"
    WORDLIST_FILE = "passwords.txt" # wordlist that was generated using CUPP
    
    def load_hash():
        with open(HASH_FILE, "r") as f:
            return f.read().strip()
    
    def crack_password(target_hash):
        with open(WORDLIST_FILE, "r", encoding="utf-8", errors="ignore") as f:
            for password in f:
                password = password.strip()
                if hashlib.sha1(password.encode()).hexdigest() == target_hash:
                    return password
        return None
    
    if __name__ == "__main__":
        target_hash = load_hash()
        result = crack_password(target_hash)
        if result:
            print(f"Password found: academy{{{result}}}")
        else:
            print("No match found.")

The password is going to be some combination of or make use of some of the user information provided in `userinfo.txt`.

We can automate the generation of common combinations and variations (such as case) of this information using the [Common User Passwords Profiler](https://github.com/mebus/cupp) tool `cupp`.

    $ cupp
     ___________ 
       cupp.py!                 # Common
          \                     # User
           \   ,__,             # Passwords
            \  (oo)____         # Profiler
               (__)    )\   
                  ||--|| *      [ Muris Kurgas | j0rgan@remote-exploit.org ]
                                [ Mebus | https://github.com/Mebus/]
    
    usage: cupp [-h] [-i | -w FILENAME | -l | -a | -v] [-q]
    
    Common User Passwords Profiler
    
    options:
      -h, --help         show this help message and exit
      -i, --interactive  Interactive questions for user password profiling
      -w FILENAME        Use this option to improve existing dictionary, or WyD.pl
                         output to make some pwnsauce
      -l                 Download huge wordlists from repository
      -a                 Parse default usernames and passwords directly from
                         Alecto DB. Project Alecto uses purified databases of
                         Phenoelit and CIRT which were merged and enhanced
      -v, --version      Show the version of this program.
      -q, --quiet        Quiet mode (don't print banner)

Using `cupp` in interactive mode we can answer the prompted questions using the known user information, unknown questions are left blank :

    $ cupp -i
     ___________ 
       cupp.py!                 # Common
          \                     # User
           \   ,__,             # Passwords
            \  (oo)____         # Profiler
               (__)    )\   
                  ||--|| *      [ Muris Kurgas | j0rgan@remote-exploit.org ]
                                [ Mebus | https://github.com/Mebus/]


    [+] Insert the information about the victim to make a dictionary
    [+] If you don't know all the info, just hit enter when asked! ;)

    > First Name: Alice
    > Surname: Johnson
    > Nickname: AJ
    > Birthdate (DDMMYYYY): 15071990

    > Partners) name: Bob
    > Partners) nickname: 
    > Partners) birthdate (DDMMYYYY): 

    > Child's name: Charlie
    > Child's nickname: 
    > Child's birthdate (DDMMYYYY): 

    > Pet's name: 
    > Company name: 

    > Do you want to add some key words about the victim? Y/[N]: N
    > Do you want to add special chars at the end of words? Y/[N]: Y
    > Do you want to add some random numbers at the end of words? Y/[N]:Y
    > Leet mode? (i.e. leet = 1337) Y/[N]: Y

    [+] Now making a dictionary...
    [+] Sorting list and removing duplicates...
    [+] Saving dictionary to alice.txt, counting 28128 words.
    [+] Now load your pistolero with alice.txt and shoot! Good luck!

Which has generated a file containing 28,128 possible passwords.

## Solution ##

Renaming the `cupp` generated file to that required of `check_password.py` and running, successfully locates the Alice's password in the created dictionary.

    $ mv alice.txt passwords.txt
    $ python3 check_password.py 
    Password found: academy{...........redacted.............}

Where the actual flag value has been redacted for the purposes of this write up.

(Having missed the picoCTF-2026 event, I'm still slowly working my way through the challenges in my own time - by this time picoCTF has moved its new CyLab Security Academy home)
