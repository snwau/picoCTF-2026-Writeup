# MY GIT #

## Overview ##

Difficulty: Easy

Category: [General Skills](../)

Tags: `#generalskills #git`

## Description ##

I have built my own Git server with my own rules!

## Solution ##

Clone the repository to create a local working repository:

    $ git clone ssh://git@chatelaine.cylabacademy.net:16428/git/challenge.git
    Cloning into 'challenge'...
    The authenticity of host '[chatelaine.cylabacademy.net]:16428 ([18.190.79.158]:16428)' can't be established.
    ED25519 key fingerprint is SHA256:1odBG5QS6s8zkw/oWmi0D5GNF7TlseIjzjR/3WUihM4.
    This key is not known by any other names
    Are you sure you want to continue connecting (yes/no/[fingerprint])? yes
    Warning: Permanently added '[chatelaine.cylabacademy.net]:16428' (ED25519) to the list of known hosts.
    git@chatelaine.cylabacademy.net's password: 
    remote: Enumerating objects: 3, done.
    remote: Counting objects: 100% (3/3), done.
    remote: Compressing objects: 100% (2/2), done.
    remote: Total 3 (delta 0), reused 0 (delta 0), pack-reused 0
    Receiving objects: 100% (3/3), done.

Inspecting the contents of the repository and the contents of `README.md`:

    $ cd challenge
    $ ls
    README.md
    $ cat README.md 
    # MyGit
     
    ### If you want the flag, make sure to push the flag!
    
    Only flag.txt pushed by ```root:root@academy``` will be updated with the flag.
    
    GOOD LUCK!

Create an empty `flag.txt` file:

    $ touch flag.txt

Set the username and email address configuration for the local repository, using those from the `README.md`:

    $ git config user.name "root"
    $ git config user.email "root@academy"
    $ git config --list
    core.repositoryformatversion=0
    core.filemode=true
    core.bare=false
    core.logallrefupdates=true
    remote.origin.url=ssh://git@chatelaine.cylabacademy.net:16428/git/challenge.git
    remote.origin.fetch=+refs/heads/*:refs/remotes/origin/*
    branch.master.remote=origin
    branch.master.merge=refs/heads/master
    user.name=root
    user.email=root@academy

Stage the empty `flag.txt` file created, commit and push to the remote repository:

    $ git add flag.txt
    $ git commit -m "added empty flag file"
    [master f27b755] added empty flag file
     1 file changed, 0 insertions(+), 0 deletions(-)
     create mode 100644 flag.txt
    $ git push
    git@chatelaine.cylabacademy.net's password: 
    Enumerating objects: 4, done.
    Counting objects: 100% (4/4), done.
    Delta compression using up to 4 threads
    Compressing objects: 100% (2/2), done. 
    Writing objects: 100% (3/3), 269 bytes | 269.00 KiB/s, done.
    Total 3 (delta 0), reused 0 (delta 0), pack-reused 0
    remote: Author matched and flag.txt found in commit...
    remote: Congratulations! You have successfully impersonated the root user
    remote: Here's your flag: academy{...........redacted.............}
    To ssh://chatelaine.cylabacademy.net:16428/git/challenge.git
       6fd7447..f27b755  master -> master

Where the actual flag value has been redacted for the purposes of this write up.

(Having missed the picoCTF-2026 event, I'm still slowly working my way through the challenges in my own time - by this time picoCTF has moved its new CyLab Security Academy home)
