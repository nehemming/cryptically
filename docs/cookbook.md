# Cookbook

Worked examples for common tasks, with an explanation of when to use each one. Every option is described in the [commands guide](commands.md).

In these examples, `me_public.pem` and `me_private.pem` are your own keys, and `anna_public.pem` is the public key of someone called Anna. Directories given with `--output` must already exist.

**Keys**

- [Create your keys](#create-your-keys)
- [Create a key with a passphrase](#create-a-key-with-a-passphrase)
- [Add, change or remove a passphrase](#add-change-or-remove-a-passphrase)
- [Replace a lost public key](#replace-a-lost-public-key)
- [Check that a public key is genuine](#check-that-a-public-key-is-genuine)
- [Keep keys in the key folder](#keep-keys-in-the-key-folder)
- [Keep your private key in a password manager](#keep-your-private-key-in-a-password-manager)
- [Keep your private key on paper](#keep-your-private-key-on-paper)

**Files**

- [Encrypt a file for yourself](#encrypt-a-file-for-yourself)
- [Send a file to someone](#send-a-file-to-someone)
- [Receive a file from someone](#receive-a-file-from-someone)
- [Encrypt several files](#encrypt-several-files)
- [Encrypt a directory](#encrypt-a-directory)
- [Hide the name of a file](#hide-the-name-of-a-file)
- [Decrypt a file that was renamed](#decrypt-a-file-that-was-renamed)
- [Choose the name of the decrypted file](#choose-the-name-of-the-decrypted-file)
- [Change the ending of encrypted files](#change-the-ending-of-encrypted-files)
- [Paste an encrypted file into a message](#paste-an-encrypted-file-into-a-message)
- [Read a file without saving it](#read-a-file-without-saving-it)

**Large files**

- [Compress a file](#compress-a-file)
- [Split a file into numbered parts](#split-a-file-into-numbered-parts)
- [Split a file into parts with random names](#split-a-file-into-parts-with-random-names)

**Signatures and combined options**

- [Sign a file](#sign-a-file)
- [Check a signature](#check-a-signature)
- [Combine the options](#combine-the-options)

**QR codes**

- [Turn a file into QR codes](#turn-a-file-into-qr-codes)
- [Rebuild a file from QR codes](#rebuild-a-file-from-qr-codes)
- [Turn a split file into QR codes](#turn-a-split-file-into-qr-codes)

**Scripts and older files**

- [Supply a passphrase from a script](#supply-a-passphrase-from-a-script)
- [Encrypt the output of another program](#encrypt-the-output-of-another-program)
- [Read files made by gocrypt](#read-files-made-by-gocrypt)

**[Error messages](#error-messages)**

## Create your keys

Before anyone can encrypt a file for you, you need a key pair.

```bash
cryptically keygen me
```

`me` is a name of your choice, used to name the two files. Give `me_public.pem` to other people. Keep `me_private.pem` secret, and back it up.

Keys are post-quantum unless you say otherwise. If a system or policy requires RSA, choose it with `--type`:

```bash
cryptically keygen --type rsa me-rsa
```

## Create a key with a passphrase

A private key without a passphrase works for anyone who copies the file. With one, a stolen copy is useless until the passphrase is guessed. This suits keys kept on a laptop, a USB stick or a shared computer.

```bash
cryptically keygen --passphrase me
```

You are asked for the passphrase twice, and it must have at least 12 characters. For other ways to supply it, see [Supply a passphrase from a script](#supply-a-passphrase-from-a-script).

## Add, change or remove a passphrase

You can decide about a passphrase later, without creating new keys.

To add one, or change the one you have:

```bash
cryptically key passphrase me_private.pem
```

The current passphrase is requested first if the key has one, and then the new one. To remove the passphrase:

```bash
cryptically key passphrase --no-passphrase me_private.pem
```

Only the protection of the file changes. The key inside stays the same, so files encrypted earlier can still be decrypted, and the public key you gave out remains valid. Old copies of the private key file still have the old passphrase, so delete them.

## Replace a lost public key

If you deleted `me_public.pem` but still have the private key, there is no need to start again:

```bash
cryptically key public me_private.pem > me_public.pem
```

The reverse is impossible. A lost private key cannot be recreated.

## Check that a public key is genuine

When a public key reaches you by email or from a website, somebody could have swapped it for their own. They could then read everything you encrypt with it. Check each new key once, before you first use it.

Show the fingerprint of the key you received:

```bash
cryptically key show anna_public.pem
```

```text
anna_public.pem
  public key, pq (mlkem768-x25519)
  SHA256:FUCm5IP286XZeh1NjrSWG3iRQxfpFK6KeVGHDlj5I4I
```

Ask Anna to run the same command on the original, and compare the two fingerprints by phone or in person. If they differ, do not use the key.

## Keep keys in the key folder

If you exchange files with several people, paths to key files become a nuisance. Put the keys in the key folder, and use short names.

Create your own keys there, and add those that you have already:

```bash
cryptically keygen --store me
cryptically key add anna_public.pem anna_signing_public.pem
```

The name comes from the file, so `anna_public.pem` becomes `anna`. To choose another, use `--name`:

```bash
cryptically key add --name anna-work anna_public.pem
```

See what is in the folder, and where it is:

```bash
cryptically key list
```

```text
Key folder: /Users/me/.config/cryptically/keys

NAME          HAS              TYPE     FINGERPRINT
anna          public           pq       SHA256:FUCm5IP286XZeh1NjrSWG3iRQxfpFK6KeVGHDlj5I4I
anna-work     public           pq       SHA256:FUCm5IP286XZeh1NjrSWG3iRQxfpFK6KeVGHDlj5I4I
anna_signing  public           signing  SHA256:fty4kXW6R+pewn+7VhXrhgF5/bDN9TAnA30EnDAzcUU
me            private, public  pq       SHA256:8Jm0gq0p1mM2vVbYxw3o7m5r9m1Zk5y0QWmQ2x0dZbE
```

Encrypt a file for Anna, and one for yourself:

```bash
cryptically encrypt --key anna notes.txt
cryptically encrypt --key me wallet.txt
```

To decrypt, no key has to be named. The program tries the private keys in the folder and uses the one that fits:

```bash
cryptically decrypt --output received wallet.txt.encoded
```

If the file is signed by someone whose signing key is in the folder, the output says so, such as `signed by anna`. Files that are not signed are still decrypted. To insist on a signature, use `--signer anna`.

Remove a key that you no longer need:

```bash
cryptically key remove anna-work
```

Removing a private key needs `--force` as well, because files for it cannot be decrypted without it. Back up the folder, since it may have the only copy of your keys.

## Keep your private key in a password manager

A private key does not have to be a file on your disk. [credrun](https://github.com/nehemming/credrun) can fetch it from a password manager, such as 1Password, Keeper or Vault, each time you decrypt.

Store the content of `me_private.pem` in your password manager. Then tell credrun where it is, and that cryptically needs it. The address after `--ref` depends on your password manager:

```text
credrun secret add cryptically-key --ref "op://Private/cryptically/key"
credrun add cryptically --secret CRYPTICALLY_KEY=cryptically-key
```

Put `credrun` in front of the command, and leave out `--key`:

```text
credrun cryptically decrypt notes.txt.encoded
```

Once this works, and you have a backup, you can delete the file `me_private.pem`.

To keep the key file on the disk, and only its passphrase in the password manager, set `CRYPTICALLY_PASSPHRASE` in the same way:

```text
credrun add cryptically --secret CRYPTICALLY_PASSPHRASE=cryptically-passphrase
```

A signing key can come from any variable. Name it with `env:`, so that nothing is signed unless you ask for it:

```text
credrun add cryptically --secret MY_SIGNING_KEY=cryptically-signing-key
credrun cryptically encrypt --key anna --sign env:MY_SIGNING_KEY notes.txt
```

## Keep your private key on paper

A private key can be split into printed sheets, to give to different people or keep in different places. You choose how many sheets there are, and how many of them are needed to rebuild the key. For example, 5 sheets of which any 3 are enough:

```bash
cryptically key split --shares 5 --needed 3 --output sheets me_private.pem
```

```text
me_private.pem
  made      sheets/key-234urdgh-sheet-1.png
  made      sheets/key-234urdgh-sheet-2.png
  made      sheets/key-234urdgh-sheet-3.png
  made      sheets/key-234urdgh-sheet-4.png
  made      sheets/key-234urdgh-sheet-5.png
sha256 of the key file: 6b1f0c5f3a4de2917c08b5e9d6a2f4137e8b9c0d1a2f3e4b5c6d7e8f90a1b2c3
Write this down, away from the sheets, to compare it after the key is rebuilt.
Any 3 of the 5 sheets rebuild the private key. Fewer cannot.
The rebuilt key still needs its passphrase, which is not on the sheets.
```

Two sheets can be lost here, and the key can still be rebuilt. Someone who has two sheets learns nothing about the key except its size. Without `--needed`, every sheet is required, and losing one loses the key.

Use a key with a passphrase, so that the holders of the sheets cannot use the key without it. The passphrase is not on the sheets, so make sure that it is not lost either.

Print each image on its own page. Write on it which key it is for, its number, and how many sheets are needed, because the image does not show these. Then delete the image files: anyone who can read enough of them has the key. A printer can also keep a copy of what it prints.

### Rebuild the key

From the images, in any order:

```bash
cryptically key join --output rebuilt_private.pem sheets/*.png
```

From paper, scan each code with a QR code reader, and save the text in files, such as `sheets/one.txt`. Then give those files to `key join` instead. Scan them on a device that you trust, since it sees the sheets.

The command prints the checksum of the rebuilt file. If it is the same as the one that `key split` printed, the file is identical to the original. If it is different, do not use the key: somebody brought a sheet that does not belong. To compare the files themselves, before you delete the original:

```bash
cmp me_private.pem rebuilt_private.pem && echo identical
```

### Print the public key

The public key is not secret, so it does not need to be split:

```bash
cryptically qr make --output codes me_public.pem
```

Rebuild it with `cryptically qr join --output me_public.pem codes/*.png`. It can also be made again from the private key, with `cryptically key public`.

Do not use `qr make` for a private key. Each set of images would then contain the whole key.

## Encrypt a file for yourself

To protect a backup, or a file stored in the cloud, encrypt it with your own public key:

```bash
cryptically encrypt --key me_public.pem notes.txt
```

This creates `notes.txt.encoded` and leaves `notes.txt` where it is. Store the encrypted copy, and delete the original yourself if you no longer want it.

To get the file back:

```bash
cryptically decrypt --key me_private.pem notes.txt.encoded
```

## Send a file to someone

To send a file to Anna, ask for `anna_public.pem` and encrypt the file with it:

```bash
cryptically encrypt --key anna_public.pem notes.txt
```

Send `notes.txt.encoded` by any means, such as email. Decrypting it needs Anna's private key, which you do not have, so keep the original if you still need it.

## Receive a file from someone

Senders need nothing from you except your public key, so give them `me_public.pem`. When a file arrives, decrypt it into a directory of your choice:

```bash
cryptically decrypt --key me_private.pem --output received notes.txt.encoded
```

The file gets its original name back, inside the directory `received`. To find out who sent the file, see [Check a signature](#check-a-signature).

## Encrypt several files

To protect a set of documents in one go, list them or use a wildcard:

```bash
cryptically encrypt --key me_public.pem --output encrypted ./*.txt
```

Each file is encrypted separately, and the results go into the directory `encrypted`. A wildcard also decrypts them all:

```bash
cryptically decrypt --key me_private.pem --output received encrypted/*.encoded
```

## Encrypt a directory

cryptically works on files, so to encrypt a whole directory, pack it into a single file first:

```bash
tar -czf photos.tar.gz photos
cryptically encrypt --key me_public.pem photos.tar.gz
```

`tar` keeps the names and structure of everything inside, and the `z` in `-czf` compresses it. After decrypting, unpack the result:

```bash
cryptically decrypt --key me_private.pem --output received photos.tar.gz.encoded
tar -xzf received/photos.tar.gz -C received
```

## Hide the name of a file

A name such as `redundancy-plan.docx.encoded` reveals a lot, even though the content is encrypted. Use a random name when others will see the file, in a shared folder or an email attachment for example:

```bash
cryptically encrypt --key me_public.pem --random notes.txt
```

```text
notes.txt
  sha256    5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03
  made      6ed71357c108d3875c910cdb3b017f94.encoded
```

The original name is stored inside, encrypted, and returns when the file is decrypted.

To use the random name as a second secret, rename the file before sending it:

```bash
mv 6ed71357c108d3875c910cdb3b017f94.encoded holiday.dat
```

Send `holiday.dat` one way and the name `6ed71357c108d3875c910cdb3b017f94` another way. The receiver needs both, as shown in the next example.

## Decrypt a file that was renamed

Email systems, browsers and people sometimes rename files. Because the name is part of the encryption, decryption then fails with the message `this is not the right key, or the file was renamed or changed`.

To fix that, supply the name that the encrypted file was given when it was created:

```bash
cryptically decrypt --key me_private.pem --name 6ed71357c108d3875c910cdb3b017f94 holiday.dat
```

## Choose the name of the decrypted file

Decryption restores the original name. To save the file under another one, for example to keep two versions side by side:

```bash
cryptically decrypt --key me_private.pem --as notes-old.txt notes.txt.encoded
```

This option is also required for files whose names start with a dot, such as `.env`. A sender could otherwise use such a name to replace one of your settings files.

## Change the ending of encrypted files

Encrypted files end in `.encoded`. To use a different ending:

```bash
cryptically encrypt --key me_public.pem --extension .dat notes.txt
```

This creates `notes.txt.dat`. The ending is not part of the encryption, so it can be changed later without affecting decryption. To make `.dat` the default, see the [configuration guide](configuration.md).

## Paste an encrypted file into a message

Some systems block attachments, or offer only a text box. In that case, write the encrypted file as text:

```bash
cryptically encrypt --key anna_public.pem --text notes.txt
```

The result contains only letters, digits and a few symbols, and is about a third larger. Open `notes.txt.encoded` in a text editor, copy everything, and paste it into the message. Anna saves the text in a file, which must also be called `notes.txt.encoded`, and decrypts it as usual.

It does not matter if the email program changes the line ends, wraps the lines differently, adds spaces or puts `>` in front of them. Only the encrypted text can be in the file, so leave out greetings and signatures.

If the message would be too long, add `--split 50K`, and send each file in a message of its own.

## Read a file without saving it

To look up a password or a wallet address, you may not want a decrypted copy left on the disk. Print the content in the terminal instead:

```bash
cryptically decrypt --key me_private.pem --stdout notes.txt.encoded
```

The text stays visible in the terminal window until you clear or close it.

## Compress a file

Text, logs, spreadsheets exported as CSV and database dumps often shrink to a fraction of their size. Compress them to save space, or to need fewer parts or QR codes:

```bash
cryptically encrypt --key me_public.pem --compress server.log
```

The content is compressed first and then encrypted, because encrypted data cannot be compressed. No option is needed to decrypt it, since the file records that it was compressed:

```bash
cryptically decrypt --key me_private.pem --output received server.log.encoded
```

As a guide, 145 KB of program source code became an encrypted file of 37 KB with `--compress`, and 146 KB without it. Photos, videos, music, zip files and most PDF files are compressed already, so `--compress` makes little difference to them.

To stop a small, malicious file from filling the disk, decryption refuses to expand a file beyond 10 GB. If you expect a larger one, raise the limit:

```bash
cryptically decrypt --key me_private.pem --max-size 50G --output received server.log.encoded
```

Avoid compression if an attacker can choose part of the content, because the size of the result then says something about the rest.

## Split a file into numbered parts

Email and chat services limit the size of attachments. Splitting gets a large file through in pieces. Here, no part is larger than 10 MB:

```bash
cryptically encrypt --key me_public.pem --split 10M video.mp4
```

```text
video.mp4
  sha256    977cf443240df7a216836dcb5efa1a31a0fd98b31b86106aa738ed5cb4bc4566
  made      video.mp4-001.encoded
  made      video.mp4-002.encoded
  made      video.mp4-003.encoded
```

Sizes can end in `K`, `M` or `G`. To decrypt, put every part in one directory and name any one of them. The numbers show how many there are and in what order, so the others are found automatically:

```bash
cryptically decrypt --key me_private.pem --output received video.mp4-001.encoded
```

There is no manifest in this case.

## Split a file into parts with random names

Numbered parts show that they belong together. When you send the parts by different routes, or store them in different places, random names hide which file they belong to:

```bash
cryptically encrypt --key me_public.pem --split 10M --random --output parts video.mp4
```

```text
video.mp4
  sha256    977cf443240df7a216836dcb5efa1a31a0fd98b31b86106aa738ed5cb4bc4566
  made      parts/d4b1001185e74ddd0028c26a3beccc12.encoded
  made      parts/4d8ba027c61c2e83484ce94696d469da.encoded
  made      parts/07b65f2a91c3de48a5f0c7719be2d634.encoded
  manifest  parts/1edeaae87eb6dc83accbc0a8fa50e1a4.encoded (decrypt this one, with all of the others beside it)
```

Random names give no clue to the order of the parts, so one more file is created: the **manifest**. It lists the parts in order, with a checksum for each, and holds a secret needed to decrypt them. The manifest is itself encrypted with the same public key.

The manifest looks like every other part, so make a note of its name. To decrypt, put the manifest and all of the parts in one directory, and give the name of the manifest:

```bash
cryptically decrypt --key me_private.pem --output received parts/1edeaae87eb6dc83accbc0a8fa50e1a4.encoded
```

If you do not know which file is the manifest, name them all, in any order. The program finds the manifest and uses it to put the parts in the right order:

```bash
cryptically decrypt --key me_private.pem --output received parts/*.encoded
```

For more protection, send the manifest separately from the parts. Without it, the parts cannot be decrypted, even with the private key. The same is true if it is lost.

## Sign a file

A public key can be used by anyone, so a file that decrypts correctly could have come from anyone. Sign a file when the receiver needs proof that it came from you, such as payment details or instructions. Create a signing key once:

```bash
cryptically keygen --signing me
```

Give `me_signing_public.pem` to the people who will check your signatures. Then sign a file while encrypting it:

```bash
cryptically encrypt --key anna_public.pem --sign me_signing_private.pem notes.txt
```

`--key` is the key of the receiver, and `--sign` is your own. Only someone who decrypts the file can see that you signed it, but they can also prove it to others. Leave out `--sign` if you do not want to be identified.

## Check a signature

Before acting on a file, for example by paying the bank account it names, make sure of who sent it.

You need the sender's public signing key, here `anna_signing_public.pem`:

```bash
cryptically decrypt --key me_private.pem --signer anna_signing_public.pem --output received notes.txt.encoded
```

```text
notes.txt.encoded
  sha256    5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03
  signed by SHA256:fty4kXW6R+pewn+7VhXrhgF5/bDN9TAnA30EnDAzcUU (checked)
  made      received/notes.txt
```

If the file is unsigned, or signed by somebody else, you get an error and no decrypted file.

## Combine the options

Options can be used together. To send a large log file that is compressed, split into parts, given random names and signed:

```bash
cryptically encrypt --key anna_public.pem --sign me_signing_private.pem --compress --random --split 10M --output parts server.log
```

Anna needs only the manifest and your public signing key:

```bash
cryptically decrypt --key anna_private.pem --signer me_signing_public.pem --output received parts/*.encoded
```

Short forms save typing. `-k` stands for `--key`, `-z` for `--compress`, `-r` for `--random`, `-s` for `--split` and `-o` for `--output`, so the first command can also be written like this:

```bash
cryptically encrypt -rz -k anna_public.pem --sign me_signing_private.pem -s 10M -o parts server.log
```

## Turn a file into QR codes

QR codes can carry a small file from a screen or a printed page to a device with a camera. That is useful for a computer with no network connection, or for a paper backup of a key or wallet. Encrypt the file, then create the codes:

```bash
cryptically encrypt --key me_public.pem --random wallet.txt
cryptically qr make --output codes 3f0c8e6b1d2a4957b8e1f6a07c9d5e42.encoded
```

```text
3f0c8e6b1d2a4957b8e1f6a07c9d5e42.encoded
  made      codes/qr-mwmi3dfi-001.png
  made      codes/qr-mwmi3dfi-002.png
  made      codes/qr-mwmi3dfi-003.png
The pictures do not have the name of the file, which is needed to decrypt it: 3f0c8e6b1d2a4957b8e1f6a07c9d5e42.encoded
```

One code holds up to 600 bytes, so most files need several. All of the images for one file have the same letters in their names, `mwmi3dfi` here, followed by a number.

Make a note of the encrypted file's name, because the codes do not contain it.

## Rebuild a file from QR codes

There are two ways to do this. Which one you need depends on whether you have the PNG images, or only a printed page or a screen.

### From the images

If you have the PNG images that `qr make` created, no other program is needed:

```bash
cryptically qr join --output 3f0c8e6b1d2a4957b8e1f6a07c9d5e42.encoded codes/*.png
```

For `--output`, use the name of the encrypted file that you noted earlier. Every image has its own number inside, so the order does not matter.

The images can be resized, turned by 90, 180 or 270 degrees, or mirrored. For a photo, a tilted or skewed image, or any image that gives an error, use the other way. The command guide lists [which images it reads](commands.md#which-images-it-reads).

### From a printed page or a screen

Scan each code with a QR code reader, such as an app on a phone. A code contains one line of text that looks like this, but longer:

```text
CRYPTQ1:J5XW4ZLUNBUW4ZZAMVWHGZJAN4:2:3:MFZWIZTHNBVGW3DP:K5QXK3TU
```

After `CRYPTQ1` come an identifier for the encrypted file, the number of this code, and how many codes there are. This one is number 2 of 3.

Save the text of each code in a text file. The files can have any names, such as `scans/a.txt` and `scans/b.txt`. One text file with all of the codes, one after another, works too. Then join them:

```bash
cryptically qr join --output 3f0c8e6b1d2a4957b8e1f6a07c9d5e42.encoded scans/*.txt
```

### If something is missing

The error message gives the numbers of the missing codes. Scan those and run the command again. Scanning a code twice does no harm.

Keep the codes of each encrypted file in a separate directory. Codes from two different files cannot be joined together, and are refused.

### Decrypt the file

```bash
cryptically decrypt --key me_private.pem 3f0c8e6b1d2a4957b8e1f6a07c9d5e42.encoded
```

## Turn a split file into QR codes

A file that was split with `--random` cannot be decrypted without its manifest, so the codes have to carry the manifest as well as the parts. The `--manifest` option puts all of them in one series, with the manifest first.

Split the file, and note which one is the manifest:

```bash
cryptically encrypt --key me_public.pem --split 1K --random --output parts wallet.txt
```

Create the codes. The wildcard may include the manifest, which is not added twice:

```bash
cryptically qr make --manifest parts/1edeaae87eb6dc83accbc0a8fa50e1a4.encoded --output codes parts/*.encoded
```

The output says which codes contain the manifest. To rebuild everything, join the images, or the text files from a QR code reader, in one step:

```bash
cryptically qr join --output received/1edeaae87eb6dc83accbc0a8fa50e1a4.encoded codes/*.png
```

`--output` is the name of the manifest. The parts are saved beside it under their own names, which are in the codes. Then decrypt the manifest:

```bash
cryptically decrypt --key me_private.pem --output received received/1edeaae87eb6dc83accbc0a8fa50e1a4.encoded
```

The name of the manifest is not in the codes, so pass it on separately. All of the codes are needed: if one is lost, nothing is rebuilt.

## Supply a passphrase from a script

Backups and other automated jobs have nobody present to type a passphrase. There are three ways to supply it, and they work with every command that uses a private key.

From a pipe, with `-` as the file name:

```bash
echo "$SECRET" | cryptically decrypt --key me_private.pem --passphrase-file - notes.txt.encoded
```

This suits a password manager that prints the passphrase. From a file, which only you should be able to read:

```bash
cryptically decrypt --key me_private.pem --passphrase-file secret.txt notes.txt.encoded
```

From the environment, which suits build systems that store secrets as variables:

```bash
export CRYPTICALLY_PASSPHRASE="$SECRET"
cryptically decrypt --key me_private.pem notes.txt.encoded
```

When creating a key, the environment variable is used only together with `--passphrase`:

```bash
cryptically keygen --passphrase me
```

If a passphrase is needed and none is available, the command fails with exit code 1. It does not wait for input when there is no terminal.

## Encrypt the output of another program

A database export, for example, can be encrypted as it is produced, without first being saved unencrypted. Use `-` in place of a file name to read standard input:

```bash
echo "some text" | cryptically encrypt --key me_public.pem -
```

The result is called `stdin.encoded`. To pass the decrypted content to another program, use `--stdout`:

```bash
cryptically decrypt --key me_private.pem --stdout stdin.encoded | wc -c
```

Check the exit code before relying on the output. If it is not 0, the content may be incomplete.

## Read files made by gocrypt

Files from `gocrypt` can still be decrypted with the key they were made for:

```bash
cryptically decrypt --key old_private.pem report.encoded
```

Encrypt the result again to move it to the current format, which offers stronger protection:

```bash
cryptically encrypt --key me_public.pem report.txt
```

Very old files can be unencrypted, because `gocrypt` allowed that. They are refused, since anyone could have written them. If you trust where the file has been, read it with `--unencrypted` in place of `--key`.

## Error messages

| Message | What to do |
| --- | --- |
| `no key in the key folder fits this file` | Give the right key with `--key`. If the file was renamed, add `--name` |
| `this could be an option or a file` | Write `./` before patterns, such as `./*.txt`, and look at the file that the message names. Somebody could have chosen that name to change what the command does |
| `refusing to replace a private key or an encrypted file` | The original name is that of a file which could be your only copy. Use another directory with `--output`, or another name with `--as` |
| `the key folder has no` | Check the name with `key list`. To use a file instead, write `./` before its name |
| `gocrypt made it without a key` | Anyone could have written the file. If you trust it, use `--unencrypted` |
| `other users can change this file` | Run `chmod go-w` on the key folder and the files in it, and check the keys with `key list` |
| `this is not the right key, or the file was renamed or changed` | Check that the private key matches the public key used to encrypt. If the file was renamed, add `--name` |
| `this is one part of a split file, so decrypt its manifest instead` | Give the name of the manifest, or name all of the files |
| `a part of the split file is missing` | Put the missing part in the same directory as the others |
| `the file already exists` | Choose another directory with `--output`, or add `--force` to replace the file |
| `some codes are missing` | Scan the codes with the numbers shown |
| `this is not a clear picture of one QR code from cryptically` | Scan the code with a QR code reader, and give its text to `qr join` |
| `these are codes of different files` | Join the codes of one encrypted file at a time |
| `more sheets are needed` | Add more of the sheets of this key. The message says how many are needed |
| `these sheets cannot be used together` | Check that all of the sheets are from the same `key split`. Sheets from two splits of one key do not fit together |
| `these are codes of a private key that was split into sheets` | Use `key join` instead of `qr join` |
| `the file is not signed` | Ask the sender to sign the file. Without `--signer`, it is decrypted unchecked |
| `the file is not from the expected signer` | Do not trust the file. Check that you have the right public signing key |
