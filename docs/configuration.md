# Configuration

cryptically needs no configuration. To change a default, create `~/.config/cryptically/config.json`:

```json
{
  "keyType": "rsa",
  "extension": ".dat",
  "keys": "/Users/me/keys"
}
```

| Setting | Variable | Default | |
| --- | --- | --- | --- |
| `keyType` | `CRYPTICALLY_KEY_TYPE` | `pq` | The type of new keys: `pq` or `rsa` |
| `extension` | `CRYPTICALLY_EXTENSION` | `.encoded` | What the names of encrypted files end with |
| `keys` | `CRYPTICALLY_KEYS` | `~/.config/cryptically/keys` | The key folder, as a complete path |

An option on the command line wins over a variable, and a variable wins over the file. `cryptically config` shows what applies.

The type matters only for new keys. To encrypt or decrypt, cryptically uses the type of the key that you give it.

Three more variables have no setting in the file:

| Variable | |
| --- | --- |
| `CRYPTICALLY_CONFIG` | Another path for the file, which then has to exist |
| `CRYPTICALLY_KEY` | A private key, which `decrypt` uses if there is no `--key`. This is the content of the file, not its path |
| `CRYPTICALLY_PASSPHRASE` | The passphrase of the private key |

cryptically refuses a configuration file that other users can change, and one with a setting that it does not know. `XDG_CONFIG_HOME` moves the file, if it is set.

## The key folder

The key folder is optional. It holds your own keys and the public keys of other people, so that you can use a name in place of a path:

```bash
cryptically encrypt --key anna notes.txt
```

`cryptically key add`, `key list` and `key remove` manage it. The files in it are ordinary key files, which other programs can read too:

| File | Used by |
| --- | --- |
| `anna_public.pem` | `encrypt --key anna` |
| `anna_private.pem` | `decrypt --key anna`, and `decrypt` without `--key` |
| `anna_signing_public.pem` | `decrypt --signer anna`, and every `decrypt` of a signed file |
| `anna_signing_private.pem` | `encrypt --sign anna` |

A name is looked up in the key folder first, and then in the current directory. A file there is used only if its name ends in `.pem` or `.key`, because a file called `anna` could be from someone else. To use any other file, or one with the same name as a stored key, write `./anna`.

Only you should be able to change the folder. If other users can, cryptically does not use the keys in it, because somebody could have replaced one. It checks this for every directory and link on the way to the key too, and the message names the one to change. In some containers, the home directory belongs to another user. Set `CRYPTICALLY_KEYS`, and `CRYPTICALLY_CONFIG` if you use a configuration file, to places in a directory that is yours.

It checks the owner and the permissions, and not the access control lists that macOS and some Linux systems can add.

## Keys from a password manager

[credrun](https://github.com/nehemming/credrun) reads secrets from a password manager, and gives them to a program as environment variables. cryptically accepts keys and passphrases in this way.

`decrypt` uses `CRYPTICALLY_KEY` and `CRYPTICALLY_PASSPHRASE` without any option. Everywhere that a key is needed, `env:` and the name of a variable work in place of a path, such as `--sign env:MY_SIGNING_KEY`. Line breaks that a password manager removed from the key are put back.

The [cookbook](cookbook.md#keep-your-private-key-in-a-password-manager) has the commands.
