# Configuration

cryptically needs no configuration. To change a default, create `~/.config/cryptically/config.json`:

```json
{
  "keyType": "rsa",
  "extension": ".dat"
}
```

| Setting | Variable | Default | |
| --- | --- | --- | --- |
| `keyType` | `CRYPTICALLY_KEY_TYPE` | `pq` | The type of new keys: `pq` or `rsa` |
| `extension` | `CRYPTICALLY_EXTENSION` | `.encoded` | What the names of encrypted files end with |

An option on the command line wins over a variable, and a variable wins over the file. `cryptically config` shows what applies.

The type matters only for new keys. To encrypt or decrypt, cryptically uses the type of the key that you give it.

Two more variables have no setting in the file:

| Variable | |
| --- | --- |
| `CRYPTICALLY_CONFIG` | Another path for the file, which then has to exist |
| `CRYPTICALLY_PASSPHRASE` | The passphrase of the private key. A program such as [credrun](https://github.com/nehemming/credrun) can set it from a password manager |

cryptically refuses a configuration file that other users can change, and one with a setting that it does not know. `XDG_CONFIG_HOME` moves the file, if it is set.
