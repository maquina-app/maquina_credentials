# Maquina Credentials

Encrypt and decrypt a single `credentials.yml.enc` file with AES-256-GCM.

`maquina_credentials` is a small, dependency-free gem for storing secrets in an
encrypted file that can safely travel with your source or container image. The
master key never lives in the file — it is supplied at runtime through the
`MAQUINA_MASTER_KEY` environment variable. In Ruby, `read` returns an
empty string for a missing key, so it is safe to call in code paths that may run
without credentials configured. On the command line, a missing key is an error.

It is inspired by Rails' encrypted credentials, distilled down to a single file,
a command line tool, and a plain Ruby API — with no dependency on Rails or
Active Support.

## Installation

Add it to your `Gemfile`:

```ruby
gem "maquina_credentials"
```

Then run `bundle install`. Or install it directly:

```sh
gem install maquina_credentials
```

Requires Ruby >= 3.2.0.

## Getting started

```sh
mcr setup
```

`setup` creates a master key and an empty credentials file, in
`~/.config/maquina/` or the current directory. It offers to save the key in:

1. The system keychain: macOS Keychain, or the Secret Service on Linux desktops
   (GNOME Keyring, KWallet). Linux needs `secret-tool`, from `libsecret` on Arch
   and Fedora or `libsecret-tools` on Debian and Ubuntu.
2. Your shell profile, as plain text: `~/.zprofile` for zsh on macOS, `~/.zshrc`
   or `~/.bashrc` on Linux. Answer no if you share or commit your dotfiles.

If you decline both, `mcr` prints the key for you to store elsewhere. If the key
is already in your environment, `setup` offers to copy it to the keychain.

`mcr read` and `mcr edit` offer the same steps when the key or file is missing.
Prompts only appear in a terminal: scripts, pipes and `$(mcr read KEY)` are never
interrupted.

## Master key

Generate a master key once and store it as a secret (never commit it):

```sh
mcr generate
```

This prints a fresh random key built from `SecureRandom.hex(32)`. If you do not
have the executable handy, the equivalent in plain Ruby is:

```sh
ruby -e "require 'securerandom'; puts SecureRandom.hex(32)"
```

The key is looked up in this order, by both `mcr` and the Ruby API:

1. The `MAQUINA_MASTER_KEY` environment variable. Use this on servers, in CI and
   in containers.
2. The system keychain, if `mcr setup` saved it there.

Any 32-byte key
is used directly; keys of any other length (including the 64-character hex
string above) are run through HKDF-SHA256 to derive the encryption key.

## Command line

The gem installs an `mcr` executable.

Read a value (dot-paths traverse nested keys):

```sh
MAQUINA_MASTER_KEY=<key> mcr read database.password
```

If the key or the credentials file does not exist, `read` prints nothing to
stdout, explains why on stderr, and exits with status 1. A key that exists with
an empty value succeeds. In shell scripts, assign first and export afterwards,
because `export X=$(...)` hides the failure:

```sh
set -e
DB_PASSWORD=$(mcr read database.password)
export DB_PASSWORD
```

Save one value. `mcr` asks for it without showing it, so it stays out of your
shell history:

```sh
mcr set database.password
mcr set tls.private_key < key.pem   # or take it from a file
```

See which keys exist, without their values, and remove one:

```sh
mcr list
mcr list database
mcr delete database.password
```

Start a command with the credentials as environment variables. Nothing is written
to disk, and the command does not start if the credentials cannot be read:

```sh
mcr run -- bin/rails server        # database.password is DATABASE_PASSWORD
mcr run database -- bin/migrate    # only that group: PASSWORD, USER, ...
mcr run -- sh -c 'psql "$DATABASE_URL"'
```

They replace variables with the same name. The command also keeps the rest of
your environment, including `MAQUINA_MASTER_KEY` if you export it.

Find out why something does not work:

```sh
mcr doctor
```

It shows which file and key are used, whether the key opens the file, and whether
`mcr` works in the project's bundle. It never prints keys or values, and exits
with status 1 when it finds a problem.

Write credentials from piped YAML. `write` **merges** into the existing file,
so you can add or update keys without resending the whole document:

```sh
printf "database:\n  password: prod-secret\n" | MAQUINA_MASTER_KEY=<key> mcr write
printf "gh_token: ghp_xxx\n" | MAQUINA_MASTER_KEY=<key> mcr write  # database.password is kept
```

Edit the full document interactively in `$EDITOR` (re-encrypted on save):

```sh
EDITOR=vim MAQUINA_MASTER_KEY=<key> mcr edit
```

Unlike `write`, `edit` replaces the file with exactly what you save, so deleting
a key in the editor removes it from the file.

Use a specific encrypted file:

```sh
mcr --file /path/to/credentials.yml.enc read database.password
```

Comments and layout are kept when you change a file with `edit`, `set`, `delete`
or `write`. A key whose name contains a dot cannot be reached with `read`, `set`
or `delete`, because the dot means nesting; use `mcr edit` for those.

Values are kept exactly as you type them: `0123`, `1.10`, `yes` and `2026-01-31`
need no quotes.

Change the master key:

```sh
mcr rotate                                   # the current credentials file
mcr rotate app/credentials.yml.enc b.yml.enc # several files that share a key
```

`rotate` shows the new key and waits for you to save it before it changes
anything. It then re-encrypts the files and updates the key in the keychain and
your shell profile. Include every file that uses the old key: the ones you leave
out still need it. If the old key leaked, also change the credentials themselves,
because earlier copies of the file, such as those in git history, still open with
the old key.

Generate a new master key:

```sh
mcr generate
```

Show help:

```sh
mcr help
```

### File selection

The encrypted file is resolved in this order:

1. The `--file PATH` option, when given.
2. The `MAQUINA_CREDENTIALS_FILE` environment variable.
3. `credentials.yml.enc` in the current working directory, when it exists.
4. `~/.config/maquina/credentials.yml.enc`, when it exists.

If none exists, new files are written to the current working directory. The Ruby
API follows the same order.

## Ruby API

The same class is available through `require "maquina_credentials"`.

```ruby
credentials = Maquina::Credentials.new
credentials.read("anthropic_key")
credentials.read("database.password")  # dot-path traversal
credentials.fetch("database.password") # raises when the key does not exist

# write replaces the whole file from a full hash:
Maquina::Credentials.write({
  anthropic_key: "sk-ant-...",
  database: {password: "prod-secret"}
})

# merge deep-merges into whatever is already stored:
Maquina::Credentials.merge({database: {password: "rotated"}})

# read_all returns the full decrypted hash (string keys), or {} when absent:
Maquina::Credentials.read_all
```

- `read` returns an empty string (`""`) for missing credential paths, never `nil`.
- `fetch` raises `Maquina::Credentials::KeyMissing` (a `KeyError`) for them.
- All values are returned as strings.
- A master key that is in neither the environment nor the keychain raises
  `Maquina::Credentials::MasterKeyMissing` (only when a credentials file
  actually exists).
- A wrong key, tampered, truncated, or otherwise unreadable file raises
  `Maquina::Credentials::DecryptionFailed`.
- `read_all` returns text for numbers, booleans and dates, as they were typed.
- Symbol values are stored as strings. Objects that YAML cannot safely load back
  raise `ArgumentError` and leave the file untouched.
- An instance decrypts once and caches the result for the life of the object.

## Security notes

- Cipher is AES-256-GCM; the wire format is strict-base64 of
  `IV (12 bytes) || ciphertext || GCM auth tag (16 bytes)`.
- A fresh random IV is generated on every write.
- Writes are atomic (temp file renamed into place) and the file is set to mode
  `0600`.
- YAML is parsed with `safe_load(permitted_classes: [])` on both read and write,
  so a tampered file cannot instantiate arbitrary Ruby objects.

## Container workflow

```sh
# 1. Generate the master key once and store it as a secret.
mcr generate

# 2. Write credentials locally.
printf "anthropic_key: sk-ant-...\n" | MAQUINA_MASTER_KEY=<key> mcr write

# 3. Commit credentials.yml.enc into the image — the key never goes in.
docker build -t my-app .

# 4. Inject the key at runtime (or via orchestrator secrets).
docker run -e MAQUINA_MASTER_KEY=<key> my-app
```

## Development

After checking out the repo, run `bin/setup` to install dependencies. Then run
`bundle exec rake` to run the tests and Standard Ruby. Use `bin/console` for an
interactive prompt with the gem preloaded.

## License

The gem is available as open source under the terms of the
[MIT License](https://opensource.org/licenses/MIT).
