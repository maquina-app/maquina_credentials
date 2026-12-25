## [Unreleased]

## [0.4.0] - 2026-12-25

- Added `mcr run [GROUP] -- COMMAND`, which starts a command with the credentials
  as environment variables and writes nothing to disk.
- Added `mcr doctor`, which checks which file and key are used, that the key
  opens the file, and that `mcr` works in this project's bundle.
- Added `mcr set KEY`, which asks for one value without showing it, or reads it
  from stdin.
- Added `mcr list [GROUP]`, which prints key names without values.
- Added `mcr delete KEY`, which removes a key or a group.
- Comments and layout are kept by `mcr edit`, `mcr set`, `mcr delete` and
  `mcr write`. When a layout makes that impossible, `mcr` says so.
- Files saved by `mcr edit` keep unquoted values as typed. Every computer that
  reads them needs 0.3.0 or later: 0.2.0 reads `0123` as 83 and fails on
  unquoted dates.
- **Breaking:** `mcr read` fails for a group instead of printing a Ruby hash, and
  prints lists as YAML.
- Decryption errors name the file and where the key came from.
- `mcr edit` puts its temporary file in `XDG_RUNTIME_DIR` when there is one.

## [0.3.0] - 2026-12-25

- **Breaking:** `mcr read` exits with status 1 and prints nothing to stdout when
  the key or the credentials file does not exist. It used to print a blank line
  and succeed. `Maquina::Credentials#read` still returns an empty string.
- **Breaking:** values are kept exactly as typed. `0123` used to be stored as 83,
  and unquoted dates were rejected. `Maquina::Credentials.read_all` now returns
  text for numbers, booleans and dates. Values an earlier version already
  converted cannot be recovered; write them again.
- Added `mcr rotate`, which re-encrypts one or more files with a new master key.
- The master key can be saved in the macOS Keychain or the Linux Secret Service.
  `MAQUINA_MASTER_KEY` still wins when it is set.
- Added `Maquina::Credentials#fetch`, which raises `KeyMissing` when the key does
  not exist.
- Added `mcr setup`, which creates a master key, offers to save it to the
  keychain or the shell profile, and creates a credentials file. `mcr read` and `mcr edit` offer it
  when the key or file is missing and a person is at the terminal.
- `~/.config/maquina/credentials.yml.enc` is now used when the current directory
  has no credentials file.
- `mcr edit` offers to reopen the editor on invalid YAML instead of discarding
  the edits, and leaves the file alone when nothing changed.
- Added `mcr --version`.
- Fixed writes with symbols, dates or other objects producing a file that could
  not be read back. Symbols and dates are stored as text; other objects raise
  `ArgumentError` before the file is touched.
- Fixed `DecryptionFailed` when the encrypted file ends with a newline.
- Fixed file errors printing a stack trace, and a missing editor failing
  silently.
- The temporary file used while writing is now created with mode `0600`.
- Fixed the README `mcr write` examples, which set the key on the wrong command.

## [0.2.0] - 2026-06-28

- `mcr write` now **merges** the YAML from stdin into the existing credentials
  file instead of replacing the whole file. Existing keys are preserved, nested
  hashes are deep-merged, and scalar values are overwritten.
- Added `mcr edit`, which decrypts the credentials into a temporary file, opens
  it in `$EDITOR` (or `$VISUAL`), and re-encrypts on save. Editing replaces the
  full document, so removing a key in the editor removes it from the file.
- Added `Maquina::Credentials.merge` and `Maquina::Credentials.read_all` to the
  Ruby API.

## [0.1.0] - 2026-06-24

- Initial release
- Encrypt and decrypt a `credentials.yml.enc` file with AES-256-GCM
- `mcr` command line tool with `generate`, `read`, and `write` commands
- Ruby API via `Maquina::Credentials`
