# vim-gpgedit

Edit OpenPGP encrypted files in Vim like plain text. The file is decrypted
when you open it and encrypted to the same recipients when you save it. Made
for notes and password files shared by a group.

Two Vim9 scripts that work the same way:

- `plugin/gpgedit.vim` uses GnuPG (`gpg`).
- `plugin/sqedit.vim` uses Sequoia PGP (`sq`).

## Features

- Keeps recipients and armor of the file.
- Edit the recipients in a buffer with `:GpgList`.
- Plaintext only goes through pipes, never into temporary, swap, undo, backup
  or viminfo files.
- Refuses to save if the file changed on disk since you opened it.
- Names revoked, expired or unusable keys and leaves the file untouched.
- Warns before you remove your own key.

## Requirements

- Vim 9.0 or later (no Neovim) on Linux, macOS or another Unix.
- gpgedit: GnuPG 2.2 or later.
- sqedit: `sq` 1.x.
- A graphical pinentry such as `pinentry-mac` or `pinentry-gnome3`;
  `pinentry-curses` garbles Vim's screen.

## Installation

```sh
git clone https://github.com/lucron/vim-gpgedit.git ~/.vim/pack/plugins/start/vim-gpgedit
vim -u NONE -c "helptags ~/.vim/pack/plugins/start/vim-gpgedit/doc" -c q
```

Or copy one of the scripts to `~/.vim/plugin/`. Remove vim-gnupg first, it
handles the same files.

Both scripts handle the same files, so only one is active. If both are
installed, gpgedit wins unless your vimrc says:

```vim
let g:sqedit_enable = 1
```

## Usage

Open, edit and save `*.gpg` and `*.pgp` files as usual. For a new file, enter
the recipients with `:GpgList` before saving.

`:GpgList` (also `:SqList` with sqedit) shows the recipients:

```
# dd = remove, o + name/email/key ID = add, :w = apply, :q! = cancel
3496F67845B14AB5  Ops Team <ops@example.com>
402D25A7ABF5F6BA  Backup <backup@example.com>  [REVOKED]
```

1. Remove lines with `dd`, add one name, email address or key ID per line.
2. `:w` applies the list. Every line must match exactly one usable key,
   otherwise nothing changes. Ambiguous names become a list with a leading
   `?`: keep the right line and remove the `?`.
3. Save the file itself with `:w`.

Removing a recipient does not take away older copies of the file. Change the
secrets as well.

Option, set in your vimrc:

```vim
let g:gpgedit_pattern = '*.gpg,*.pgp'   " g:sqedit_pattern for sqedit
```

## gpgedit and sqedit

Differences in sqedit:

- gpg can read what sqedit writes as long as at least one recipient key was
  made with gpg. If all keys were made with sq, sq uses SEIPDv2 encryption,
  which gpg cannot read.
- Recipients are stored as certificate fingerprints, as `sq encrypt` needs.
- Certificates come from sq's cert store, secret keys from sq's key store or
  gpg-agent. Import keys that only gpg knows with
  `gpg --export <fingerprint> | sq cert import`.
- sq rejects keys that gpg still accepts, for example keys whose
  self-signatures use SHA-1. They show up as `[UNUSABLE]` and block saving
  until they are re-signed (`gpg --cert-digest-algo SHA256 --quick-set-expire
  <fingerprint> <expiry>`).
- sq can use post-quantum keys (ML-KEM, RFC 9980). gpg cannot read those.

## Limitations

- Recipients are not checked for trust. Check fingerprints before adding keys.
- Files are not signed; an existing signature is lost on save.
- Files with a passphrase or hidden recipients open read-only.
- Writing a range or `:read file.gpg` is not supported.
- `viminfo`, `backup` and `writebackup` stay off for the rest of the session.
- Yanks to the clipboard, `:w notes.txt` and other plugins can still expose the
  plaintext.

## Tests

```sh
./test/run.sh      # gpgedit
./test/run-sq.sh   # sqedit
```

Both use temporary keys and never touch your own.

## License

[GPL-3.0-or-later](LICENSE). Inspired by vim-gnupg, sharing no code with it.
