████ ██     ███   ███  █████ ████
██    ██      █   ██ ██   █   ██ ██
██    ██      █   ██ ██   █   ██ ██
██    ██      █   ██ ██   █   ████
██    ██      █   ██ ██   █   ██
 ████ █████  ███   ███    █   ██

**2FA codes, right in your terminal. no phone needed.**

---

## why

i got tired of reaching for my phone every time a login asked for "the code from
your authenticator app". half the time it was in another room, dead, or i just
wanted the damn code to drop into a script.

so i made this. one bash file. it stores your TOTP/HOTP/Steam secrets (encrypted)
and prints the current code with a single command:

```
$ cliotp -t github
022863
```

that's it. that's the entire reason it exists.

## what it does

- **TOTP** (RFC 6238), **HOTP** (RFC 4226), and **Steam Guard**
- 6 or 8 digits, custom periods, SHA-1 / SHA-256 / SHA-512
- import from an `otpauth://` link
- import a Google Authenticator "transfer accounts" export (`otpauth-migration://`) — every account at once
- **encrypted at rest** (AES-256)
- optional QR render + clipboard copy

## install

needs bash + coreutils + openssl. that's basically it.

```sh
install -m 0755 cliotp.sh ~/.local/bin/cliotp
```

optional tab completion:

```sh
cliotp completion fish > ~/.config/fish/completions/cliotp.fish
cliotp completion bash > ~/.local/share/bash-completion/completions/cliotp
```

## use

```sh
cliotp add alice --secret JBSWY3DPEHPK3PXP --issuer GitHub        # add by hand
cliotp add "otpauth://totp/GitHub:alice?secret=...&issuer=GitHub"  # from a link
cliotp add "otpauth-migration://offline?data=..."                  # google export, all accounts

cliotp list             # see everything
cliotp -t alice         # print the code (by name)
cliotp -t 1             # ...or by index
cliotp -t alice -c      # also copy to clipboard
cliotp show alice       # details + live code
cliotp edit alice --issuer Work   # fix a typo
cliotp export           # dump all otpauth:// URIs (backup)
cliotp qr alice         # render a QR to scan into your phone
cliotp rm alice         # delete
```

the output is *just the code*, so you can pipe it:

```sh
OTP=$(cliotp -t 1)
cliotp -t alice | xclip -selection clipboard
```

## storage & security

everything lives in `~/.config/cliotp/` (or `$CLIOTP_DATA_DIR`):

- `secrets.tsv` — your accounts, **encrypted** with AES-256-CBC (PBKDF2)
- `master.key` — the random key that encrypts them

both are `0600` inside a `0700` dir. **back up both files together** — lose the
key, lose the secrets. or just run `cliotp export` and stash the plaintext URIs
somewhere safe.

## why bash, not rust

because it doesn't need to be a whole program. it's one readable shell script
that leans on `openssl` for the crypto. zero build step, easy to hack. if you
want something heavier, go use `pass-otp` — no hard feelings.

## tests

```sh
bash tests/test.sh
```

runs the RFC 4226/6238 test vectors, google migration import, uri round-trip,
encryption-at-rest, and the store lifecycle.

## license

MIT. go wild.
