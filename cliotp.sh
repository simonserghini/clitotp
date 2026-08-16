#!/usr/bin/env bash
# cliotp — a terminal-friendly one-time password store (TOTP / HOTP / Steam).
# Pure bash. Depends only on: base32, openssl, od, sed, tr, date (all coreutils)
# and optionally qrencode (QR) + wl-copy/xclip/xsel (clipboard).

set -euo pipefail

APP=cliotp
VERSION=0.1.0

# ---------------------------------------------------------------------------
# Configuration / storage
# ---------------------------------------------------------------------------

DATA_DIR_OVERRIDE=""

data_dir() {
  if [ -n "${DATA_DIR_OVERRIDE:-}" ]; then printf '%s' "$DATA_DIR_OVERRIDE"; return; fi
  if [ -n "${CLIOTP_DATA_DIR:-}" ]; then printf '%s' "$CLIOTP_DATA_DIR"; return; fi
  if [ -n "${XDG_CONFIG_HOME:-}" ]; then printf '%s' "$XDG_CONFIG_HOME/cliotp"; return; fi
  if [ -n "${HOME:-}" ]; then printf '%s' "$HOME/.config/cliotp"; else printf '%s' ".cliotp"; fi
}

store_file() { printf '%s' "$(data_dir)/secrets.tsv"; }

STORE_FILE=""
STORE_LINES=()

# Acquire an exclusive lock on the store (held until process exit) so that
# concurrent add/rm/HOTP-advance operations can't clobber each other.
lock_store() {
  mkdir -p "$(data_dir)" 2>/dev/null || true
  exec 9>"$(data_dir)/.lock"
  flock 9
}

# Key file holding the master key (32 random bytes, hex) for at-rest encryption.
key_file() { printf '%s' "$(data_dir)/master.key"; }

gen_key() { # $1 = key file path
  ( umask 077; openssl rand -hex 32 > "$1" )
  chmod 600 "$1" 2>/dev/null || true
}

# Encrypt stdin -> stdout ("cliotp-encrypted-v1" header + base64 ciphertext).
encrypt_stdin() {
  echo "cliotp-encrypted-v1"
  openssl enc -aes-256-cbc -pbkdf2 -iter 100000 -salt -pass file:"$(key_file)" -a
}

# Decrypt stdin (base64 ciphertext) -> stdout plaintext.
decrypt_stdin() {
  openssl enc -d -aes-256-cbc -pbkdf2 -iter 100000 -pass file:"$(key_file)" -a
}

# Load the store into STORE_LINES, decrypting if needed. Legacy plaintext is
# still accepted and auto-migrates to encrypted on the next save.
load_store() {
  STORE_FILE="$(store_file)"
  STORE_LINES=()
  [ -f "$STORE_FILE" ] || return 0
  if [ "$(head -n1 "$STORE_FILE")" = "cliotp-encrypted-v1" ]; then
    [ -f "$(key_file)" ] || die "store is encrypted but $(key_file) is missing"
    local plain
    plain=$(tail -n +2 "$STORE_FILE" | decrypt_stdin)
    if [ -n "$plain" ]; then mapfile -t STORE_LINES <<< "$plain"; fi
  else
    mapfile -t STORE_LINES < "$STORE_FILE"
  fi
}

# Persist STORE_LINES atomically, encrypted, with owner-only permissions.
save_store() {
  local dir tmp key
  dir="$(dirname "$STORE_FILE")"
  mkdir -p "$dir" 2>/dev/null || true
  key="$(key_file)"
  [ -f "$key" ] || gen_key "$key"
  tmp="${STORE_FILE}.tmp.$$"
  if [ "${#STORE_LINES[@]}" -eq 0 ]; then
    : | encrypt_stdin > "$tmp"
  else
    printf '%s\n' "${STORE_LINES[@]}" | encrypt_stdin > "$tmp"
  fi
  chmod 600 "$tmp" 2>/dev/null || true
  mv -f "$tmp" "$STORE_FILE"
  chmod 600 "$STORE_FILE" 2>/dev/null || true
  chmod 700 "$dir" 2>/dev/null || true
}

# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

die() { echo "error: $*" >&2; exit 1; }

lower() { printf '%s' "$1" | tr '[:upper:]' '[:lower:]'; }
upper() { printf '%s' "$1" | tr '[:lower:]' '[:upper:]'; }
trim() { printf '%s' "$1" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//'; }

now() { date +%s; }

# Normalize a base32 secret: uppercase, no whitespace/hyphens/padding.
normalize_secret() { printf '%s' "$1" | tr -d '[:space:]-=' | tr '[:lower:]' '[:upper:]'; }

# Canonicalize an algorithm name to SHA1/SHA256/SHA512.
normalize_algo() {
  case "$(printf '%s' "$1" | tr -d '-' | tr '[:lower:]' '[:upper:]')" in
    SHA1)   echo SHA1 ;;
    SHA256) echo SHA256 ;;
    SHA512) echo SHA512 ;;
    *)      die "unknown algorithm \"$1\" (use SHA1, SHA256, or SHA512)" ;;
  esac
}

# Percent-decode (%XX -> byte, "+" left literal) for otpauth labels.
pct_decode() {
  printf '%b' "$(printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/%\([0-9a-fA-F]\{2\}\)/\\x\1/g')"
}

# Form-decode ("+" -> space, %XX -> byte) for otpauth query values.
form_decode() {
  printf '%b' "$(printf '%s' "$1" | sed -e 's/+/ /g' -e 's/\\/\\\\/g' -e 's/%\([0-9a-fA-F]\{2\}\)/\\x\1/g')"
}

# Percent-encode every byte except ASCII alphanumerics and : - _ . ~
pct_encode() {
  local bytes b i v out=""
  bytes=$(printf '%s' "$1" | od -An -v -tx1 | tr -d ' \n')
  for ((i = 0; i < ${#bytes}; i += 2)); do
    b="${bytes:i:2}"
    v=$((16#$b))
    if (( (v >= 48 && v <= 57) || (v >= 65 && v <= 90) || (v >= 97 && v <= 122) \
          || v == 58 || v == 45 || v == 95 || v == 46 || v == 126 )); then
      out+=$(printf '%b' "\\x$b")
    else
      out+="%$b"
    fi
  done
  printf '%s' "$out"
}

# ---------------------------------------------------------------------------
# OTP crypto (base32 -> hex key -> HMAC -> RFC 4226 truncation)
# ---------------------------------------------------------------------------

# base32 -> raw bytes -> lowercase hex key
b32hex() {
  local s pad
  s=$(printf '%s' "$1" | tr -d '[:space:]-=' | tr '[:lower:]' '[:upper:]')
  case $(( ${#s} % 8 )) in
    0) pad="" ;;
    2) pad="======" ;;
    4) pad="====" ;;
    5) pad="===" ;;
    7) pad="=" ;;
    *) pad="" ;;   # invalid; let base32 -d fail below
  esac
  printf '%s%s' "$s" "$pad" | base32 -d 2>/dev/null | od -An -v -tx1 | tr -d ' \n'
}

# hex string -> raw bytes (recover secret/name/issuer from protobuf fields).
hex2bin() {
  printf '%b' "$(printf '%s' "$1" | sed 's/../\\x&/g')"
}

# hex string (raw bytes) -> uppercase base32, padding stripped (for storage).
hex2b32() {
  hex2bin "$1" | base32 2>/dev/null | tr -d '=\n'
}

# base64 (standard or URL-safe) -> lowercase hex.
b64hex() {
  local s pad
  s=$(printf '%s' "$1" | tr -d '[:space:]')
  s=${s//-/+}
  s=${s//_//}
  case $(( ${#s} % 4 )) in
    0) pad="" ;;
    1) pad="===" ;;
    2) pad="==" ;;
    3) pad="=" ;;
  esac
  printf '%s%s' "$s" "$pad" | base64 -d 2>/dev/null | od -An -v -tx1 | tr -d ' \n'
}

# HMAC of a big-endian 64-bit counter; returns lowercase hex digest.
hmac_counter() { # $1 = algo (sha1|sha256|sha512), $2 = keyhex, $3 = counter
  local msg
  msg=$(printf '%016x' "$3" | sed 's/../\\x&/g')
  printf '%b' "$msg" \
    | openssl dgst -"$1" -mac HMAC -macopt "hexkey:$2" -binary \
    | od -An -v -tx1 | tr -d ' \n'
}

# RFC 4226 dynamic truncation over a hex digest -> 31-bit integer.
truncate_bin() { # $1 = hex digest
  local h="$1" len=${#1} last offset
  last=$((16#${h:$((len - 2)):2}))
  offset=$((last & 15))
  printf '%d' $(( 16#${h:$((offset * 2)):8} & 0x7fffffff ))
}

# 31-bit integer -> zero-padded decimal code.
truncate_code() { # $1 = hex digest, $2 = digits
  local n d
  n=$(truncate_bin "$1")
  d="$2"
  printf "%0*d" "$d" "$((n % 10**d))"
}

STEAM_ALPHABET='23456789BCDFGHJKMNPQRTVWXY'

hotp_code() { # $1 = base32 secret, $2 = counter, $3 = digits, $4 = algo
  local key h
  key=$(b32hex "$1")
  h=$(hmac_counter "$4" "$key" "$2")
  truncate_code "$h" "$3"
}

totp_code() { # $1 = secret, $2 = unix, $3 = period, $4 = digits, $5 = algo
  hotp_code "$1" "$(($2 / $3))" "$4" "$5"
}

steam_code() { # $1 = secret, $2 = unix
  local key n out i
  key=$(b32hex "$1")
  n=$(truncate_bin "$(hmac_counter sha1 "$key" "$(($2 / 30))")")
  out=""
  for i in 1 2 3 4 5; do
    out+="${STEAM_ALPHABET:$((n % 26)):1}"
    n=$((n / 26))
  done
  printf '%s' "$out"
}

seconds_remaining() { printf '%d' $(( ($1 - ($2 % $1)) % $1 )); } # $1=period $2=now

# ---------------------------------------------------------------------------
# Entry access (tab-separated lines:
#   id  name  issuer  secret  digits  period  algorithm  kind  counter)
# issuer is "-" when absent; counter is "-" for non-HOTP.
# ---------------------------------------------------------------------------

entry_label() { # $1 = index into STORE_LINES
  local name issuer
  IFS=$'\t' read -r _ name issuer _ _ _ _ _ _ <<< "${STORE_LINES[$1]}"
  if [ "$issuer" = "-" ] || [ -z "$issuer" ]; then printf '%s' "$name"; else printf '%s: %s' "$issuer" "$name"; fi
}

next_id() {
  local max=0 id line
  for line in "${STORE_LINES[@]}"; do
    id="${line%%$'\t'*}"
    [ -n "$id" ] && [ "$id" -gt "$max" ] 2>/dev/null && max="$id"
  done
  echo $((max + 1))
}

# Resolve a 1-based index or name/issuer substring; sets INDEX.
select_entry() {
  local t="$1" n="${#STORE_LINES[@]}" i needle label
  local -a matches=()
  if [[ "$t" =~ ^[0-9]+$ ]]; then
    if [ "$t" -lt 1 ] || [ "$t" -gt "$n" ]; then
      die "index $t is out of range (you have $n entries)"
    fi
    INDEX=$((t - 1))
    return
  fi
  needle=$(lower "$t")
  for ((i = 0; i < n; i++)); do
    label=$(lower "$(entry_label "$i")")
    case "$label" in *"$needle"*) matches+=("$i") ;; esac
  done
  case "${#matches[@]}" in
    0) die "no entry matches \"$t\" (try 'cliotp list')" ;;
    1) INDEX=${matches[0]} ;;
    *)
      local names="" j
      for j in "${matches[@]}"; do
        [ -n "$names" ] && names="$names, "
        names="$names$(entry_label "$j")"
      done
      die "\"$t\" matches multiple entries: $names" ;;
  esac
}

# Emit the canonical otpauth:// URI for a store line.
encode_otpauth_line() { # $1 = tab-separated line
  local name issuer secret digits period algo kind counter label enc q
  IFS=$'\t' read -r _ name issuer secret digits period algo kind counter <<< "$1"
  if [ "$issuer" = "-" ] || [ -z "$issuer" ]; then label="$name"; else label="$issuer:$name"; fi
  enc=$(pct_encode "$label")
  q="secret=$(pct_encode "$(normalize_secret "$secret")")"
  if [ "$issuer" != "-" ] && [ -n "$issuer" ]; then q="$q&issuer=$(pct_encode "$issuer")"; fi
  q="$q&algorithm=$algo&digits=$digits"
  if [ "$kind" = "hotp" ]; then q="$q&counter=${counter:-0}"; else q="$q&period=$period"; fi
  printf 'otpauth://%s/%s?%s' "$kind" "$enc" "$q"
}

# ---------------------------------------------------------------------------
# otpauth:// parsing
# ---------------------------------------------------------------------------

# Parse an otpauth:// URI; emits a store line with id 0.
parse_otpauth() {
  local uri="$1" rest host label query kind
  case "$uri" in otpauth://*) ;; *) die "not an otpauth:// URI" ;; esac

  rest="${uri#otpauth://}"
  host="${rest%%/*}"
  rest="${rest#*/}"
  case "$host" in
    totp)  kind=totp ;;
    hotp)  kind=hotp ;;
    steam) kind=steam ;;
    *)     die "unsupported OTP type \"$host\" (expected totp, hotp, or steam)" ;;
  esac

  case "$rest" in
    *\?*) label="${rest%%\?*}"; query="${rest#*\?}" ;;
    *)    label="$rest"; query="" ;;
  esac
  label=$(pct_decode "$label")

  local secret="" issuer="" algorithm="SHA1" digits="" period=30 counter=""
  if [ "$kind" = "steam" ]; then digits=5; else digits=6; fi

  local -a parts=()
  local pair k v
  IFS='&' read -ra parts <<< "$query"
  for pair in "${parts[@]}"; do
    k="${pair%%=*}"
    v="${pair#*=}"
    [ "$v" = "$pair" ] && v=""
    case "$k" in
      secret)    secret=$(form_decode "$v") ;;
      issuer)    issuer=$(form_decode "$v") ;;
      algorithm) algorithm=$(normalize_algo "$v") ;;
      digits)    digits="$v" ;;
      period)    period="$v" ;;
      counter)   counter="$v" ;;
    esac
  done

  [ -z "$secret" ] && die "otpauth URI is missing the 'secret' parameter"
  secret=$(normalize_secret "$secret")
  b32hex "$secret" >/dev/null 2>&1 || die "invalid base32 secret in URI"

  # Split "Issuer:account" in the label; explicit issuer param wins.
  local name="$label" label_issuer=""
  case "$label" in
    *:*) label_issuer="${label%%:*}"; name="${label#*:}" ;;
  esac
  [ -z "$issuer" ] && issuer="$label_issuer"
  [ -z "$issuer" ] && issuer="-"
  name=$(trim "$name")
  issuer=$(trim "$issuer")

  if [ "$kind" = "hotp" ]; then counter="${counter:-0}"; else counter="-"; fi
  if [ "$kind" = "steam" ]; then digits=5; period=30; fi

  printf '0\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$name" "$issuer" "$secret" "$digits" "$period" "$algorithm" "$kind" "$counter"
}

# ---------------------------------------------------------------------------
# otpauth-migration:// (Google Authenticator "Transfer accounts" export)
# ---------------------------------------------------------------------------

# Decode a protobuf varint at byte offset $2 of hex string $1.
# Sets VARINT_VAL (value) and VARINT_BYTES (bytes consumed).
parse_varint() {
  local hex="$1" pos="$2" start="$2" byte part val=0 shift=0
  while :; do
    if (( pos * 2 >= ${#hex} )); then break; fi
    byte=$((16#${hex:$((pos * 2)):2}))
    pos=$((pos + 1))
    part=$(( (byte & 127) << shift ))
    val=$(( val | part ))
    if (( (byte & 128) == 0 )); then break; fi
    shift=$((shift + 7))
  done
  VARINT_VAL=$val
  VARINT_BYTES=$((pos - start))
}

# Parse one OtpParameters message (hex + byte length) -> one store line (id 0).
# Field map: 1=secret(raw bytes), 2=name, 3=issuer, 4=algorithm, 5=digits,
# 6=type, 7=counter. Field 8 is seen in some exports but is not part of the
# standard secret and is ignored (the authoritative secret is field 1).
parse_otp_params() {
  local hex="$1" len="$2" pos=0 key field wt val vlen val_hex
  local secret="" name="" issuer="" algorithm=1 digits=1 type=2 counter=0
  while (( pos < len )); do
    parse_varint "$hex" "$pos"; key=$VARINT_VAL; pos=$((pos + VARINT_BYTES))
    field=$((key >> 3)); wt=$((key & 7))
    case "$wt" in
      0)
        parse_varint "$hex" "$pos"; val=$VARINT_VAL; pos=$((pos + VARINT_BYTES))
        case "$field" in
          4) algorithm=$val ;;
          5) digits=$val ;;
          6) type=$val ;;
          7) counter=$val ;;
        esac ;;
      2)
        parse_varint "$hex" "$pos"; vlen=$VARINT_VAL; pos=$((pos + VARINT_BYTES))
        val_hex="${hex:$((pos * 2)):$((vlen * 2))}"
        pos=$((pos + vlen))
        case "$field" in
          1) secret=$(hex2b32 "$val_hex") ;;
          2) name=$(hex2bin "$val_hex") ;;
          3) issuer=$(hex2bin "$val_hex") ;;
        esac ;;
      *) break ;;
    esac
  done

  [ -z "$secret" ] && return 0
  secret=$(normalize_secret "$secret")
  case "$algorithm" in 2) algorithm=SHA256 ;; 3) algorithm=SHA512 ;; *) algorithm=SHA1 ;; esac
  case "$digits" in 2) digits=8 ;; *) digits=6 ;; esac
  local kind
  case "$type" in 1) kind=hotp ;; *) kind=totp ;; esac
  [ -z "$name" ] && name="otp"
  [ -z "$issuer" ] && issuer="-"
  name=$(trim "$name")
  issuer=$(trim "$issuer")
  if [ "$kind" = "hotp" ]; then counter=${counter:-0}; else counter="-"; fi

  printf '0\t%s\t%s\t%s\t%s\t30\t%s\t%s\t%s\n' \
    "$name" "$issuer" "$secret" "$digits" "$algorithm" "$kind" "$counter"
}

# Parse an otpauth-migration:// URI -> one store line per account (id 0).
parse_migration() {
  local uri="$1" rest query data hex len pos key field wt vlen msg_hex line n=0
  case "$uri" in otpauth-migration://*) ;; *) die "not an otpauth-migration:// URI" ;; esac

  rest="${uri#otpauth-migration://}"
  case "$rest" in
    *\?*) query="${rest#*\?}" ;;
    *)    die "otpauth-migration URI is missing the data parameter" ;;
  esac

  data=""
  local -a parts=()
  local pair k v
  IFS='&' read -ra parts <<< "$query"
  for pair in "${parts[@]}"; do
    k="${pair%%=*}"
    v="${pair#*=}"
    [ "$v" = "$pair" ] && v=""
    [ "$k" = "data" ] && data="$v"
  done
  [ -z "$data" ] && die "otpauth-migration URI is missing the data parameter"

  data=$(pct_decode "$data")
  hex=$(b64hex "$data")
  [ -z "$hex" ] && die "failed to decode otpauth-migration payload"

  len=$((${#hex} / 2))
  pos=0
  while (( pos < len )); do
    parse_varint "$hex" "$pos"; key=$VARINT_VAL; pos=$((pos + VARINT_BYTES))
    field=$((key >> 3)); wt=$((key & 7))
    case "$wt" in
      0)
        parse_varint "$hex" "$pos"; pos=$((pos + VARINT_BYTES)) ;;
      2)
        parse_varint "$hex" "$pos"; vlen=$VARINT_VAL; pos=$((pos + VARINT_BYTES))
        msg_hex="${hex:$((pos * 2)):$((vlen * 2))}"
        pos=$((pos + vlen))
        if [ "$field" = "1" ]; then
          line=$(parse_otp_params "$msg_hex" "$vlen")
          if [ -n "$line" ]; then printf '%s\n' "$line"; n=$((n + 1)); fi
        fi ;;
      *) break ;;
    esac
  done
  [ "$n" -gt 0 ] || die "no accounts found in the migration payload"
}

# Build a store line (id 0) from explicit add arguments.
build_entry() { # name secret issuer digits period algo kind counter
  local name="$1" secret="$2" issuer="$3" digits="$4" period="$5" algo="$6" kind="$7" counter="$8"
  [ -z "$secret" ] && die "--secret is required unless adding from an otpauth:// or otpauth-migration:// URI"
  secret=$(normalize_secret "$secret")
  b32hex "$secret" >/dev/null 2>&1 || die "invalid base32 secret"
  algo=$(normalize_algo "$algo")
  name=$(trim "$name")
  [ -z "$issuer" ] && issuer="-"
  issuer=$(trim "$issuer")
  if [ "$kind" = "steam" ]; then digits=5; period=30; fi
  if [ "$kind" = "hotp" ]; then counter="${counter:-0}"; else counter="-"; fi
  if [ "$kind" != "steam" ] && [ "$digits" != 6 ] && [ "$digits" != 8 ]; then
    die "digits must be 6 or 8 (got $digits)"
  fi
  printf '0\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$name" "$issuer" "$secret" "$digits" "$period" "$algo" "$kind" "$counter"
}

# ---------------------------------------------------------------------------
# Code generation + rendering
# ---------------------------------------------------------------------------

# Current code for entry index; persists HOTP counter advance.
code_for_index() { # $1 = index -> prints code
  local i="$1" id name issuer secret digits period algo kind counter code
  IFS=$'\t' read -r id name issuer secret digits period algo kind counter <<< "${STORE_LINES[$i]}"
  case "$kind" in
    totp)
      code=$(totp_code "$secret" "$(now)" "$period" "$digits" "$(lower "$algo")") ;;
    steam)
      code=$(steam_code "$secret" "$(now)") ;;
    hotp)
      counter=${counter:-0}
      code=$(hotp_code "$secret" "$counter" "$digits" "$(lower "$algo")")
      counter=$((counter + 1))
      STORE_LINES[$i]=$(printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s' \
        "$id" "$name" "$issuer" "$secret" "$digits" "$period" "$algo" "$kind" "$counter")
      save_store ;;
    *) die "unknown kind \"$kind\"" ;;
  esac
  printf '%s' "$code"
}

print_code_verbose() { # $1 = code, $2 = index
  local code="$1" i="$2" name issuer digits period algo kind counter label rem
  IFS=$'\t' read -r _ name issuer _ digits period algo kind counter <<< "${STORE_LINES[$i]}"
  label=$(entry_label "$i")
  if [ "$kind" = "hotp" ]; then
    printf '%s  %s  [%s]  counter=%s\n' "$code" "$label" "$kind" "${counter:-0}"
  else
    rem=$(seconds_remaining "$period" "$(now)")
    printf '%s  %s  [%s]  %ss left\n' "$code" "$label" "$kind" "$rem"
  fi
}

strip_ansi() { sed -e $'s/\x1b\[[0-9;]*m//g'; }

render_qr() { # $1 = data -> prints QR to stdout (plain blocks)
  if command -v qrencode >/dev/null 2>&1; then
    printf '%s' "$1" | qrencode -t ANSIUTF8 -m 1 2>/dev/null | strip_ansi
  else
    echo "<could not render QR (install qrencode)>"
  fi
}

copy_clipboard() {
  local code="$1"
  if command -v wl-copy >/dev/null 2>&1; then
    printf '%s' "$code" | wl-copy 2>/dev/null && return 0
  fi
  if command -v xclip >/dev/null 2>&1; then
    printf '%s' "$code" | xclip -selection clipboard 2>/dev/null && return 0
  fi
  if command -v xsel >/dev/null 2>&1; then
    printf '%s' "$code" | xsel --clipboard --input 2>/dev/null && return 0
  fi
  echo "note: no clipboard tool found (install wl-copy, xclip, or xsel)" >&2
}

# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

do_code() { # target clip verbose
  local target="$1" clip="$2" verbose="$3" code
  load_store
  select_entry "$target"
  code=$(code_for_index "$INDEX")
  if [ "$verbose" -eq 1 ]; then print_code_verbose "$code" "$INDEX"; else printf '%s\n' "$code"; fi
  [ "$clip" -eq 1 ] && copy_clipboard "$code"
  return 0
}

cmd_add() {
  local arg="" secret="" issuer="" digits=6 period=30 algorithm="SHA1" kind="totp" counter="" qr_flag=0
  while [ $# -gt 0 ]; do
    case "$1" in
      --secret|-s)      secret="${2:-}"; shift 2 ;;
      --secret=*)       secret="${1#*=}"; shift ;;
      --issuer|-i)      issuer="${2:-}"; shift 2 ;;
      --issuer=*)       issuer="${1#*=}"; shift ;;
      --digits)         digits="${2:-}"; shift 2 ;;
      --digits=*)       digits="${1#*=}"; shift ;;
      --period)         period="${2:-}"; shift 2 ;;
      --period=*)       period="${1#*=}"; shift ;;
      --algorithm)      algorithm="${2:-}"; shift 2 ;;
      --algorithm=*)    algorithm="${1#*=}"; shift ;;
      --kind)           kind="${2:-}"; shift 2 ;;
      --kind=*)         kind="${1#*=}"; shift ;;
      --counter)        counter="${2:-}"; shift 2 ;;
      --counter=*)      counter="${1#*=}"; shift ;;
      --qr)             qr_flag=1; shift ;;
      -*)               die "unknown add option: $1" ;;
      *)                [ -z "$arg" ] && arg="$1" || die "unexpected argument: $1"; shift ;;
    esac
  done
  [ -z "$arg" ] && die "add requires a name, an otpauth:// URI, or an otpauth-migration:// URI"
  kind=$(lower "$kind")

  local lines single=0
  case "$arg" in
    otpauth-migration://*) lines=$(parse_migration "$arg") ;;
    otpauth://*)           single=1; lines=$(parse_otpauth "$arg") ;;
    *)                     single=1; lines=$(build_entry "$arg" "$secret" "$issuer" "$digits" "$period" "$algorithm" "$kind" "$counter") ;;
  esac

  load_store
  local id line name issuer lbl first_line=""
  while IFS= read -r line; do
    [ -z "$line" ] && continue
    id=$(next_id)
    line="$id"$'\t'"${line#*$'\t'}"
    STORE_LINES+=("$line")
    [ -z "$first_line" ] && first_line="$line"
    IFS=$'\t' read -r _ name issuer _ _ _ _ _ _ <<< "$line"
    if [ "$issuer" = "-" ]; then lbl="$name"; else lbl="$issuer: $name"; fi
    echo "added $id: $lbl"
  done <<< "$lines"
  save_store

  if [ "$qr_flag" -eq 1 ] && [ "$single" -eq 1 ]; then
    echo
    render_qr "$(encode_otpauth_line "$first_line")"
  fi
  return 0
}

cmd_list() {
  load_store
  if [ "${#STORE_LINES[@]}" -eq 0 ]; then
    echo "no entries yet — add one with 'cliotp add ...'"
    return 0
  fi
  local i kind
  for ((i = 0; i < ${#STORE_LINES[@]}; i++)); do
    IFS=$'\t' read -r _ _ _ _ _ _ _ kind _ <<< "${STORE_LINES[$i]}"
    printf '%3d  %-8s %s\n' "$((i + 1))" "[$kind]" "$(entry_label "$i")"
  done
  return 0
}

cmd_code() { # target [flags]
  local target="" clip=0 verbose=0 a
  for a in "$@"; do
    case "$a" in
      -c|--clip)     clip=1 ;;
      -v|--verbose)  verbose=1 ;;
      -*)            die "unknown code option: $a" ;;
      *)             [ -z "$target" ] && target="$a" || die "unexpected argument: $a" ;;
    esac
  done
  [ -z "$target" ] && die "code requires a target"
  do_code "$target" "$clip" "$verbose"
}

cmd_show() {
  local target="${1:-}"
  [ -z "$target" ] && die "show requires a target"
  load_store
  select_entry "$target"
  local i="$INDEX" code name issuer secret digits period algo kind counter
  code=$(code_for_index "$i")
  load_store  # re-read disk: code_for_index ran in a subshell and may have advanced the HOTP counter
  IFS=$'\t' read -r _ name issuer _ digits period algo kind counter <<< "${STORE_LINES[$i]}"
  echo "name:      $name"
  if [ "$issuer" != "-" ] && [ -n "$issuer" ]; then echo "issuer:    $issuer"; fi
  echo "type:      $kind"
  echo "algorithm: $algo"
  echo "digits:    $digits"
  if [ "$kind" = "hotp" ]; then
    echo "counter:   ${counter:-0}"
  else
    echo "period:    ${period}s"
  fi
  print_code_verbose "$code" "$i"
}

cmd_edit() { # target [--name X] [--issuer X] [--secret X] [--digits N] [--period N] [--algorithm A] [--kind K] [--counter N]
  local target="" name="" issuer="" secret="" digits="" period="" algorithm="" kind="" counter=""
  local a
  while [ $# -gt 0 ]; do
    case "$1" in
      --name)         name="${2:-}"; shift 2 ;;
      --name=*)       name="${1#*=}"; shift ;;
      --issuer)       issuer="${2:-}"; shift 2 ;;
      --issuer=*)     issuer="${1#*=}"; shift ;;
      --secret)       secret="${2:-}"; shift 2 ;;
      --secret=*)     secret="${1#*=}"; shift ;;
      --digits)       digits="${2:-}"; shift 2 ;;
      --digits=*)     digits="${1#*=}"; shift ;;
      --period)       period="${2:-}"; shift 2 ;;
      --period=*)     period="${1#*=}"; shift ;;
      --algorithm)    algorithm="${2:-}"; shift 2 ;;
      --algorithm=*)  algorithm="${1#*=}"; shift ;;
      --kind)         kind="${2:-}"; shift 2 ;;
      --kind=*)       kind="${1#*=}"; shift ;;
      --counter)      counter="${2:-}"; shift 2 ;;
      --counter=*)    counter="${1#*=}"; shift ;;
      -*)             die "unknown edit option: $1" ;;
      *)              [ -z "$target" ] && target="$1" || die "unexpected argument: $1"; shift ;;
    esac
  done
  [ -z "$target" ] && die "edit requires a target"

  load_store
  select_entry "$target"
  local i="$INDEX"
  local id e_name e_issuer e_secret e_digits e_period e_algo e_kind e_counter
  IFS=$'\t' read -r id e_name e_issuer e_secret e_digits e_period e_algo e_kind e_counter <<< "${STORE_LINES[$i]}"

  [ -n "$name" ] && e_name=$(trim "$name")
  [ -n "$issuer" ] && e_issuer=$(trim "$issuer")
  [ -z "$e_issuer" ] && e_issuer="-"
  if [ -n "$secret" ]; then
    e_secret=$(normalize_secret "$secret")
    b32hex "$e_secret" >/dev/null 2>&1 || die "invalid base32 secret"
  fi
  [ -n "$digits" ] && e_digits="$digits"
  [ -n "$period" ] && e_period="$period"
  [ -n "$algorithm" ] && e_algo=$(normalize_algo "$algorithm")
  [ -n "$kind" ] && e_kind=$(lower "$kind")

  case "$e_kind" in totp|hotp|steam) ;; *) die "unknown kind \"$e_kind\"" ;; esac

  if [ "$e_kind" = "steam" ]; then e_digits=5; e_period=30; fi
  if [ "$e_kind" = "hotp" ]; then
    [ -n "$counter" ] && e_counter="$counter"
    if [ -z "$e_counter" ] || [ "$e_counter" = "-" ]; then e_counter=0; fi
    [[ "$e_counter" =~ ^[0-9]+$ ]] || die "counter must be a non-negative integer"
  else
    e_counter="-"
  fi
  if [ "$e_kind" != "steam" ] && [ "$e_digits" != 6 ] && [ "$e_digits" != 8 ]; then
    die "digits must be 6 or 8 (got $e_digits)"
  fi

  STORE_LINES[$i]=$(printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s' \
    "$id" "$e_name" "$e_issuer" "$e_secret" "$e_digits" "$e_period" "$e_algo" "$e_kind" "$e_counter")
  save_store
  if [ "$e_issuer" = "-" ]; then echo "updated $id: $e_name"; else echo "updated $id: $e_issuer: $e_name"; fi
}

cmd_export() {
  load_store
  local i
  for ((i = 0; i < ${#STORE_LINES[@]}; i++)); do
    printf '%s\n' "$(encode_otpauth_line "${STORE_LINES[$i]}")"
  done
}

cmd_completion() { # <bash|fish|zsh>
  local shell="${1:-}"
  case "$shell" in
    bash)
      cat <<'EOF'
_cliotp() {
  local cur="${COMP_WORDS[COMP_CWORD]}"
  local cmds="add list code show rm uri qr export edit completion help"
  local opts="-t --token -c --clip -v --verbose --data-dir -V --version -h --help"
  if [ "$COMP_CWORD" -eq 1 ]; then
    COMPREPLY=( $(compgen -W "$cmds $opts" -- "$cur") )
  else
    COMPREPLY=( $(compgen -W "$opts" -- "$cur") )
  fi
}
complete -F _cliotp cliotp
EOF
      ;;
    fish)
      cat <<'EOF'
complete -c cliotp -f
complete -c cliotp -n __fish_use_subcommand -a add -d 'Add an entry'
complete -c cliotp -n __fish_use_subcommand -a list -d 'List entries'
complete -c cliotp -n __fish_use_subcommand -a code -d 'Print current code'
complete -c cliotp -n __fish_use_subcommand -a show -d 'Show details + code'
complete -c cliotp -n __fish_use_subcommand -a rm -d 'Remove an entry'
complete -c cliotp -n __fish_use_subcommand -a uri -d 'Print otpauth URI'
complete -c cliotp -n __fish_use_subcommand -a qr -d 'Render QR'
complete -c cliotp -n __fish_use_subcommand -a export -d 'Export all URIs'
complete -c cliotp -n __fish_use_subcommand -a edit -d 'Edit an entry'
complete -c cliotp -n __fish_use_subcommand -a completion -d 'Generate completions'
complete -c cliotp -s t -l token -r -d 'Print one code and exit'
complete -c cliotp -s c -l clip -d 'Copy code to clipboard'
complete -c cliotp -s v -l verbose -d 'Verbose output'
complete -c cliotp -l data-dir -r -d 'Override data directory'
EOF
      ;;
    zsh)
      cat <<'EOF'
#compdef cliotp
_arguments '1:command:(add list code show rm uri qr export edit completion help)' \
  '(-t --token)'{-t,--token}'[print one code and exit]:index or name:' \
  '(-c --clip)'{-c,--clip}'[copy to clipboard]' \
  '(-v --verbose)'{-v,--verbose}'[verbose output]' \
  '--data-dir[override data dir]:dir:_files -/'
EOF
      ;;
    *) die "usage: cliotp completion <bash|fish|zsh>" ;;
  esac
}

cmd_rm() {
  local target="" force=0 a
  for a in "$@"; do
    case "$a" in
      -f|--force) force=1 ;;
      -*)         die "unknown rm option: $a" ;;
      *)          [ -z "$target" ] && target="$a" || die "unexpected argument: $a" ;;
    esac
  done
  [ -z "$target" ] && die "rm requires a target"
  load_store
  select_entry "$target"
  local i="$INDEX" label ans
  label=$(entry_label "$i")
  if [ "$force" -ne 1 ]; then
    read -r -p "remove $label? [y/N] " ans || true
    case "$ans" in [yY]|[yY][eE][sS]) ;; *) echo "cancelled"; return 0 ;; esac
  fi
  unset 'STORE_LINES[$i]'
  STORE_LINES=("${STORE_LINES[@]}")
  save_store
  echo "removed $label"
}

cmd_uri() {
  local target="${1:-}"
  [ -z "$target" ] && die "uri requires a target"
  load_store
  select_entry "$target"
  printf '%s\n' "$(encode_otpauth_line "${STORE_LINES[$INDEX]}")"
}

cmd_qr() {
  local target="${1:-}"
  [ -z "$target" ] && die "qr requires a target"
  load_store
  select_entry "$target"
  render_qr "$(encode_otpauth_line "${STORE_LINES[$INDEX]}")"
  echo
  echo "$(entry_label "$INDEX")"
}

usage() {
  cat <<'EOF'
cliotp — terminal one-time password store (TOTP / HOTP / Steam Guard)

Usage:
  cliotp [OPTIONS] [COMMAND]

Commands:
  add   Add a new entry from a secret, an otpauth:// URI, or a Google export
  list  List all stored entries
  code  Print the current code for an entry
  show  Show entry details plus a live code
  edit  Edit an entry's fields (name, issuer, secret, digits, period, …)
  rm    Remove an entry
  uri   Print the otpauth:// URI for an entry (backup/migration)
  export  Export all entries as otpauth:// URIs
  completion  Print shell completion (bash|fish|zsh)
  qr    Render a scannable QR code for an entry
  help  Print this help

Options:
  -t, --token <INDEX|NAME>  Print one code and exit (fast path)
  -c, --clip                Copy the code to the clipboard (wl-copy/xclip/xsel)
  -v, --verbose             Include label and seconds-remaining
      --data-dir <DIR>      Override the storage directory
  -V, --version             Print version
  -h, --help                Print help

Examples:
  cliotp add alice --secret JBSWY3DPEHPK3PXP --issuer GitHub
  cliotp add "otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub"
  cliotp add "otpauth-migration://offline?data=…"   # import a Google Authenticator export
  cliotp list
  cliotp -t 1          # print the 6-digit code for entry 1
  cliotp -t github     # ...or select by name
  cliotp qr 1          # render a QR to scan into your phone

Storage: a flat tab-separated file at <data-dir>/secrets.tsv
  ($CLIOTP_DATA_DIR, else $XDG_CONFIG_HOME/cliotp, else ~/.config/cliotp),
  written with 0600 perms inside a 0700 directory. Secrets are AES-256
  encrypted at rest (key stored alongside in master.key).
EOF
}

# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

main() {
  local token="" clip=0 verbose=0 cmd

  while [ $# -gt 0 ]; do
    case "$1" in
      --data-dir)      DATA_DIR_OVERRIDE="${2:?--data-dir needs a value}"; shift 2 ;;
      --data-dir=*)    DATA_DIR_OVERRIDE="${1#*=}"; shift ;;
      -t|--token)      token="${2:?--token needs a value}"; shift 2 ;;
      -c|--clip)       clip=1; shift ;;
      -v|--verbose)    verbose=1; shift ;;
      -V|--version)    echo "cliotp $VERSION"; return 0 ;;
      -h|--help)       usage; return 0 ;;
      --)              shift; break ;;
      -*)              die "unknown option: $1" ;;
      *)               break ;;
    esac
  done

  lock_store

  if [ -n "$token" ]; then
    [ $# -gt 0 ] && die "unexpected argument after -t: $*"
    do_code "$token" "$clip" "$verbose"
    return 0
  fi

  cmd="${1:-}"
  [ $# -gt 0 ] && shift || true
  case "$cmd" in
    ""|help|-h|--help) usage ;;
    add)         cmd_add "$@" ;;
    list|ls)     cmd_list ;;
    code|token|get) cmd_code "$@" ;;
    show)        cmd_show "$@" ;;
    edit)        cmd_edit "$@" ;;
    export)      cmd_export ;;
    completion)  cmd_completion "$@" ;;
    rm|remove|delete) cmd_rm "$@" ;;
    uri)         cmd_uri "$@" ;;
    qr)          cmd_qr "$@" ;;
    *)           die "unknown command: $cmd (try --help)" ;;
  esac
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
  main "$@"
fi
