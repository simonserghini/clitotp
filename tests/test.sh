#!/usr/bin/env bash
# cliotp test suite. Self-contained: no external test fixtures or Python.
# Run from the repo root:  bash tests/test.sh
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$HERE/../cliotp.sh"

pass=0; fail=0
check() { # name expected actual
  if [ "$2" = "$3" ]; then
    echo "ok   $1"; pass=$((pass + 1))
  else
    echo "FAIL $1"; echo "     expected: $2"; echo "     actual:   $3"; fail=$((fail + 1))
  fi
}

# --- RFC 4226 HOTP vectors (secret = ASCII "12345678901234567890") ---
S="GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
i=0
for w in 755224 287082 359152 969429 338314 254676 287922 162583 399871 520489; do
  check "HOTP SHA1 c=$i" "$w" "$(hotp_code "$S" "$i" 6 sha1)"; i=$((i + 1))
done

# --- RFC 6238 TOTP SHA1 vectors (8 digits, period 30) ---
check "TOTP SHA1 t=59"          "94287082" "$(totp_code "$S" 59 30 8 sha1)"
check "TOTP SHA1 t=1111111109"  "07081804" "$(totp_code "$S" 1111111109 30 8 sha1)"
check "TOTP SHA1 t=1111111111"  "14050471" "$(totp_code "$S" 1111111111 30 8 sha1)"
check "TOTP SHA1 t=1234567890"  "89005924" "$(totp_code "$S" 1234567890 30 8 sha1)"
check "TOTP SHA1 t=2000000000"  "69279037" "$(totp_code "$S" 2000000000 30 8 sha1)"
check "TOTP SHA1 t=20000000000" "65353130" "$(totp_code "$S" 20000000000 30 8 sha1)"

# --- RFC 6238 SHA256/SHA512 (erratum 2866 secrets) ---
S256="GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA"
S512="GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA"
check "TOTP SHA256 t=59" "46119246" "$(totp_code "$S256" 59 30 8 sha256)"
check "TOTP SHA512 t=59" "90693936" "$(totp_code "$S512" 59 30 8 sha512)"

# --- Migration import (known Google sample vector) ---
MIG="otpauth-migration://offline?data=CjwKDEhlbGxvId6tvu%2B%2BchIRQWRhbSBzY2hvb2wgdGUucCAgASgBMAJCE2E2M2Q3NTE3ODY2MzYzNTU0MjYQAhgBIAA%3D"
line=$(parse_migration "$MIG")
IFS=$'\t' read -r _id m_name m_issuer m_secret m_digits m_period m_algo m_kind m_counter <<< "$line"
check "mig name (trimmed)" "Adam school te.p" "$m_name"
check "mig secret (raw->base32)" "JBSWY3DPEHPK3PXPXZZA" "$m_secret"
check "mig algorithm" "SHA1" "$m_algo"
check "mig digits" "6" "$m_digits"
check "mig kind" "totp" "$m_kind"

# --- otpauth:// parse + roundtrip ---
line2=$(parse_otpauth "otpauth://totp/GitHub:alice%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&algorithm=SHA1&digits=6&period=30")
check "uri roundtrip" "otpauth://totp/GitHub:alice%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&algorithm=SHA1&digits=6&period=30" "$(encode_otpauth_line "$line2")"

# --- Store lifecycle + at-rest encryption (temp data dir) ---
DATA_DIR_OVERRIDE=$(mktemp -d)
cmd_add alice --secret JBSWY3DPEHPK3PXP --issuer GitHub >/dev/null
sf="$(store_file)"
check "encrypted header" "cliotp-encrypted-v1" "$(head -n1 "$sf")"
if grep -q JBSWY3DPEHPK3PXP "$sf"; then
  check "secret encrypted at rest" "encrypted" "plaintext"
else
  check "secret encrypted at rest" "encrypted" "encrypted"
fi
check "master key exists" "yes" "$([ -f "$(key_file)" ] && echo yes || echo no)"

load_store
check "reload roundtrip count" "1" "${#STORE_LINES[@]}"
check "export" "otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&algorithm=SHA1&digits=6&period=30" "$(cmd_export)"

cmd_edit 1 --name alice2 >/dev/null
load_store
IFS=$'\t' read -r _ n2 _ _ _ _ _ _ _ <<< "${STORE_LINES[0]}"
check "edit name" "alice2" "$n2"

rm -rf "$DATA_DIR_OVERRIDE"

echo
echo "pass=$pass fail=$fail"
[ "$fail" -eq 0 ]
