#!/usr/bin/env bash
# Flag any P-256 key in a host's certificate chain (leaf or CA) as VULNERABLE.
# Exit: 0 = no P-256, 1 = P-256 present, 2 = could not check.
set -uo pipefail

host=${1:?Usage: $0 hostname [port]}
port=${2:-443}

tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT

bundle=$(timeout 10 openssl s_client -connect "$host:$port" -servername "$host" \
           -showcerts </dev/null 2>/dev/null)
[[ -n $bundle ]] || { echo "ERROR: $host - no TLS response" >&2; exit 2; }

# Write only the lines between BEGIN and END into numbered files.
# `inb` guards the print rule: without it, blank lines between certs are
# written to the file that was just closed, truncating it.
awk -v d="$tmp" '
  /-----BEGIN CERTIFICATE-----/ { n++; f = sprintf("%s/c%02d.pem", d, n); inb = 1 }
  inb                           { print > f }
  /-----END CERTIFICATE-----/   { close(f); inb = 0 }
' <<<"$bundle"

shopt -s nullglob
certs=("$tmp"/c*.pem)
((${#certs[@]})) || { echo "ERROR: $host - no certificate returned" >&2; exit 2; }

keyinfo() {
  local txt oid algo bits
  txt=$(openssl x509 -in "$1" -noout -text 2>/dev/null)
  [[ -n $txt ]] || { echo PARSE-ERROR; return; }

  # ASN1 OID is emitted by OpenSSL 1.1.1 and 3.x alike; "NIST CURVE:" is 3.0+ only.
  oid=$(sed -nE 's/.*ASN1 OID: ([^ ]+).*/\1/p' <<<"$txt" | head -n1)
  case ${oid:-} in
    prime256v1|secp256r1) echo P-256;     return ;;
    secp384r1)            echo P-384;     return ;;
    secp521r1)            echo P-521;     return ;;
    secp256k1)            echo secp256k1; return ;;
    '')                   : ;;
    *)                    echo "$oid";    return ;;
  esac

  algo=$(sed -nE 's/.*Public Key Algorithm: ([^ ]+).*/\1/p' <<<"$txt" | head -n1)
  case ${algo:-} in
    rsaEncryption)
      bits=$(sed -nE 's/.*Public-Key: \(([0-9]+) bit\).*/\1/p' <<<"$txt" | head -n1)
      echo "RSA-${bits:-?}" ;;
    id-ecPublicKey) echo EC-unknown-curve ;;
    '')             echo PARSE-ERROR ;;
    *)              echo "$algo" ;;
  esac
}

verdict=0
i=0
for f in "${certs[@]}"; do
  i=$((i+1))
  [[ $i -eq 1 ]] && role=leaf || role="CA[$((i-1))]"
  k=$(keyinfo "$f")
  case $k in
    PARSE-ERROR)
      echo "ERROR: $host - could not parse certificate $i" >&2; exit 2 ;;
    P-256)
      if [[ $role == leaf ]]; then
        printf '%-6s %-10s P-256 leaf - Google discourages it; move to P-384/RSA-3072\n' "$role" "$k"
      else
        printf '%-6s %-10s P-256 CA key - Chrome 164+ blocks this from 2027-03-15\n' "$role" "$k"
      fi
      verdict=1 ;;
    EC-unknown-curve)
      printf '%-6s %-10s unrecognised curve - treat as suspect\n' "$role" "$k"
      verdict=1 ;;
    *)
      printf '%-6s %-10s\n' "$role" "$k" ;;
  esac
done

((${#certs[@]} == 1)) &&
  echo "WARN: $host sent only a leaf; no intermediates on the wire" >&2

if ((verdict)); then
  echo "VULNERABLE: $host - P-256 key in presented chain"
  exit 1
fi
echo "OK: $host - no P-256 key in presented chain"
