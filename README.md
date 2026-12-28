# NIST Curve Checker

Checks which NIST curve the public keys in a host's TLS certificate chain use, and flags P-256. Written for the Chrome P-256 CA distrust taking effect on 15 March 2027. Usable as a CI or monitoring check.

## Usage

```bash
./check.sh hostname [port]     # port defaults to 443
```
## Output

One line per certificate the host sends, then a verdict:

```
leaf   P-384
CA[1]  P-256      P-256 CA key - Chrome 164+ blocks this from 2027-03-15
VULNERABLE: google.com - P-256 key in presented chain
```

`leaf` is the server's own certificate; `CA[1]`, `CA[2]` are the intermediates
it sent. A P-256 key anywhere in that list is reported as `VULNERABLE`:

- **P-256 CA key** — hard failure. Chrome 164+ refuses the chain from
  00:00 UTC on 15 March 2027, with no grandfathering: a certificate that is
  still within its validity period stops working that day. Edge, Apple and
  Firefox have aligned on the same date. Microsoft's Windows root store blocks
  P-256 *root* certificates earlier, on 23 February 2027.
- **P-256 leaf key** — reported as vulnerable by policy. Chrome does not block
  on the leaf key; Google only "strongly encourages" operators to move server
  keys off P-256. This script treats the recommendation as a failure so that
  one run catches both.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | No P-256 key in the presented chain |
| 1 | P-256 key found (leaf or CA) |
| 2 | Could not check: no TLS response, no certificate, or a certificate that would not parse |

Code 2 exists so that a connection failure, a timeout, or a parse problem can never be mistaken for a clean result.

## How it works

The script pulls the whole chain with `openssl s_client -showcerts`, splits the PEM blocks apart, and runs `openssl x509 -noout -text` on each one to read the key's OID:

```bash
openssl s_client -connect "$host:$port" -servername "$host" -showcerts </dev/null
```

The curve is taken from the `ASN1 OID:` line (`prime256v1` = P-256, `secp384r1` = P-384, `secp521r1` = P-521), which OpenSSL 1.1.1 and 3.x both print. The `NIST CURVE:` line is not used: it only exists in OpenSSL 3.0 and later, so on older installs it never matches and every host looks clean.

Non-EC keys are reported by algorithm and size (`RSA-2048`, `RSA-3072`) and pass, since they cannot be on a NIST curve.

## Root certificates 
It is harder for us to check root certificates because servers do not send it and it is dependent on each user's browser configuration. A P-384 intermediate under a P-256 root will still break in March. Confirming the root means resolving the last certificate's issuer against a root store, which this script does not do yet.
