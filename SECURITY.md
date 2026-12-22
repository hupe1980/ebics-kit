# Security policy

ebics-kit handles bank keys and payment files, and it decodes what a bank server sends
before anything about it is verified. Treat any of these as a security bug:

- a panic, a hang or unbounded memory on any input from the network or a keyring file;
- a bank response used although its signature, digest or bank key digest does not check
  out, or a field read from outside the signed elements;
- private key material or a passphrase reaching a log, an error message, `Debug` output
  or a serialised state;
- bank keys accepted without the hash check;
- an upload, key change or suspension reported as refused although the bank may hold it;
- an order the bank holds shown as rejected, cancelled or safe to send again;
- an entry name from an archive used as a path;
- a key change that leaves the keyring without the keys the bank holds.

## Reporting

Please report vulnerabilities privately through
[GitHub security advisories](https://github.com/hupe1980/ebics-kit/security/advisories/new)
rather than a public issue. Include the input bytes (hex or base64) if you can, but
never real keys, keyrings or payment files.

## What the crate relies on

- The certificate hashes you confirm come from the bank on a second channel (its
  letter or portal), never from the same connection.
- The passphrase of the keyring file is at least 12 characters and kept out of source
  code. The file is only as safe as the passphrase.
- The system clock is right: requests carry a timestamp the bank checks.

## Supported versions

Until 1.0, only the latest release receives fixes.
