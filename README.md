# tidal-connect-cert-tool

Extracts the TLS cert and private key from TIDAL's desktop Connect binary so a custom receiver can accept connections from the official mobile app.

The repo contains no keys or certs. The script reads them from the TIDAL desktop app on your machine.

## Requirements

- Python 3.8+
- `pip install -r requirements.txt`

## Usage

```bash
python extract_tidal_bundle.py
```

This downloads the current TIDAL Windows release into a temp dir, extracts `tidal_connect_application.exe`, decodes and decrypts the embedded credentials, then asks where to save them. The script deletes the temp dir on exit.

Output files:

- `cert.pem`: leaf cert (`O=Tidal, OU=Desktop`, issued by `TIDAL TS CA`)
- `key.pem`: matching RSA-2048 private key

Use a local binary and skip the picker:

```bash
python extract_tidal_bundle.py --exe "C:\path\to\tidal_connect_application.exe" --out .\out
```

## How it works

1. Scans the PE for the static-init functions that deobfuscate the embedded string blobs.
2. Emulates those functions with Unicorn and hooks the string assignments to collect the S/MIME bundle plus the recipient key and cert chunks.
3. Decrypts the CMS bundle with `asn1crypto` and `cryptography` (RSA PKCS#1 v1.5, AES-256-CBC).
4. Verifies the key matches the cert, then writes both files.

# AI Disclosure

Put together in about 15 minutes using DeepSeek v4.1 Flash. Tested against TIDAL 2.48.0.

## Notes

- TIDAL desktop installs share the cert and key. They match the release you extract from. The cert expires on 2031-05-16.
- Not affiliated with TIDAL. MIT license. No warranty.
