# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- Dropped Python 3.9 (end-of-life; current GitHub `ubuntu-latest` runners
  no longer provide it). `requires-python` is now `>=3.10` and the CI matrix
  covers 3.10-3.13.

## [2.0.0] - 2026-10-23

Hybrid encryption redesign: messages are now encrypted and authenticity-protected
instead of being hidden in plaintext.

### Added

- Hybrid payload format (v2): a fresh AES-256-GCM key per message, wrapped with
  RSA-OAEP (SHA-256) to the recipient's public key. Message length is bounded
  only by the cover image size, and tampering fails decryption instead of
  returning garbage.
- Real LSB steganography: bits are spread evenly across the whole image
  (max +/-1 per colour channel), alpha channel and ICC profile are preserved,
  and the payload carries a header with a version field and the GCM AAD.
- `stegacrypt keygen` command: password-protected private keys stored with
  `0600` permissions; keys weaker than RSA-2048 are rejected.
- `stegacrypt capacity` command: prints how much data fits in a given image
  (optionally for a specific recipient key).
- `stegacrypt encrypt` / `decrypt` commands accepting the message from
  `-m`, a file (`-f`), stdin, or an interactive prompt; installable console
  entry point (`stegacrypt`, `python -m stegacrypt`) and a library API
  (`stegacrypt.core.hide` / `reveal`).
- Packaged build (`pyproject.toml`, setuptools, `src/` layout), Python 3.9+
  support, pytest suite (crypto, keys, stego placement, CLI) and ruff linting
  in CI across Python 3.9-3.13.

### Changed

- Safe defaults: nothing is overwritten without `--force`, and JPEG output is
  refused because lossy recompression would destroy the payload. Output is
  always PNG; any Pillow-readable format (PNG, JPEG, BMP, WebP, first GIF
  frame) is accepted as input.
- The standalone `encrypt.py`, `decrypt.py` and `key_manager.py` scripts from
  1.x are replaced by the `stegacrypt` subcommands above.

### Removed

- The 1.x data placement (unencrypted bits in the red channel of the first
  rows of the image).

### Compatibility

- **Breaking:** images produced by 1.x cannot be read by 2.0. Use the `v1.0`
  tag for the old format.
- PEM key files remain compatible: `*_private.key` and `*_public.key` created
  with 1.x work unchanged with 2.0.

## [1.0.0] - 2026-05-08 (git tag v1.0)

### Added

- Initial steganography tools: `key_manager.py`, `encrypt.py`, `decrypt.py`
  hiding data in the red channel of the first image rows without payload
  encryption or integrity checking.
- Project scaffolding (LICENSE, `.gitignore`, README), first published as
  separate scripts rather than an installable package.
