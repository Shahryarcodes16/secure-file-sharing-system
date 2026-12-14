# VaultShare — Secure File Sharing & Cryptography Workbench

An end-to-end encrypted file sharing web application and cryptography workbench built with React, Vite, and the browser's native **Web Crypto API** (`window.crypto.subtle`), alongside the original Python CustomTkinter desktop prototype in `secure_file_share/`.

## Features

- **Secure File Sharing (Zero-Knowledge)**:
  - Encrypt any file locally in the browser using **AES-256-GCM** before sharing.
  - Three key protection modes: **Passphrase (PBKDF2-SHA256, 210k iterations)**, **Recipient RSA-OAEP Public Key**, or **Out-of-Band 256-bit Key**.
  - Optional **ECDSA P-256 Digital Signature**, package expiration, and **SHA-256** integrity verification.
  - Exports `.vaultshare` encrypted bundles and generates **zero-knowledge `#sfs=` share links + QR codes** for files up to 110 KB (payload stays in the URL fragment, never sent to a server).
- **Authenticated File Encryption Lab**: AES-256-GCM with Associated Data (AAD), wrong-key rejection test, and 1-byte ciphertext tamper detection.
- **Integrity & Hash Inspector**: SHA-256 / SHA-512 file hashing, two-file comparison, and interactive Avalanche Effect bit-difference visualizer.
- **Key Vault & Key Exchange**: RSA-2048 OAEP key wrapping/unwrapping and ECDH (P-256) + HKDF shared secret derivation.
- **Digital Signatures & Identity Certificate**: ECDSA P-256 file signing, tamper testing, and verifiable self-signed identity certificates.
- **Blockchain Audit Ledger**: SHA-256 hash-linked audit log persisted in `localStorage` with chain validation, JSON export, and tamper simulation.
- **End-to-End Pipeline & Classical/Math Lab**: One-click Alice → Bob workflow simulation, educational Caesar/Vigenère ciphers, and BigInt modular arithmetic (`GCD`, `Mod Inverse`, `Mod Exp`).

## Run Web App Locally

```bash
npm install
npm run dev
```

Build for production (used by Vercel):

```bash
npm run build
```

## Run Original Python Desktop Prototype

```bash
cd secure_file_share
pip install -r requirements.txt
python main.py
```
