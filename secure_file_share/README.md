# Secure File Sharing and Digital Authentication System

**BS Computer Science – 7th Semester**  
**Course:** Information Security & Cryptography  
**Total Marks:** 30  
**Platform:** Python 3 + CustomTkinter GUI

---

## Project Overview

This is a complete academic prototype that demonstrates:

| Task | Feature | Marks |
|------|---------|-------|
| 1 | Menu-driven / High-level GUI + Classical Ciphers (Caesar & Vigenère) | 3 |
| 2 | File Encryption – AES-256-GCM & ChaCha20-Poly1305 (authenticated) | 5 |
| 3 | SHA-256 Integrity Verification | 3 |
| 4 | RSA Key Generation + RSA-OAEP Key Wrapping + Key Distribution discussion | 5 |
| 5 | ECC (P-256) + ECDH Key Agreement + HKDF | 3 |
| 6 | Digital Signatures (RSA-PSS / Ed25519) + Self-signed Certificate | 4 |
| 7 | Local Blockchain-style Audit Chain | 3 |
| 8 | Cryptographic Math (GCD, Mod Inverse, Mod Exp) + Security Tests | 4 |

---

## Requirements

- Python 3.9+
- Packages (install with pip):

```bash
pip install customtkinter cryptography pillow
```

On Linux you may also need:

```bash
sudo apt install python3-tk
```

---

## How to Run

```bash
cd secure_file_share
python main.py
```

A modern dark-themed GUI will open with 9 tabs corresponding to every project requirement plus a full end-to-end workflow.

---

## Suggested Demonstration Flow (Viva)

1. **Classical Ciphers tab** – Encrypt/decrypt a short message with Caesar and Vigenère.
2. **File Encryption tab** – Select `sample_files/sample.txt`, generate key, encrypt with AES-GCM, then decrypt.  
   Run the two security tests (wrong key + tampered ciphertext).
3. **Integrity tab** – Compare original vs decrypted file hashes.
4. **RSA / Key Dist. tab** – Generate RSA-2048 keys, wrap the symmetric key with RSA-OAEP, unwrap it.
5. **ECC / ECDH tab** – Generate keys, perform ECDH + HKDF, obtain a shared AES key.
6. **Signatures & Cert tab** – Generate Ed25519 keys, create certificate, sign the file, verify signature & certificate.  
   Run the tamper test.
7. **Blockchain Audit tab** – Add an event, show the chain, validate it, then deliberately tamper a block and re-validate.
8. **Math & Tests tab** – Show the mathematical demonstrations.
9. **Full Workflow tab** – Click “Run Full Demo Workflow” to execute the complete sender→receiver scenario in one go.

---

## Project Structure

```
secure_file_share/
├── main.py                 # High-level CustomTkinter GUI (all tabs)
├── crypto_core.py          # AES-GCM, ChaCha20, RSA, ECC, Ed25519, certificates, math
├── classical_ciphers.py    # Caesar & Vigenère (educational only)
├── blockchain_audit.py     # Simple hash-linked audit chain
├── sample_files/
│   └── sample.txt          # Ready-to-use test file
├── keys/                   # Generated keys & certificate stored here
└── README.md
```

---

## Security Notes (as required by the assignment)

- Real cryptographic operations use the well-maintained `cryptography` library.
- Classical ciphers are **only** for education and never used to protect real files.
- Authenticated encryption (AES-GCM / ChaCha20-Poly1305) is used; nonces are randomly generated and never reused with the same key.
- Private keys are never hard-coded.
- This is an **academic prototype**, not a production file-sharing service.

---

## Authors

Group members can add their names, roll numbers and individual contributions here before submission.

---

**Good luck with the evaluation and viva!**
