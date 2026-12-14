# Project Report  
## Secure File Sharing and Digital Authentication System

**Course:** Information Security & Cryptography  
**Semester:** BS Computer Science – 7th  
**Marks:** 30  
**Type:** Group / Practical Prototype  

---

### 1. Problem Statement

An organization needs a secure system that allows registered users to exchange files while guaranteeing:

- Confidentiality of the file content
- Integrity (detection of unauthorized modification)
- Authentication of the sender
- A tamper-evident record of sharing activities

This project delivers a Python-based prototype that demonstrates all required cryptographic services.

### 2. Objectives Achieved

- File encryption/decryption using authenticated ciphers (AES-GCM & ChaCha20-Poly1305)
- Integrity verification via SHA-256
- Sender authentication via digital signatures (Ed25519 / RSA-PSS)
- Secure key generation and distribution (RSA-OAEP wrapping + ECDH)
- Public-key certificates binding identity to public keys
- Local blockchain-style audit trail that detects tampering

### 3. System Workflow

1. Sender selects a file and obtains a fresh symmetric key (generated or derived via ECDH).
2. File is encrypted with AES-256-GCM or ChaCha20-Poly1305 (random nonce, authentication tag).
3. Symmetric key is protected for the receiver using RSA-OAEP **or** established via ECDH + HKDF.
4. Sender signs the file (or its hash) with a private key and provides a certificate.
5. Receiver verifies the certificate and the digital signature.
6. Receiver decrypts the file and recomputes the SHA-256 hash to confirm integrity.
7. The system records the event (sender, receiver, filename, hash) as a new block in a local hash-linked chain and validates the chain.

### 4. Algorithms & Libraries Used

| Purpose                    | Algorithm / Primitive              | Library              |
|---------------------------|------------------------------------|----------------------|
| Authenticated encryption  | AES-256-GCM, ChaCha20-Poly1305    | cryptography         |
| Hashing                   | SHA-256                            | hashlib / cryptography |
| Asymmetric encryption     | RSA-OAEP (2048-bit)                | cryptography         |
| Key agreement             | ECDH (NIST P-256) + HKDF-SHA256    | cryptography         |
| Digital signature         | Ed25519, RSA-PSS                   | cryptography         |
| Certificates              | X.509 self-signed                  | cryptography         |
| Classical (educational)   | Caesar, Vigenère                   | Pure Python          |
| Audit trail               | Simple hash chain (SHA-256)        | Pure Python          |
| GUI                       | Modern dark theme                  | CustomTkinter        |

### 5. Security Tests Implemented

- Decryption with an incorrect key → authentication failure
- Tampered ciphertext → authentication tag rejection
- Modified file after signing → signature verification failure
- Altered block in the audit chain → chain validation failure

### 6. Results

All modules execute correctly. The “Full Workflow” tab successfully runs the complete sender-to-receiver scenario, producing:

- Encrypted file with authentication
- Valid digital signature
- Valid certificate
- Matching SHA-256 hashes
- Valid blockchain audit record

Screenshots of each tab and the security tests should be captured during the live demonstration and attached to the final submission.

### 7. Conclusion

The prototype fully satisfies the functional requirements of the semester project. It uses only established cryptographic libraries, never hard-codes keys, employs authenticated encryption, and provides clear educational demonstrations of classical ciphers and the underlying mathematics.

---

**Note to students:** Add group member names, roll numbers, individual contributions, and actual screenshots before final submission.
