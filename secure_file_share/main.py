#!/usr/bin/env python3
"""
Secure File Sharing and Digital Authentication System
BS Computer Science – 7th Semester | Information Security & Cryptography
High-level GUI Prototype using CustomTkinter
"""

import os
import sys
import json
import base64
import tempfile
from pathlib import Path
from datetime import datetime
from typing import Optional

import customtkinter as ctk
from tkinter import filedialog, messagebox
from PIL import Image

# Local modules
from classical_ciphers import caesar_encrypt, caesar_decrypt, vigenere_encrypt, vigenere_decrypt
from crypto_core import (
    generate_rsa_keypair, generate_ecc_keypair, generate_ed25519_keypair,
    serialize_private_key, serialize_public_key, load_private_key, load_public_key,
    generate_aes_key, generate_chacha_key,
    encrypt_file_aes_gcm, decrypt_file_aes_gcm,
    encrypt_file_chacha20, decrypt_file_chacha20,
    sha256_file, sha256_bytes,
    rsa_oaep_encrypt, rsa_oaep_decrypt,
    ecdh_shared_secret, derive_key_from_shared_secret,
    sign_data_rsa, verify_signature_rsa,
    sign_data_ed25519, verify_signature_ed25519,
    create_self_signed_cert, load_certificate, verify_certificate_basic,
    demonstrate_math, mod_inverse, gcd, mod_exp
)
from blockchain_audit import audit_chain

# ------------------------------------------------------------
# Appearance
# ------------------------------------------------------------
ctk.set_appearance_mode("Dark")
ctk.set_default_color_theme("blue")

APP_TITLE = "Secure File Sharing & Digital Authentication System"
APP_VERSION = "1.0 – Academic Prototype"
BASE_DIR = Path(__file__).parent
KEYS_DIR = BASE_DIR / "keys"
SAMPLE_DIR = BASE_DIR / "sample_files"
KEYS_DIR.mkdir(exist_ok=True)


class SecureFileShareApp(ctk.CTk):
    def __init__(self):
        super().__init__()

        self.title(f"{APP_TITLE}  |  {APP_VERSION}")
        self.geometry("1280x820")
        self.minsize(1100, 700)

        # State
        self.current_file: Optional[str] = None
        self.aes_key: Optional[bytes] = None
        self.chacha_key: Optional[bytes] = None
        self.rsa_priv = None
        self.rsa_pub = None
        self.ecc_priv = None
        self.ecc_pub = None
        self.ed_priv = None
        self.ed_pub = None
        self.peer_ecc_pub = None
        self.certificate_pem: Optional[bytes] = None
        self.last_enc_data: Optional[dict] = None
        self.last_signature: Optional[bytes] = None
        self.last_file_hash: Optional[str] = None
        self.sender_name = "Alice"
        self.receiver_name = "Bob"

        self._build_ui()
        self._load_or_generate_keys()

    # ------------------------------------------------------------------
    # UI Construction
    # ------------------------------------------------------------------
    def _build_ui(self):
        # Header
        header = ctk.CTkFrame(self, height=70, corner_radius=0)
        header.pack(fill="x", padx=0, pady=0)
        header.pack_propagate(False)

        title_lbl = ctk.CTkLabel(
            header, text=APP_TITLE,
            font=ctk.CTkFont(size=22, weight="bold")
        )
        title_lbl.pack(side="left", padx=20, pady=15)

        version_lbl = ctk.CTkLabel(header, text=APP_VERSION, font=ctk.CTkFont(size=12))
        version_lbl.pack(side="right", padx=20)

        # Main tabview
        self.tabview = ctk.CTkTabview(self, corner_radius=10)
        self.tabview.pack(fill="both", expand=True, padx=15, pady=10)

        # Create tabs
        self.tab_classical = self.tabview.add("1. Classical Ciphers")
        self.tab_encrypt = self.tabview.add("2. File Encryption")
        self.tab_hash = self.tabview.add("3. Integrity (Hash)")
        self.tab_pki = self.tabview.add("4. RSA / Key Dist.")
        self.tab_ecc = self.tabview.add("5. ECC / ECDH")
        self.tab_sign = self.tabview.add("6. Signatures & Cert")
        self.tab_chain = self.tabview.add("7. Blockchain Audit")
        self.tab_math = self.tabview.add("8. Math & Tests")
        self.tab_workflow = self.tabview.add("Full Workflow")

        self._build_classical_tab()
        self._build_encrypt_tab()
        self._build_hash_tab()
        self._build_pki_tab()
        self._build_ecc_tab()
        self._build_sign_tab()
        self._build_chain_tab()
        self._build_math_tab()
        self._build_workflow_tab()

        # Status bar
        self.status_var = ctk.StringVar(value="Ready. Generate or load keys to begin.")
        status_bar = ctk.CTkLabel(self, textvariable=self.status_var, anchor="w",
                                  font=ctk.CTkFont(size=12))
        status_bar.pack(fill="x", padx=15, pady=(0, 8))

    def _set_status(self, msg: str):
        self.status_var.set(msg)
        self.update_idletasks()

    # ------------------------------------------------------------------
    # Tab 1 – Classical Ciphers
    # ------------------------------------------------------------------
    def _build_classical_tab(self):
        frame = self.tab_classical

        left = ctk.CTkFrame(frame)
        left.pack(side="left", fill="both", expand=True, padx=10, pady=10)

        ctk.CTkLabel(left, text="Classical Cipher Demonstration (Educational)",
                     font=ctk.CTkFont(size=16, weight="bold")).pack(pady=(10, 15))

        ctk.CTkLabel(left, text="Plaintext:").pack(anchor="w", padx=10)
        self.classical_input = ctk.CTkTextbox(left, height=100)
        self.classical_input.pack(fill="x", padx=10, pady=5)
        self.classical_input.insert("1.0", "Hello World! This is a secret message for the cryptography project.")

        opts = ctk.CTkFrame(left)
        opts.pack(fill="x", padx=10, pady=10)

        ctk.CTkLabel(opts, text="Cipher:").grid(row=0, column=0, padx=5)
        self.cipher_choice = ctk.CTkOptionMenu(opts, values=["Caesar", "Vigenère"])
        self.cipher_choice.grid(row=0, column=1, padx=5)

        ctk.CTkLabel(opts, text="Shift / Key:").grid(row=0, column=2, padx=5)
        self.classical_key = ctk.CTkEntry(opts, width=120)
        self.classical_key.grid(row=0, column=3, padx=5)
        self.classical_key.insert(0, "3")

        btn_frame = ctk.CTkFrame(left)
        btn_frame.pack(pady=10)
        ctk.CTkButton(btn_frame, text="Encrypt", command=self._classical_encrypt, width=120).pack(side="left", padx=8)
        ctk.CTkButton(btn_frame, text="Decrypt", command=self._classical_decrypt, width=120).pack(side="left", padx=8)

        ctk.CTkLabel(left, text="Result:").pack(anchor="w", padx=10, pady=(15, 0))
        self.classical_output = ctk.CTkTextbox(left, height=120)
        self.classical_output.pack(fill="both", expand=True, padx=10, pady=5)

        # Info panel
        right = ctk.CTkFrame(frame, width=320)
        right.pack(side="right", fill="y", padx=10, pady=10)
        right.pack_propagate(False)

        info = (
            "Educational Note:\n\n"
            "Classical ciphers (Caesar, Vigenère) are historically important "
            "but cryptographically weak against modern attacks.\n\n"
            "They are included only for teaching substitution / polyalphabetic "
            "concepts. Never use them to protect real files.\n\n"
            "Modern systems use AES-GCM, ChaCha20-Poly1305, RSA-OAEP, ECDH, etc."
        )
        ctk.CTkLabel(right, text=info, wraplength=280, justify="left",
                     font=ctk.CTkFont(size=13)).pack(padx=15, pady=20)

    def _classical_encrypt(self):
        text = self.classical_input.get("1.0", "end").strip()
        key = self.classical_key.get().strip()
        choice = self.cipher_choice.get()
        try:
            if choice == "Caesar":
                shift = int(key)
                result = caesar_encrypt(text, shift)
            else:
                result = vigenere_encrypt(text, key)
            self.classical_output.delete("1.0", "end")
            self.classical_output.insert("1.0", result)
            self._set_status(f"{choice} encryption successful.")
        except Exception as e:
            messagebox.showerror("Error", str(e))

    def _classical_decrypt(self):
        text = self.classical_input.get("1.0", "end").strip()
        key = self.classical_key.get().strip()
        choice = self.cipher_choice.get()
        try:
            if choice == "Caesar":
                shift = int(key)
                result = caesar_decrypt(text, shift)
            else:
                result = vigenere_decrypt(text, key)
            self.classical_output.delete("1.0", "end")
            self.classical_output.insert("1.0", result)
            self._set_status(f"{choice} decryption successful.")
        except Exception as e:
            messagebox.showerror("Error", str(e))

    # ------------------------------------------------------------------
    # Tab 2 – File Encryption
    # ------------------------------------------------------------------
    def _build_encrypt_tab(self):
        frame = self.tab_encrypt

        top = ctk.CTkFrame(frame)
        top.pack(fill="x", padx=10, pady=10)

        ctk.CTkLabel(top, text="Authenticated File Encryption (AES-GCM / ChaCha20-Poly1305)",
                     font=ctk.CTkFont(size=16, weight="bold")).pack(side="left", padx=10)

        mid = ctk.CTkFrame(frame)
        mid.pack(fill="x", padx=10, pady=5)

        ctk.CTkButton(mid, text="Select File", command=self._select_file, width=140).pack(side="left", padx=8)
        self.file_label = ctk.CTkLabel(mid, text="No file selected", anchor="w")
        self.file_label.pack(side="left", padx=10, fill="x", expand=True)

        opts = ctk.CTkFrame(frame)
        opts.pack(fill="x", padx=10, pady=10)

        ctk.CTkLabel(opts, text="Algorithm:").pack(side="left", padx=5)
        self.enc_algo = ctk.CTkOptionMenu(opts, values=["AES-256-GCM", "ChaCha20-Poly1305"])
        self.enc_algo.pack(side="left", padx=5)

        ctk.CTkButton(opts, text="Generate Fresh Key", command=self._gen_sym_key, width=150).pack(side="left", padx=15)
        ctk.CTkButton(opts, text="Encrypt File", command=self._encrypt_file, width=130,
                      fg_color="#1f6aa5").pack(side="left", padx=8)
        ctk.CTkButton(opts, text="Decrypt File", command=self._decrypt_file, width=130,
                      fg_color="#2d8a4e").pack(side="left", padx=8)

        # Output area
        self.enc_output = ctk.CTkTextbox(frame, height=380)
        self.enc_output.pack(fill="both", expand=True, padx=10, pady=10)

        # Wrong key test button
        test_frame = ctk.CTkFrame(frame)
        test_frame.pack(fill="x", padx=10, pady=(0, 10))
        ctk.CTkButton(test_frame, text="Security Test: Decrypt with Wrong Key",
                      command=self._test_wrong_key, fg_color="#a52a2a").pack(side="left", padx=8)
        ctk.CTkButton(test_frame, text="Security Test: Tamper Ciphertext",
                      command=self._test_tamper_ciphertext, fg_color="#a52a2a").pack(side="left", padx=8)

    def _select_file(self):
        path = filedialog.askopenfilename(
            title="Select file to protect",
            initialdir=str(SAMPLE_DIR),
            filetypes=[("All files", "*.*"), ("Text files", "*.txt")]
        )
        if path:
            self.current_file = path
            self.file_label.configure(text=os.path.basename(path))
            self._set_status(f"Selected: {path}")

    def _gen_sym_key(self):
        algo = self.enc_algo.get()
        if "AES" in algo:
            self.aes_key = generate_aes_key()
            self._set_status("Fresh AES-256 key generated.")
            self.enc_output.insert("end", f"\n[+] New AES-256 key (base64): {base64.b64encode(self.aes_key).decode()}\n")
        else:
            self.chacha_key = generate_chacha_key()
            self._set_status("Fresh ChaCha20 key generated.")
            self.enc_output.insert("end", f"\n[+] New ChaCha20 key (base64): {base64.b64encode(self.chacha_key).decode()}\n")

    def _encrypt_file(self):
        if not self.current_file:
            messagebox.showwarning("No file", "Please select a file first.")
            return
        algo = self.enc_algo.get()
        try:
            if "AES" in algo:
                if not self.aes_key:
                    self.aes_key = generate_aes_key()
                self.last_enc_data = encrypt_file_aes_gcm(self.current_file, self.aes_key)
                key_b64 = base64.b64encode(self.aes_key).decode()
            else:
                if not self.chacha_key:
                    self.chacha_key = generate_chacha_key()
                self.last_enc_data = encrypt_file_chacha20(self.current_file, self.chacha_key)
                key_b64 = base64.b64encode(self.chacha_key).decode()

            self.last_file_hash = sha256_file(self.current_file)

            out = (
                f"=== ENCRYPTION SUCCESSFUL ===\n"
                f"Algorithm : {self.last_enc_data['algorithm']}\n"
                f"File      : {os.path.basename(self.current_file)}\n"
                f"Orig size : {self.last_enc_data['original_size']} bytes\n"
                f"Nonce     : {self.last_enc_data['nonce']}\n"
                f"Key (b64) : {key_b64}\n"
                f"SHA-256   : {self.last_file_hash}\n"
                f"Ciphertext (first 120 chars): {self.last_enc_data['ciphertext'][:120]}...\n"
            )
            self.enc_output.delete("1.0", "end")
            self.enc_output.insert("1.0", out)
            self._set_status("File encrypted successfully with authenticated encryption.")
        except Exception as e:
            messagebox.showerror("Encryption Error", str(e))

    def _decrypt_file(self):
        if not self.last_enc_data:
            messagebox.showwarning("No data", "Encrypt a file first.")
            return
        algo = self.last_enc_data["algorithm"]
        out_path = str(BASE_DIR / "decrypted_output.bin")
        try:
            if "AES" in algo:
                ok = decrypt_file_aes_gcm(self.last_enc_data, self.aes_key, out_path)
            else:
                ok = decrypt_file_chacha20(self.last_enc_data, self.chacha_key, out_path)

            if ok:
                self.enc_output.insert("end", f"\n[+] Decryption SUCCESS → {out_path}\n")
                self._set_status("Decryption successful. Authentication tag verified.")
            else:
                self.enc_output.insert("end", "\n[!] Decryption FAILED – Authentication tag invalid or wrong key.\n")
                self._set_status("Decryption failed (integrity/authentication error).")
        except Exception as e:
            messagebox.showerror("Error", str(e))

    def _test_wrong_key(self):
        if not self.last_enc_data:
            messagebox.showwarning("No data", "Encrypt a file first.")
            return
        wrong_key = os.urandom(32)
        out_path = str(BASE_DIR / "wrong_key_test.bin")
        algo = self.last_enc_data["algorithm"]
        if "AES" in algo:
            ok = decrypt_file_aes_gcm(self.last_enc_data, wrong_key, out_path)
        else:
            ok = decrypt_file_chacha20(self.last_enc_data, wrong_key, out_path)
        msg = "FAILED as expected (wrong key)" if not ok else "Unexpected success"
        self.enc_output.insert("end", f"\n[Security Test] Wrong key → {msg}\n")
        self._set_status("Wrong-key test completed.")

    def _test_tamper_ciphertext(self):
        if not self.last_enc_data:
            messagebox.showwarning("No data", "Encrypt a file first.")
            return
        # Flip a few bits in the ciphertext
        tampered = dict(self.last_enc_data)
        ct = bytearray(base64.b64decode(tampered["ciphertext"]))
        if len(ct) > 20:
            ct[10] ^= 0xFF
            ct[15] ^= 0xAA
        tampered["ciphertext"] = base64.b64encode(bytes(ct)).decode()

        out_path = str(BASE_DIR / "tamper_test.bin")
        algo = tampered["algorithm"]
        if "AES" in algo:
            ok = decrypt_file_aes_gcm(tampered, self.aes_key, out_path)
        else:
            ok = decrypt_file_chacha20(tampered, self.chacha_key, out_path)
        msg = "FAILED as expected (tampered ciphertext)" if not ok else "Unexpected success"
        self.enc_output.insert("end", f"\n[Security Test] Tampered ciphertext → {msg}\n")
        self._set_status("Tamper test completed.")

    # ------------------------------------------------------------------
    # Tab 3 – Hash / Integrity
    # ------------------------------------------------------------------
    def _build_hash_tab(self):
        frame = self.tab_hash
        ctk.CTkLabel(frame, text="SHA-256 Integrity Verification",
                     font=ctk.CTkFont(size=16, weight="bold")).pack(pady=15)

        btn_row = ctk.CTkFrame(frame)
        btn_row.pack(pady=10)
        ctk.CTkButton(btn_row, text="Select Original File", command=self._hash_select_orig).pack(side="left", padx=8)
        ctk.CTkButton(btn_row, text="Select Received/Decrypted File", command=self._hash_select_recv).pack(side="left", padx=8)
        ctk.CTkButton(btn_row, text="Compare Hashes", command=self._compare_hashes,
                      fg_color="#1f6aa5").pack(side="left", padx=8)

        self.hash_orig_label = ctk.CTkLabel(frame, text="Original: (none)")
        self.hash_orig_label.pack(pady=5)
        self.hash_recv_label = ctk.CTkLabel(frame, text="Received: (none)")
        self.hash_recv_label.pack(pady=5)

        self.hash_result = ctk.CTkTextbox(frame, height=300)
        self.hash_result.pack(fill="both", expand=True, padx=20, pady=15)

        self.hash_orig_path = None
        self.hash_recv_path = None

    def _hash_select_orig(self):
        path = filedialog.askopenfilename(initialdir=str(SAMPLE_DIR))
        if path:
            self.hash_orig_path = path
            h = sha256_file(path)
            self.hash_orig_label.configure(text=f"Original: {os.path.basename(path)}  →  {h}")
            self.hash_result.insert("end", f"Original SHA-256: {h}\n")

    def _hash_select_recv(self):
        path = filedialog.askopenfilename()
        if path:
            self.hash_recv_path = path
            h = sha256_file(path)
            self.hash_recv_label.configure(text=f"Received: {os.path.basename(path)}  →  {h}")
            self.hash_result.insert("end", f"Received SHA-256: {h}\n")

    def _compare_hashes(self):
        if not self.hash_orig_path or not self.hash_recv_path:
            messagebox.showwarning("Missing files", "Select both files first.")
            return
        h1 = sha256_file(self.hash_orig_path)
        h2 = sha256_file(self.hash_recv_path)
        if h1 == h2:
            self.hash_result.insert("end", "\n>>> INTEGRITY CHECK: MATCH  ✓  File is intact.\n")
            self._set_status("Hash match – integrity verified.")
        else:
            self.hash_result.insert("end", "\n>>> INTEGRITY CHECK: MISMATCH  ✗  File has been modified!\n")
            self._set_status("Hash mismatch – possible tampering.")

    # ------------------------------------------------------------------
    # Tab 4 – RSA / Key Distribution
    # ------------------------------------------------------------------
    def _build_pki_tab(self):
        frame = self.tab_pki
        ctk.CTkLabel(frame, text="RSA Key-Pair Generation & OAEP Key Wrapping",
                     font=ctk.CTkFont(size=16, weight="bold")).pack(pady=10)

        btn_row = ctk.CTkFrame(frame)
        btn_row.pack(pady=8)
        ctk.CTkButton(btn_row, text="Generate RSA-2048 Key Pair", command=self._gen_rsa).pack(side="left", padx=8)
        ctk.CTkButton(btn_row, text="Wrap Symmetric Key (RSA-OAEP)", command=self._wrap_key).pack(side="left", padx=8)
        ctk.CTkButton(btn_row, text="Unwrap Symmetric Key", command=self._unwrap_key).pack(side="left", padx=8)

        self.pki_output = ctk.CTkTextbox(frame, height=420)
        self.pki_output.pack(fill="both", expand=True, padx=15, pady=10)

        note = (
            "Key Distribution Problem:\n"
            "If Alice sends her public key to Bob over an insecure channel, "
            "Mallory can replace it with her own public key (Man-in-the-Middle). "
            "Authenticated public keys (via certificates or pre-shared trust) "
            "solve this. This demo uses a local self-signed certificate."
        )
        ctk.CTkLabel(frame, text=note, wraplength=900, justify="left",
                     font=ctk.CTkFont(size=12)).pack(padx=15, pady=5)

    def _gen_rsa(self):
        self.rsa_priv, self.rsa_pub = generate_rsa_keypair(2048)
        priv_pem = serialize_private_key(self.rsa_priv)
        pub_pem = serialize_public_key(self.rsa_pub)

        # Save for demo
        (KEYS_DIR / "rsa_private.pem").write_bytes(priv_pem)
        (KEYS_DIR / "rsa_public.pem").write_bytes(pub_pem)

        self.pki_output.delete("1.0", "end")
        self.pki_output.insert("1.0",
            f"RSA-2048 key pair generated and saved to keys/\n\n"
            f"Public Key (PEM):\n{pub_pem.decode()[:400]}...\n\n"
            f"Private key is stored securely (not displayed in full).\n"
        )
        self._set_status("RSA key pair generated.")

    def _wrap_key(self):
        if not self.rsa_pub:
            messagebox.showwarning("No keys", "Generate RSA keys first.")
            return
        if not self.aes_key and not self.chacha_key:
            self.aes_key = generate_aes_key()
        key_to_wrap = self.aes_key or self.chacha_key
        wrapped = rsa_oaep_encrypt(self.rsa_pub, key_to_wrap)
        self.last_wrapped_key = wrapped
        self.pki_output.insert("end",
            f"\n[+] Symmetric key wrapped with RSA-OAEP\n"
            f"Wrapped key (b64): {base64.b64encode(wrapped).decode()[:80]}...\n"
        )
        self._set_status("Symmetric key protected with RSA-OAEP.")

    def _unwrap_key(self):
        if not hasattr(self, "last_wrapped_key") or not self.rsa_priv:
            messagebox.showwarning("Missing data", "Wrap a key first and ensure private key exists.")
            return
        try:
            unwrapped = rsa_oaep_decrypt(self.rsa_priv, self.last_wrapped_key)
            self.pki_output.insert("end",
                f"\n[+] Key successfully unwrapped with private key\n"
                f"Recovered key (b64): {base64.b64encode(unwrapped).decode()}\n"
            )
            self._set_status("Key unwrapped successfully.")
        except Exception as e:
            self.pki_output.insert("end", f"\n[!] Unwrap failed: {e}\n")

    # ------------------------------------------------------------------
    # Tab 5 – ECC / ECDH
    # ------------------------------------------------------------------
    def _build_ecc_tab(self):
        frame = self.tab_ecc
        ctk.CTkLabel(frame, text="Elliptic Curve Cryptography – ECDH Key Agreement",
                     font=ctk.CTkFont(size=16, weight="bold")).pack(pady=10)

        btn_row = ctk.CTkFrame(frame)
        btn_row.pack(pady=8)
        ctk.CTkButton(btn_row, text="Generate ECC Key Pair (P-256)", command=self._gen_ecc).pack(side="left", padx=8)
        ctk.CTkButton(btn_row, text="Simulate Peer Key", command=self._gen_peer_ecc).pack(side="left", padx=8)
        ctk.CTkButton(btn_row, text="Perform ECDH + HKDF", command=self._do_ecdh,
                      fg_color="#1f6aa5").pack(side="left", padx=8)

        self.ecc_output = ctk.CTkTextbox(frame, height=400)
        self.ecc_output.pack(fill="both", expand=True, padx=15, pady=10)

        note = (
            "ECC vs RSA (brief comparison):\n"
            "• 256-bit ECC ≈ 3072-bit RSA security level\n"
            "• Smaller keys → faster operations & less bandwidth\n"
            "• Widely used in modern protocols (TLS 1.3, Signal, WhatsApp, etc.)\n"
            "• This demo uses NIST P-256 (secp256r1) + HKDF-SHA256"
        )
        ctk.CTkLabel(frame, text=note, wraplength=900, justify="left",
                     font=ctk.CTkFont(size=12)).pack(padx=15, pady=5)

    def _gen_ecc(self):
        self.ecc_priv, self.ecc_pub = generate_ecc_keypair()
        pub_pem = serialize_public_key(self.ecc_pub)
        (KEYS_DIR / "ecc_private.pem").write_bytes(serialize_private_key(self.ecc_priv))
        (KEYS_DIR / "ecc_public.pem").write_bytes(pub_pem)
        self.ecc_output.delete("1.0", "end")
        self.ecc_output.insert("1.0", f"ECC P-256 key pair generated.\n\nPublic Key:\n{pub_pem.decode()}\n")
        self._set_status("ECC key pair ready.")

    def _gen_peer_ecc(self):
        peer_priv, peer_pub = generate_ecc_keypair()
        self.peer_ecc_pub = peer_pub
        # In real life the peer would send only the public key
        self.ecc_output.insert("end", "\n[+] Simulated peer (Bob) public key generated for ECDH demo.\n")
        self._set_status("Peer public key available.")

    def _do_ecdh(self):
        if not self.ecc_priv or not self.peer_ecc_pub:
            messagebox.showwarning("Missing keys", "Generate both local and peer ECC keys.")
            return
        shared = ecdh_shared_secret(self.ecc_priv, self.peer_ecc_pub)
        derived = derive_key_from_shared_secret(shared)
        self.aes_key = derived  # use as file encryption key
        self.ecc_output.insert("end",
            f"\n=== ECDH Shared Secret (raw, hex first 32 bytes) ===\n"
            f"{shared.hex()[:64]}...\n\n"
            f"=== HKDF-derived AES-256 key (base64) ===\n"
            f"{base64.b64encode(derived).decode()}\n\n"
            f"This derived key can now be used for AES-GCM file encryption.\n"
        )
        self._set_status("ECDH + HKDF completed. Symmetric key derived.")

    # ------------------------------------------------------------------
    # Tab 6 – Signatures & Certificate
    # ------------------------------------------------------------------
    def _build_sign_tab(self):
        frame = self.tab_sign
        ctk.CTkLabel(frame, text="Digital Signatures (RSA-PSS / Ed25519) & Public-Key Certificate",
                     font=ctk.CTkFont(size=16, weight="bold")).pack(pady=10)

        btn_row = ctk.CTkFrame(frame)
        btn_row.pack(pady=8)
        ctk.CTkButton(btn_row, text="Generate Ed25519 Keys", command=self._gen_ed).pack(side="left", padx=6)
        ctk.CTkButton(btn_row, text="Create Self-Signed Certificate", command=self._create_cert).pack(side="left", padx=6)
        ctk.CTkButton(btn_row, text="Sign Current File Hash", command=self._sign_file).pack(side="left", padx=6)
        ctk.CTkButton(btn_row, text="Verify Signature", command=self._verify_sig).pack(side="left", padx=6)
        ctk.CTkButton(btn_row, text="Verify Certificate", command=self._verify_cert).pack(side="left", padx=6)

        self.sign_output = ctk.CTkTextbox(frame, height=400)
        self.sign_output.pack(fill="both", expand=True, padx=15, pady=10)

        test_row = ctk.CTkFrame(frame)
        test_row.pack(pady=5)
        ctk.CTkButton(test_row, text="Security Test: Tamper File then Verify",
                      command=self._test_sig_tamper, fg_color="#a52a2a").pack(side="left", padx=8)

    def _gen_ed(self):
        self.ed_priv, self.ed_pub = generate_ed25519_keypair()
        (KEYS_DIR / "ed25519_private.pem").write_bytes(serialize_private_key(self.ed_priv))
        (KEYS_DIR / "ed25519_public.pem").write_bytes(serialize_public_key(self.ed_pub))
        self.sign_output.insert("end", "[+] Ed25519 key pair generated and saved.\n")
        self._set_status("Ed25519 keys ready.")

    def _create_cert(self):
        # Prefer RSA for classic cert demo, fall back to ECC
        if self.rsa_priv and self.rsa_pub:
            priv, pub = self.rsa_priv, self.rsa_pub
            name = self.sender_name
        elif self.ecc_priv and self.ecc_pub:
            priv, pub = self.ecc_priv, self.ecc_pub
            name = self.sender_name
        else:
            messagebox.showwarning("No keys", "Generate RSA or ECC keys first.")
            return
        self.certificate_pem = create_self_signed_cert(priv, pub, common_name=name)
        (KEYS_DIR / "certificate.pem").write_bytes(self.certificate_pem)
        self.sign_output.insert("end",
            f"[+] Self-signed certificate created for '{name}'\n"
            f"{self.certificate_pem.decode()[:500]}...\n"
        )
        self._set_status("Certificate created.")

    def _sign_file(self):
        if not self.current_file:
            messagebox.showwarning("No file", "Select a file in the Encryption tab first.")
            return
        if not self.ed_priv and not self.rsa_priv:
            messagebox.showwarning("No signing key", "Generate Ed25519 or RSA keys.")
            return
        data = open(self.current_file, "rb").read()
        file_hash = sha256_bytes(data)
        self.last_file_hash = file_hash

        if self.ed_priv:
            self.last_signature = sign_data_ed25519(self.ed_priv, data)
            algo = "Ed25519"
        else:
            self.last_signature = sign_data_rsa(self.rsa_priv, data)
            algo = "RSA-PSS"

        self.sign_output.insert("end",
            f"\n[+] File signed with {algo}\n"
            f"File hash (SHA-256): {file_hash}\n"
            f"Signature (b64): {base64.b64encode(self.last_signature).decode()[:80]}...\n"
        )
        self._set_status(f"File signed using {algo}.")

    def _verify_sig(self):
        if not self.last_signature or not self.current_file:
            messagebox.showwarning("Missing data", "Sign a file first.")
            return
        data = open(self.current_file, "rb").read()
        if self.ed_pub:
            ok = verify_signature_ed25519(self.ed_pub, data, self.last_signature)
            algo = "Ed25519"
        else:
            ok = verify_signature_rsa(self.rsa_pub, data, self.last_signature)
            algo = "RSA-PSS"
        result = "VALID ✓" if ok else "INVALID ✗"
        self.sign_output.insert("end", f"\n>>> Signature verification ({algo}): {result}\n")
        self._set_status(f"Signature {result}")

    def _verify_cert(self):
        if not self.certificate_pem:
            messagebox.showwarning("No cert", "Create a certificate first.")
            return
        cert = load_certificate(self.certificate_pem)
        ok, msg = verify_certificate_basic(cert)
        self.sign_output.insert("end", f"\n>>> Certificate check: {msg}  ({'OK' if ok else 'FAILED'})\n")
        self._set_status(msg)

    def _test_sig_tamper(self):
        if not self.last_signature or not self.current_file:
            messagebox.showwarning("Missing data", "Sign a file first.")
            return
        # Read, modify one byte, verify
        data = bytearray(open(self.current_file, "rb").read())
        if len(data) > 10:
            data[5] ^= 0xFF
        if self.ed_pub:
            ok = verify_signature_ed25519(self.ed_pub, bytes(data), self.last_signature)
        else:
            ok = verify_signature_rsa(self.rsa_pub, bytes(data), self.last_signature)
        result = "INVALID as expected ✗" if not ok else "Unexpected VALID"
        self.sign_output.insert("end", f"\n[Security Test] Tampered file signature check → {result}\n")
        self._set_status("Signature tamper test done.")

    # ------------------------------------------------------------------
    # Tab 7 – Blockchain Audit
    # ------------------------------------------------------------------
    def _build_chain_tab(self):
        frame = self.tab_chain
        ctk.CTkLabel(frame, text="Local Blockchain-style Audit Record",
                     font=ctk.CTkFont(size=16, weight="bold")).pack(pady=10)

        btn_row = ctk.CTkFrame(frame)
        btn_row.pack(pady=8)
        ctk.CTkButton(btn_row, text="Add Current File-Share Event",
                      command=self._add_audit_event).pack(side="left", padx=8)
        ctk.CTkButton(btn_row, text="Validate Chain", command=self._validate_chain,
                      fg_color="#2d8a4e").pack(side="left", padx=8)
        ctk.CTkButton(btn_row, text="Show Full Chain", command=self._show_chain).pack(side="left", padx=8)
        ctk.CTkButton(btn_row, text="Tamper Block (Demo)", command=self._tamper_chain,
                      fg_color="#a52a2a").pack(side="left", padx=8)

        self.chain_output = ctk.CTkTextbox(frame, height=450)
        self.chain_output.pack(fill="both", expand=True, padx=15, pady=10)

    def _add_audit_event(self):
        if not self.current_file or not self.last_file_hash:
            # still allow with dummy
            fname = os.path.basename(self.current_file) if self.current_file else "unknown.txt"
            fhash = self.last_file_hash or "0" * 64
        else:
            fname = os.path.basename(self.current_file)
            fhash = self.last_file_hash

        block = audit_chain.add_file_sharing_event(
            sender=self.sender_name,
            receiver=self.receiver_name,
            filename=fname,
            file_hash=fhash,
            cipher_used=self.enc_algo.get() if hasattr(self, "enc_algo") else "AES-GCM"
        )
        self.chain_output.insert("end",
            f"[+] Block #{block.index} added\n"
            f"    Hash: {block.hash[:40]}...\n"
            f"    Prev: {block.previous_hash[:40]}...\n"
            f"    Data: {block.data}\n\n"
        )
        self._set_status(f"Audit event recorded in block {block.index}.")

    def _validate_chain(self):
        valid, msg = audit_chain.is_chain_valid()
        symbol = "✓ VALID" if valid else "✗ INVALID"
        self.chain_output.insert("end", f"\n>>> Chain validation: {symbol}\n    {msg}\n\n")
        self._set_status(msg)

    def _show_chain(self):
        self.chain_output.delete("1.0", "end")
        for b in audit_chain.get_chain_summary():
            self.chain_output.insert("end",
                f"Block {b['index']} | {b['timestamp'][:19]}\n"
                f"  Hash : {b['hash']}\n"
                f"  Prev : {b['previous_hash']}\n"
                f"  Data : {json.dumps(b['data'], indent=2)}\n"
                f"{'-'*60}\n"
            )

    def _tamper_chain(self):
        if len(audit_chain.chain) < 2:
            messagebox.showinfo("Info", "Add at least one real event first.")
            return
        audit_chain.tamper_block(1, {"event": "TAMPERED", "evil": "data"})
        self.chain_output.insert("end", "[!] Block 1 has been deliberately modified (hash not recalculated).\n")
        self._set_status("Block tampered for demonstration.")

    # ------------------------------------------------------------------
    # Tab 8 – Math & Tests
    # ------------------------------------------------------------------
    def _build_math_tab(self):
        frame = self.tab_math
        ctk.CTkLabel(frame, text="Cryptographic Mathematics & Security Tests",
                     font=ctk.CTkFont(size=16, weight="bold")).pack(pady=10)

        btn_row = ctk.CTkFrame(frame)
        btn_row.pack(pady=8)
        ctk.CTkButton(btn_row, text="Show Math Demonstrations", command=self._show_math).pack(side="left", padx=8)
        ctk.CTkButton(btn_row, text="Run Quick Security Tests Summary",
                      command=self._run_tests_summary, fg_color="#1f6aa5").pack(side="left", padx=8)

        self.math_output = ctk.CTkTextbox(frame, height=480)
        self.math_output.pack(fill="both", expand=True, padx=15, pady=10)

    def _show_math(self):
        self.math_output.delete("1.0", "end")
        self.math_output.insert("1.0", demonstrate_math())
        self._set_status("Mathematical demonstrations displayed.")

    def _run_tests_summary(self):
        lines = [
            "=== Security Test Summary ===\n",
            "1. Wrong symmetric key          → Decryption/Authentication MUST fail",
            "2. Tampered ciphertext          → Authentication tag check MUST fail",
            "3. Modified file after signing  → Signature verification MUST fail",
            "4. Tampered blockchain block    → Chain validation MUST fail",
            "5. Expired / invalid certificate→ Certificate check fails (basic demo)",
            "\nAll of the above tests are available as buttons in their respective tabs.",
            "Perform them during the viva to demonstrate understanding.\n",
            "Libraries used: cryptography (AES-GCM, ChaCha20-Poly1305, RSA-OAEP,",
            "RSA-PSS, Ed25519, ECDH, X.509), hashlib, custom pure-Python classical ciphers."
        ]
        self.math_output.insert("end", "\n".join(lines))
        self._set_status("Test summary ready.")

    # ------------------------------------------------------------------
    # Full Workflow Tab
    # ------------------------------------------------------------------
    def _build_workflow_tab(self):
        frame = self.tab_workflow
        ctk.CTkLabel(frame, text="Complete Sender → Receiver Workflow",
                     font=ctk.CTkFont(size=16, weight="bold")).pack(pady=10)

        info = (
            "This tab runs the recommended demonstration flow end-to-end:\n"
            "1. Select sample file\n"
            "2. Generate keys (RSA + ECC + Ed25519)\n"
            "3. Derive/Protect symmetric key (ECDH or RSA-OAEP)\n"
            "4. Encrypt with AES-GCM\n"
            "5. Sign the file\n"
            "6. Record audit event\n"
            "7. Simulate receiver: verify signature, decrypt, check hash, validate chain"
        )
        ctk.CTkLabel(frame, text=info, justify="left", wraplength=900).pack(padx=20, pady=5)

        ctk.CTkButton(frame, text="▶  Run Full Demo Workflow", command=self._run_full_workflow,
                      height=40, font=ctk.CTkFont(size=15, weight="bold"),
                      fg_color="#1f6aa5").pack(pady=15)

        self.workflow_output = ctk.CTkTextbox(frame, height=420)
        self.workflow_output.pack(fill="both", expand=True, padx=15, pady=10)

    def _run_full_workflow(self):
        self.workflow_output.delete("1.0", "end")
        log = self.workflow_output.insert

        try:
            # 1. File
            sample = SAMPLE_DIR / "sample.txt"
            if not sample.exists():
                sample.write_text("Demo confidential content for workflow test.")
            self.current_file = str(sample)
            log("end", f"[1] Selected file: {sample.name}\n")

            # 2. Keys
            self.rsa_priv, self.rsa_pub = generate_rsa_keypair(2048)
            self.ecc_priv, self.ecc_pub = generate_ecc_keypair()
            self.ed_priv, self.ed_pub = generate_ed25519_keypair()
            peer_priv, peer_pub = generate_ecc_keypair()
            self.peer_ecc_pub = peer_pub
            log("end", "[2] Generated RSA-2048, ECC P-256, Ed25519 key pairs + peer key\n")

            # 3. ECDH key derivation
            shared = ecdh_shared_secret(self.ecc_priv, self.peer_ecc_pub)
            self.aes_key = derive_key_from_shared_secret(shared)
            log("end", f"[3] ECDH + HKDF → AES-256 key derived\n")

            # 4. Encrypt
            self.last_enc_data = encrypt_file_aes_gcm(self.current_file, self.aes_key)
            self.last_file_hash = sha256_file(self.current_file)
            log("end", f"[4] File encrypted with AES-256-GCM\n"
                       f"    Nonce: {self.last_enc_data['nonce'][:20]}...\n"
                       f"    SHA-256: {self.last_file_hash}\n")

            # 5. Sign
            data = open(self.current_file, "rb").read()
            self.last_signature = sign_data_ed25519(self.ed_priv, data)
            log("end", f"[5] File signed with Ed25519\n")

            # 6. Certificate
            self.certificate_pem = create_self_signed_cert(self.rsa_priv, self.rsa_pub, self.sender_name)
            log("end", f"[6] Self-signed certificate created for {self.sender_name}\n")

            # 7. Audit
            block = audit_chain.add_file_sharing_event(
                self.sender_name, self.receiver_name,
                sample.name, self.last_file_hash, "AES-GCM"
            )
            log("end", f"[7] Audit block #{block.index} recorded\n")

            # ---- Receiver side ----
            log("end", "\n----- RECEIVER SIDE -----\n")

            # Verify signature
            ok_sig = verify_signature_ed25519(self.ed_pub, data, self.last_signature)
            log("end", f"[R1] Signature verification: {'VALID ✓' if ok_sig else 'INVALID'}\n")

            # Verify cert
            cert = load_certificate(self.certificate_pem)
            ok_cert, cert_msg = verify_certificate_basic(cert)
            log("end", f"[R2] Certificate: {cert_msg}\n")

            # Decrypt
            out_path = str(BASE_DIR / "workflow_decrypted.txt")
            ok_dec = decrypt_file_aes_gcm(self.last_enc_data, self.aes_key, out_path)
            log("end", f"[R3] Decryption: {'SUCCESS ✓' if ok_dec else 'FAILED'}\n")

            # Hash check
            if ok_dec:
                recv_hash = sha256_file(out_path)
                match = recv_hash == self.last_file_hash
                log("end", f"[R4] Integrity (SHA-256): {'MATCH ✓' if match else 'MISMATCH'}\n")

            # Chain
            valid, msg = audit_chain.is_chain_valid()
            log("end", f"[R5] Audit chain: {'VALID ✓' if valid else 'INVALID'} – {msg}\n")

            log("end", "\n=== FULL WORKFLOW COMPLETED SUCCESSFULLY ===\n")
            self._set_status("Full workflow finished without errors.")
        except Exception as e:
            log("end", f"\n[ERROR] {e}\n")
            self._set_status(f"Workflow error: {e}")

    # ------------------------------------------------------------------
    # Key loading helper
    # ------------------------------------------------------------------
    def _load_or_generate_keys(self):
        """Try to load existing keys; otherwise leave for user to generate."""
        try:
            if (KEYS_DIR / "rsa_private.pem").exists():
                self.rsa_priv = load_private_key((KEYS_DIR / "rsa_private.pem").read_bytes())
                self.rsa_pub = load_public_key((KEYS_DIR / "rsa_public.pem").read_bytes())
            if (KEYS_DIR / "ed25519_private.pem").exists():
                self.ed_priv = load_private_key((KEYS_DIR / "ed25519_private.pem").read_bytes())
                self.ed_pub = load_public_key((KEYS_DIR / "ed25519_public.pem").read_bytes())
        except Exception:
            pass  # fresh start is fine


def main():
    app = SecureFileShareApp()
    app.mainloop()


if __name__ == "__main__":
    main()
