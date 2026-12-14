"""
Classical Ciphers Module - Educational demonstration only.
Caesar Cipher and Vigenère Cipher.
"""

def caesar_encrypt(plaintext: str, shift: int = 3) -> str:
    """Encrypt text using Caesar cipher."""
    result = []
    for char in plaintext:
        if char.isalpha():
            base = ord('A') if char.isupper() else ord('a')
            result.append(chr((ord(char) - base + shift) % 26 + base))
        else:
            result.append(char)
    return ''.join(result)


def caesar_decrypt(ciphertext: str, shift: int = 3) -> str:
    """Decrypt text using Caesar cipher."""
    return caesar_encrypt(ciphertext, -shift)


def vigenere_encrypt(plaintext: str, key: str) -> str:
    """Encrypt text using Vigenère cipher."""
    key = key.upper()
    result = []
    key_index = 0
    for char in plaintext:
        if char.isalpha():
            base = ord('A') if char.isupper() else ord('a')
            shift = ord(key[key_index % len(key)]) - ord('A')
            result.append(chr((ord(char) - base + shift) % 26 + base))
            key_index += 1
        else:
            result.append(char)
    return ''.join(result)


def vigenere_decrypt(ciphertext: str, key: str) -> str:
    """Decrypt text using Vigenère cipher."""
    key = key.upper()
    result = []
    key_index = 0
    for char in ciphertext:
        if char.isalpha():
            base = ord('A') if char.isupper() else ord('a')
            shift = ord(key[key_index % len(key)]) - ord('A')
            result.append(chr((ord(char) - base - shift) % 26 + base))
            key_index += 1
        else:
            result.append(char)
    return ''.join(result)


if __name__ == "__main__":
    text = "Hello World! This is a secret message."
    print("Original:", text)
    enc = caesar_encrypt(text, 5)
    print("Caesar Enc:", enc)
    print("Caesar Dec:", caesar_decrypt(enc, 5))
    enc_v = vigenere_encrypt(text, "KEY")
    print("Vigenere Enc:", enc_v)
    print("Vigenere Dec:", vigenere_decrypt(enc_v, "KEY"))
