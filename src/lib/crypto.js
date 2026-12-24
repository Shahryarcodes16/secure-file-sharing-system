// Real browser-native cryptography powered by Web Crypto API (window.crypto.subtle)

const subtle = window.crypto.subtle;

// ---------- Encoding Helpers ----------

export function bytesToBase64(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let binary = '';
  const chunk = 0x8000;
  for (let i = 0; i < arr.length; i += chunk) {
    binary += String.fromCharCode(...arr.subarray(i, i + chunk));
  }
  return btoa(binary);
}

export function base64ToBytes(b64) {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function bytesToBase64Url(bytes) {
  return bytesToBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function base64UrlToBytes(b64url) {
  let b64 = b64url.replace(/-/g, '+').replace(/_/g, '/');
  while (b64.length % 4) b64 += '=';
  return base64ToBytes(b64);
}

export function bytesToHex(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  return Array.from(arr, (b) => b.toString(16).padStart(2, '0')).join('');
}

export function hexToBytes(hex) {
  const clean = hex.trim().replace(/\s+/g, '');
  if (clean.length % 2 !== 0) throw new Error('Invalid hex string length');
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function formatBytes(bytes) {
  if (bytes === 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB'];
  const i = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  return `${(bytes / Math.pow(1024, i)).toFixed(i === 0 ? 0 : 1)} ${units[i]}`;
}

function toPem(buffer, label) {
  const b64 = bytesToBase64(new Uint8Array(buffer));
  const lines = b64.match(/.{1,64}/g) || [];
  return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----`;
}

function fromPem(pem) {
  const clean = pem
    .replace(/-----BEGIN [^-]+-----/g, '')
    .replace(/-----END [^-]+-----/g, '')
    .replace(/\s+/g, '');
  return base64ToBytes(clean).buffer;
}

// ---------- Hashing ----------

export async function sha256(data) {
  const buf = data instanceof Uint8Array ? data : new TextEncoder().encode(String(data));
  const digest = await subtle.digest('SHA-256', buf);
  return bytesToHex(new Uint8Array(digest));
}

export async function sha512(data) {
  const buf = data instanceof Uint8Array ? data : new TextEncoder().encode(String(data));
  const digest = await subtle.digest('SHA-512', buf);
  return bytesToHex(new Uint8Array(digest));
}

// ---------- Symmetric Encryption (AES-256-GCM) ----------

export function generateRandomBytes(length = 32) {
  return window.crypto.getRandomValues(new Uint8Array(length));
}

export async function deriveKeyFromPassphrase(passphrase, salt, iterations = 210000) {
  const enc = new TextEncoder();
  const baseKey = await subtle.importKey(
    'raw',
    enc.encode(passphrase),
    'PBKDF2',
    false,
    ['deriveKey', 'deriveBits']
  );
  return subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    true,
    ['encrypt', 'decrypt']
  );
}

export async function importAesKey(rawKeyBytes) {
  return subtle.importKey('raw', rawKeyBytes, { name: 'AES-GCM', length: 256 }, true, [
    'encrypt',
    'decrypt',
  ]);
}

export async function encryptAesGcm(plainBytes, rawKeyBytes, aadText = '') {
  const key = await importAesKey(rawKeyBytes);
  const iv = generateRandomBytes(12);
  const additionalData = aadText ? new TextEncoder().encode(aadText) : undefined;
  const cipherBuf = await subtle.encrypt(
    { name: 'AES-GCM', iv, ...(additionalData ? { additionalData } : {}) },
    key,
    plainBytes
  );
  return {
    algorithm: 'AES-256-GCM',
    iv: bytesToBase64(iv),
    ciphertext: bytesToBase64(new Uint8Array(cipherBuf)),
    aad: aadText ? bytesToBase64(new TextEncoder().encode(aadText)) : '',
    originalSize: plainBytes.byteLength,
  };
}

export async function decryptAesGcm(encPayload, rawKeyBytes) {
  const key = await importAesKey(rawKeyBytes);
  const iv = base64ToBytes(encPayload.iv);
  const ciphertext = base64ToBytes(encPayload.ciphertext);
  const additionalData = encPayload.aad ? base64ToBytes(encPayload.aad) : undefined;
  const plainBuf = await subtle.decrypt(
    { name: 'AES-GCM', iv, ...(additionalData ? { additionalData } : {}) },
    key,
    ciphertext
  );
  return new Uint8Array(plainBuf);
}

// ---------- RSA-OAEP (Key Wrapping) ----------

export async function generateRsaOaepKeyPair(modulusLength = 2048) {
  const pair = await subtle.generateKey(
    {
      name: 'RSA-OAEP',
      modulusLength,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256',
    },
    true,
    ['encrypt', 'decrypt']
  );
  const pubPem = toPem(await subtle.exportKey('spki', pair.publicKey), 'PUBLIC KEY');
  const privPem = toPem(await subtle.exportKey('pkcs8', pair.privateKey), 'PRIVATE KEY');
  return { publicKey: pair.publicKey, privateKey: pair.privateKey, pubPem, privPem };
}

export async function importRsaOaepPublicKey(pem) {
  return subtle.importKey('spki', fromPem(pem), { name: 'RSA-OAEP', hash: 'SHA-256' }, true, [
    'encrypt',
  ]);
}

export async function importRsaOaepPrivateKey(pem) {
  return subtle.importKey('pkcs8', fromPem(pem), { name: 'RSA-OAEP', hash: 'SHA-256' }, true, [
    'decrypt',
  ]);
}

export async function rsaOaepWrap(publicKey, rawBytes) {
  const buf = await subtle.encrypt({ name: 'RSA-OAEP' }, publicKey, rawBytes);
  return new Uint8Array(buf);
}

export async function rsaOaepUnwrap(privateKey, wrappedBytes) {
  const buf = await subtle.decrypt({ name: 'RSA-OAEP' }, privateKey, wrappedBytes);
  return new Uint8Array(buf);
}

// ---------- ECDH P-256 + HKDF ----------

export async function generateEcdhKeyPair() {
  const pair = await subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    ['deriveBits']
  );
  const pubPem = toPem(await subtle.exportKey('spki', pair.publicKey), 'PUBLIC KEY');
  const privPem = toPem(await subtle.exportKey('pkcs8', pair.privateKey), 'PRIVATE KEY');
  return { publicKey: pair.publicKey, privateKey: pair.privateKey, pubPem, privPem };
}

export async function importEcdhPublicKey(pem) {
  return subtle.importKey('spki', fromPem(pem), { name: 'ECDH', namedCurve: 'P-256' }, true, []);
}

export async function importEcdhPrivateKey(pem) {
  return subtle.importKey('pkcs8', fromPem(pem), { name: 'ECDH', namedCurve: 'P-256' }, true, [
    'deriveBits',
  ]);
}

export async function deriveEcdhAesKey(myPrivateKey, peerPublicKey, info = 'vaultshare-ecdh-v1') {
  const sharedBits = await subtle.deriveBits(
    { name: 'ECDH', public: peerPublicKey },
    myPrivateKey,
    256
  );
  const hkdfBase = await subtle.importKey('raw', sharedBits, 'HKDF', false, ['deriveBits']);
  const derivedBits = await subtle.deriveBits(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: new Uint8Array(32),
      info: new TextEncoder().encode(info),
    },
    hkdfBase,
    256
  );
  return {
    sharedSecretHex: bytesToHex(new Uint8Array(sharedBits)),
    derivedKeyBytes: new Uint8Array(derivedBits),
  };
}

// ---------- Digital Signatures (ECDSA P-256 & RSA-PSS) ----------

export async function generateEcdsaKeyPair() {
  const pair = await subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify']
  );
  const pubPem = toPem(await subtle.exportKey('spki', pair.publicKey), 'PUBLIC KEY');
  const privPem = toPem(await subtle.exportKey('pkcs8', pair.privateKey), 'PRIVATE KEY');
  return { publicKey: pair.publicKey, privateKey: pair.privateKey, pubPem, privPem };
}

export async function importEcdsaPublicKey(pem) {
  return subtle.importKey('spki', fromPem(pem), { name: 'ECDSA', namedCurve: 'P-256' }, true, [
    'verify',
  ]);
}

export async function importEcdsaPrivateKey(pem) {
  return subtle.importKey('pkcs8', fromPem(pem), { name: 'ECDSA', namedCurve: 'P-256' }, true, [
    'sign',
  ]);
}

export async function signEcdsa(privateKey, dataBytes) {
  const sig = await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, privateKey, dataBytes);
  return new Uint8Array(sig);
}

export async function verifyEcdsa(publicKey, dataBytes, sigBytes) {
  return subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, publicKey, sigBytes, dataBytes);
}

// ---------- Self-Signed Identity Certificate (Verifiable JSON/X.509-style) ----------

export async function createIdentityCertificate({ commonName, organization = 'VaultShare PKI', daysValid = 365, keyPair }) {
  const issuedAt = new Date();
  const expiresAt = new Date(issuedAt.getTime() + daysValid * 86400 * 1000);
  const serial = bytesToHex(generateRandomBytes(8)).toUpperCase();
  const fingerprint = (await sha256(keyPair.pubPem)).slice(0, 32).toUpperCase();

  const certBody = {
    version: 'X.509-JSON-v1',
    serialNumber: serial,
    subject: { CN: commonName, O: organization },
    issuer: { CN: commonName, O: organization },
    notBefore: issuedAt.toISOString(),
    notAfter: expiresAt.toISOString(),
    algorithm: 'ECDSA-P256-SHA256',
    publicKeyFingerprint: fingerprint,
    publicKeyPem: keyPair.pubPem,
  };

  const canonical = new TextEncoder().encode(JSON.stringify(certBody));
  const sig = await signEcdsa(keyPair.privateKey, canonical);
  return {
    ...certBody,
    signature: bytesToBase64(sig),
  };
}

export async function verifyIdentityCertificate(cert) {
  try {
    const now = Date.now();
    const notBefore = Date.parse(cert.notBefore);
    const notAfter = Date.parse(cert.notAfter);
    if (now < notBefore) return { valid: false, reason: 'Certificate is not yet valid' };
    if (now > notAfter) return { valid: false, reason: 'Certificate has expired' };

    const { signature, ...certBody } = cert;
    const pubKey = await importEcdsaPublicKey(cert.publicKeyPem);
    const canonical = new TextEncoder().encode(JSON.stringify(certBody));
    const ok = await verifyEcdsa(pubKey, canonical, base64ToBytes(signature));
    return ok
      ? { valid: true, reason: `Valid self-signed certificate for ${cert.subject?.CN}` }
      : { valid: false, reason: 'Certificate signature verification failed' };
  } catch (e) {
    return { valid: false, reason: e.message || 'Invalid certificate format' };
  }
}

// ---------- Classical Ciphers (Educational) ----------

export function caesarCipher(text, shift, decrypt = false) {
  const s = decrypt ? -shift : shift;
  return text.replace(/[a-zA-Z]/g, (ch) => {
    const base = ch <= 'Z' ? 65 : 97;
    return String.fromCharCode((((ch.charCodeAt(0) - base + s) % 26) + 26) % 26 + base);
  });
}

export function vigenereCipher(text, key, decrypt = false) {
  const cleanKey = (key || 'KEY').toUpperCase().replace(/[^A-Z]/g, '') || 'KEY';
  let idx = 0;
  return text.replace(/[a-zA-Z]/g, (ch) => {
    const base = ch <= 'Z' ? 65 : 97;
    const shift = cleanKey.charCodeAt(idx % cleanKey.length) - 65;
    idx++;
    const delta = decrypt ? -shift : shift;
    return String.fromCharCode((((ch.charCodeAt(0) - base + delta) % 26) + 26) % 26 + base);
  });
}

// ---------- Cryptographic Math (BigInt) ----------

export function gcdBigInt(a, b) {
  let x = BigInt(a) < 0n ? -BigInt(a) : BigInt(a);
  let y = BigInt(b) < 0n ? -BigInt(b) : BigInt(b);
  const steps = [];
  while (y !== 0n) {
    steps.push(`${x} = ${y} × ${x / y} + ${x % y}`);
    [x, y] = [y, x % y];
  }
  return { result: x.toString(), steps };
}

export function modInverseBigInt(a, m) {
  let a0 = BigInt(a);
  const m0 = BigInt(m);
  if (m0 <= 1n) return null;
  let mCurr = m0;
  let x0 = 0n;
  let x1 = 1n;
  while (a0 > 1n) {
    if (mCurr === 0n) return null;
    const q = a0 / mCurr;
    let t = mCurr;
    mCurr = a0 % mCurr;
    a0 = t;
    t = x0;
    x0 = x1 - q * x0;
    x1 = t;
  }
  if (a0 !== 1n) return null;
  return (x1 < 0n ? x1 + m0 : x1).toString();
}

export function modExpBigInt(base, exp, mod) {
  let b = BigInt(base) % BigInt(mod);
  let e = BigInt(exp);
  const m = BigInt(mod);
  if (m === 1n) return '0';
  let res = 1n;
  while (e > 0n) {
    if (e % 2n === 1n) res = (res * b) % m;
    e >>= 1n;
    b = (b * b) % m;
  }
  return res.toString();
}
