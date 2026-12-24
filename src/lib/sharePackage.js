import {
  bytesToBase64,
  base64ToBytes,
  bytesToBase64Url,
  base64UrlToBytes,
  deriveKeyFromPassphrase,
  encryptAesGcm,
  decryptAesGcm,
  generateRandomBytes,
  importRsaOaepPublicKey,
  importRsaOaepPrivateKey,
  rsaOaepWrap,
  rsaOaepUnwrap,
  sha256,
  signEcdsa,
  verifyEcdsa,
  importEcdsaPublicKey,
} from './crypto';

const subtle = window.crypto.subtle;

export const PACKAGE_MAGIC = 'VAULTSHARE_V1';
export const BUNDLE_MIME = 'application/vnd.vaultshare.bundle+json';
export const NOTE_MIME = 'text/plain;charset=vaultshare-note';
export const MAX_LINK_BYTES = 110 * 1024; // ~110 KB raw file fits comfortably in a URL fragment
export const MIN_PASSPHRASE_LENGTH = 12;

export async function packFilesBundle(files) {
  const entries = await Promise.all(
    files.map(async (f) => ({
      name: f.name,
      mimeType: f.type || 'application/octet-stream',
      size: f.size,
      sha256: await sha256(f.bytes),
      dataBase64: bytesToBase64(f.bytes),
    }))
  );
  const payload = JSON.stringify({ bundleVersion: 1, files: entries });
  return new TextEncoder().encode(payload);
}

export async function unpackFilesBundle(bytes) {
  const parsed = JSON.parse(new TextDecoder().decode(bytes));
  if (!parsed || !Array.isArray(parsed.files)) {
    throw new Error('Invalid multi-file bundle.');
  }
  return Promise.all(
    parsed.files.map(async (entry) => {
      const fileBytes = base64ToBytes(entry.dataBase64);
      const actualHash = await sha256(fileBytes);
      return {
        name: entry.name,
        mimeType: entry.mimeType || 'application/octet-stream',
        size: fileBytes.byteLength,
        sha256: actualHash,
        integrityOk: actualHash === entry.sha256,
        bytes: fileBytes,
      };
    })
  );
}

export function evaluatePassphraseStrength(passphrase) {
  const value = passphrase || '';
  const hasUpper = /[A-Z]/.test(value);
  const hasLower = /[a-z]/.test(value);
  const hasDigit = /\d/.test(value);
  const hasSymbol = /[^A-Za-z0-9]/.test(value);
  const variety = [hasUpper, hasLower, hasDigit, hasSymbol].filter(Boolean).length;

  if (value.length < MIN_PASSPHRASE_LENGTH) {
    return {
      ok: false,
      label: `Too short (${value.length}/${MIN_PASSPHRASE_LENGTH} min)`,
      tone: 'danger',
    };
  }
  if (value.length >= 16 && variety >= 3) {
    return { ok: true, label: 'Strong', tone: 'success' };
  }
  if (variety >= 2) {
    return { ok: true, label: 'Good', tone: 'success' };
  }
  return { ok: true, label: 'Fair — add numbers or symbols', tone: 'warning' };
}

export function generateStrongPassphrase(length = 18) {
  const charset = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_';
  const random = window.crypto.getRandomValues(new Uint32Array(length));
  return Array.from(random, (n) => charset[n % charset.length]).join('');
}

/**
 * Create an encrypted .vaultshare (.sfs) package for secure file sharing.
 * Supports:
 *  - mode: 'passphrase' (PBKDF2 + AES-256-GCM)
 *  - mode: 'raw-key' (Random 256-bit AES-GCM key returned to sender to share out-of-band)
 *  - mode: 'rsa-oaep' (Random 256-bit AES-GCM key wrapped with recipient's RSA-OAEP public key)
 */
export async function createSharePackage({
  fileBytes,
  fileName,
  mimeType = 'application/octet-stream',
  mode = 'passphrase',
  passphrase = '',
  recipientRsaPubPem = '',
  senderName = 'Alice',
  recipientName = 'Bob',
  expiresInHours = 0, // 0 = no expiry
  signingKeyPair = null, // optional { privateKey, pubPem }
}) {
  const originalHash = await sha256(fileBytes);
  let aesKeyBytes;
  let keyMetadata = {};

  if (mode === 'passphrase') {
    if (!passphrase || passphrase.length < MIN_PASSPHRASE_LENGTH) {
      throw new Error(`Passphrase must be at least ${MIN_PASSPHRASE_LENGTH} characters.`);
    }
    const salt = generateRandomBytes(16);
    const derivedKey = await deriveKeyFromPassphrase(passphrase, salt, 210000);
    aesKeyBytes = new Uint8Array(await subtle.exportKey('raw', derivedKey));
    keyMetadata = {
      kdf: 'PBKDF2-SHA256',
      iterations: 210000,
      salt: bytesToBase64(salt),
    };
  } else if (mode === 'rsa-oaep') {
    if (!recipientRsaPubPem.trim()) {
      throw new Error('Recipient RSA Public Key (PEM) is required for RSA-OAEP mode.');
    }
    aesKeyBytes = generateRandomBytes(32);
    const pubKey = await importRsaOaepPublicKey(recipientRsaPubPem);
    const wrapped = await rsaOaepWrap(pubKey, aesKeyBytes);
    keyMetadata = {
      keyWrap: 'RSA-OAEP-2048-SHA256',
      wrappedKey: bytesToBase64(wrapped),
    };
  } else {
    // 'raw-key'
    aesKeyBytes = generateRandomBytes(32);
    keyMetadata = {
      keyWrap: 'OUT_OF_BAND_AES256',
    };
  }

  const aadObject = {
    magic: PACKAGE_MAGIC,
    fileName,
    senderName,
    recipientName,
    originalHash,
  };
  const encrypted = await encryptAesGcm(fileBytes, aesKeyBytes, JSON.stringify(aadObject));

  const expiresAt =
    expiresInHours > 0 ? new Date(Date.now() + expiresInHours * 3600 * 1000).toISOString() : null;

  let signatureBlock = null;
  if (signingKeyPair?.privateKey && signingKeyPair?.pubPem) {
    const signPayload = new TextEncoder().encode(
      `${originalHash}|${fileName}|${senderName}|${encrypted.iv}`
    );
    const sigBytes = await signEcdsa(signingKeyPair.privateKey, signPayload);
    signatureBlock = {
      algorithm: 'ECDSA-P256-SHA256',
      signerPublicKeyPem: signingKeyPair.pubPem,
      signature: bytesToBase64(sigBytes),
    };
  }

  const pkg = {
    magic: PACKAGE_MAGIC,
    createdAt: new Date().toISOString(),
    expiresAt,
    sender: senderName,
    recipient: recipientName,
    mode,
    file: {
      name: fileName,
      mimeType,
      size: fileBytes.byteLength,
      sha256: originalHash,
    },
    crypto: {
      ...encrypted,
      ...keyMetadata,
    },
    signature: signatureBlock,
  };

  // Build shareable URL if small enough
  let shareLink = null;
  const jsonBytes = new TextEncoder().encode(JSON.stringify(pkg));
  if (fileBytes.byteLength <= MAX_LINK_BYTES) {
    const encoded = bytesToBase64Url(jsonBytes);
    shareLink = `${window.location.origin}${window.location.pathname}#sfs=${encoded}`;
  }

  return {
    packageObj: pkg,
    packageJson: JSON.stringify(pkg, null, 2),
    rawKeyBase64: mode === 'raw-key' ? bytesToBase64(aesKeyBytes) : null,
    shareLink,
    originalHash,
  };
}

/**
 * Open and verify a .vaultshare (.sfs) package.
 */
export async function openSharePackage({
  packageObj,
  passphrase = '',
  rawKeyBase64 = '',
  recipientRsaPrivPem = '',
}) {
  if (!packageObj || packageObj.magic !== PACKAGE_MAGIC) {
    throw new Error('Invalid or unsupported .vaultshare package.');
  }

  if (packageObj.expiresAt && Date.now() > Date.parse(packageObj.expiresAt)) {
    throw new Error(`This shared file expired on ${new Date(packageObj.expiresAt).toLocaleString()}.`);
  }

  let aesKeyBytes;
  if (packageObj.mode === 'passphrase') {
    if (!passphrase) throw new Error('Enter the decryption passphrase.');
    const salt = base64ToBytes(packageObj.crypto.salt);
    const derived = await deriveKeyFromPassphrase(
      passphrase,
      salt,
      packageObj.crypto.iterations || 210000
    );
    aesKeyBytes = new Uint8Array(await subtle.exportKey('raw', derived));
  } else if (packageObj.mode === 'rsa-oaep') {
    if (!recipientRsaPrivPem.trim()) throw new Error('Paste your RSA Private Key (PEM) to unwrap the file key.');
    const privKey = await importRsaOaepPrivateKey(recipientRsaPrivPem);
    aesKeyBytes = await rsaOaepUnwrap(privKey, base64ToBytes(packageObj.crypto.wrappedKey));
  } else {
    if (!rawKeyBase64.trim()) throw new Error('Paste the Base64 AES-256 key.');
    aesKeyBytes = base64ToBytes(rawKeyBase64.trim());
  }

  let plainBytes;
  try {
    plainBytes = await decryptAesGcm(packageObj.crypto, aesKeyBytes);
  } catch {
    throw new Error('Decryption failed: wrong key/passphrase or the encrypted file was tampered with.');
  }

  const computedHash = await sha256(plainBytes);
  const integrityOk = computedHash === packageObj.file.sha256;

  let signatureStatus = 'unsigned';
  if (packageObj.signature) {
    try {
      const pubKey = await importEcdsaPublicKey(packageObj.signature.signerPublicKeyPem);
      const signPayload = new TextEncoder().encode(
        `${packageObj.file.sha256}|${packageObj.file.name}|${packageObj.sender}|${packageObj.crypto.iv}`
      );
      const sigOk = await verifyEcdsa(
        pubKey,
        signPayload,
        base64ToBytes(packageObj.signature.signature)
      );
      signatureStatus = sigOk ? 'valid' : 'invalid';
    } catch {
      signatureStatus = 'invalid';
    }
  }

  let bundleFiles = null;
  if (packageObj.file.mimeType === BUNDLE_MIME) {
    bundleFiles = await unpackFilesBundle(plainBytes);
  }

  return {
    plainBytes,
    bundleFiles,
    computedHash,
    integrityOk,
    signatureStatus,
    fileName: packageObj.file.name,
    mimeType: packageObj.file.mimeType || 'application/octet-stream',
    sender: packageObj.sender,
    recipient: packageObj.recipient,
    createdAt: packageObj.createdAt,
  };
}

export function decodeShareLinkHash(hashStr) {
  if (!hashStr || !hashStr.includes('sfs=')) return null;
  const idx = hashStr.indexOf('sfs=');
  const token = hashStr.slice(idx + 4).split('&')[0];
  const bytes = base64UrlToBytes(token);
  const json = new TextDecoder().decode(bytes);
  return JSON.parse(json);
}
