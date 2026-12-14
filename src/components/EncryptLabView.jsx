import React, { useState } from 'react';
import { Lock, Unlock, KeyRound, ShieldAlert, CheckCircle2, Download } from 'lucide-react';
import { FileDropzone, CopyButton, downloadBytes } from './Common';
import {
  generateRandomBytes,
  bytesToBase64,
  base64ToBytes,
  encryptAesGcm,
  decryptAesGcm,
  sha256,
} from '../lib/crypto';

export default function EncryptLabView({ onLogAudit }) {
  const [file, setFile] = useState(null);
  const [keyB64, setKeyB64] = useState(() => bytesToBase64(generateRandomBytes(32)));
  const [aad, setAad] = useState('dept=infosec;v=1');
  const [encData, setEncData] = useState(null);
  const [testLog, setTestLog] = useState([]);
  const [decryptedBytes, setDecryptedBytes] = useState(null);

  const pushLog = (ok, title, detail) => {
    setTestLog((prev) => [{ id: Date.now() + Math.random(), ok, title, detail }, ...prev]);
  };

  const handleGenerateKey = () => {
    setKeyB64(bytesToBase64(generateRandomBytes(32)));
  };

  const handleEncrypt = async () => {
    if (!file) return;
    try {
      const rawKey = base64ToBytes(keyB64.trim());
      if (rawKey.length !== 32) throw new Error('AES-256 requires a 32-byte (44-char Base64) key.');
      const result = await encryptAesGcm(file.bytes, rawKey, aad);
      setEncData(result);
      setDecryptedBytes(null);
      const hash = await sha256(file.bytes);
      pushLog(true, 'Encrypted with AES-256-GCM', `Nonce: ${result.iv} | Original: ${file.size} bytes`);
      await onLogAudit({
        event: 'FILE_ENCRYPTED',
        sender: 'Local Lab',
        receiver: 'Self',
        filename: file.name,
        file_hash: hash,
        cipher: 'AES-256-GCM',
      });
    } catch (err) {
      pushLog(false, 'Encryption Error', err.message);
    }
  };

  const handleDecrypt = async () => {
    if (!encData) return;
    try {
      const rawKey = base64ToBytes(keyB64.trim());
      const plain = await decryptAesGcm(encData, rawKey);
      setDecryptedBytes(plain);
      pushLog(true, 'Decryption & Auth Tag Verified', `Recovered ${plain.byteLength} bytes intact.`);
    } catch {
      pushLog(false, 'Authentication Failed', 'GCM rejected key or AAD/ciphertext.');
    }
  };

  const handleTestWrongKey = async () => {
    if (!encData) return;
    const wrongKey = generateRandomBytes(32);
    try {
      await decryptAesGcm(encData, wrongKey);
      pushLog(false, 'Unexpected Success', 'Wrong key should have failed.');
    } catch {
      pushLog(true, 'Security Test Passed: Wrong Key Rejected', 'AES-GCM authentication tag failed as expected.');
    }
  };

  const handleTestTamper = async () => {
    if (!encData) return;
    const rawKey = base64ToBytes(keyB64.trim());
    const bytes = base64ToBytes(encData.ciphertext);
    bytes[0] ^= 0xff; // Flip first byte
    const tampered = { ...encData, ciphertext: bytesToBase64(bytes) };
    try {
      await decryptAesGcm(tampered, rawKey);
      pushLog(false, 'Unexpected Success', 'Tampered ciphertext should have failed.');
    } catch {
      pushLog(true, 'Security Test Passed: Tampering Detected', 'Flipped 1 byte in ciphertext -> GCM threw auth error.');
    }
  };

  return (
    <div>
      <div className="page-header">
        <h1>Authenticated File Encryption Lab</h1>
        <p>AES-256-GCM encrypts data and attaches a 128-bit authentication tag so any modification is caught.</p>
      </div>

      <div className="grid-2">
        <div className="stack">
          <div className="card stack">
            <div className="card-title">1. Input File & 256-bit Key</div>
            <FileDropzone selectedFile={file} onFileSelected={setFile} />
            <div className="field">
              <label>AES-256 Key (Base64)</label>
              <div className="row">
                <input
                  type="text"
                  className="mono"
                  value={keyB64}
                  onChange={(e) => setKeyB64(e.target.value)}
                  style={{ flex: 1 }}
                />
                <button type="button" className="btn btn-sm" onClick={handleGenerateKey}>
                  <KeyRound size={13} /> New Key
                </button>
                <CopyButton text={keyB64} />
              </div>
            </div>
            <div className="field">
              <label>Associated Authenticated Data (AAD, optional)</label>
              <input type="text" className="mono" value={aad} onChange={(e) => setAad(e.target.value)} />
            </div>
            <div className="row">
              <button type="button" className="btn btn-primary" onClick={handleEncrypt} disabled={!file}>
                <Lock size={14} /> Encrypt File
              </button>
              <button type="button" className="btn" onClick={handleDecrypt} disabled={!encData}>
                <Unlock size={14} /> Decrypt & Verify
              </button>
              {decryptedBytes && file && (
                <button
                  type="button"
                  className="btn btn-success"
                  onClick={() => downloadBytes(decryptedBytes, `decrypted_${file.name}`, file.type)}
                >
                  <Download size={14} /> Save Decrypted
                </button>
              )}
            </div>
          </div>

          <div className="card stack">
            <div className="card-title">Security & Tamper Tests</div>
            <p style={{ margin: 0, fontSize: 12.5, color: 'var(--text-secondary)' }}>
              Verify AEAD guarantees after encrypting a file:
            </p>
            <div className="row">
              <button type="button" className="btn" onClick={handleTestWrongKey} disabled={!encData}>
                <ShieldAlert size={14} /> Test Wrong Key
              </button>
              <button type="button" className="btn btn-danger" onClick={handleTestTamper} disabled={!encData}>
                <ShieldAlert size={14} /> Flip 1 Byte &amp; Decrypt
              </button>
            </div>
          </div>
        </div>

        <div className="stack">
          <div className="card stack">
            <div className="card-title">
              <span>Ciphertext Envelope</span>
              {encData && <CopyButton text={JSON.stringify(encData, null, 2)} label="Copy JSON" />}
            </div>
            {encData ? (
              <div className="kv-grid">
                <span className="kv-key">Algorithm</span>
                <span className="kv-val">{encData.algorithm}</span>
                <span className="kv-key">96-bit Nonce</span>
                <span className="kv-val">{encData.iv}</span>
                <span className="kv-key">Ciphertext</span>
                <span className="kv-val">{encData.ciphertext.slice(0, 140)}...</span>
              </div>
            ) : (
              <div style={{ color: 'var(--text-muted)', fontSize: 13 }}>
                Encrypt a file to inspect its nonce, AAD, and ciphertext.
              </div>
            )}
          </div>

          <div className="card stack">
            <div className="card-title">Verification Log</div>
            {testLog.length === 0 ? (
              <div style={{ color: 'var(--text-muted)', fontSize: 13 }}>No operations run yet.</div>
            ) : (
              <div className="stack" style={{ gap: 8 }}>
                {testLog.map((item) => (
                  <div key={item.id} className={`banner ${item.ok ? 'success' : 'danger'}`}>
                    {item.ok ? <CheckCircle2 size={15} /> : <ShieldAlert size={15} />}
                    <div>
                      <div style={{ fontWeight: 600 }}>{item.title}</div>
                      <div style={{ fontSize: 12, opacity: 0.9 }}>{item.detail}</div>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
