import React, { useRef, useState } from 'react';
import { RefreshCw, Key, ArrowLeftRight, CheckCircle2, AlertTriangle, Download, Upload } from 'lucide-react';
import { CopyButton, downloadBytes } from './Common';
import {
  generateRsaOaepKeyPair,
  generateEcdhKeyPair,
  generateEcdsaKeyPair,
  importRsaOaepPublicKey,
  importRsaOaepPrivateKey,
  importEcdhPublicKey,
  importEcdhPrivateKey,
  importEcdsaPublicKey,
  importEcdsaPrivateKey,
  deriveEcdhAesKey,
  rsaOaepWrap,
  rsaOaepUnwrap,
  generateRandomBytes,
  bytesToBase64,
  base64ToBytes,
  bytesToHex,
} from '../lib/crypto';

export default function KeyVaultView({
  rsaKeys,
  setRsaKeys,
  ecdhKeys,
  setEcdhKeys,
  ecdsaKeys,
  setEcdsaKeys,
}) {
  const importInputRef = useRef(null);
  const [keyringMsg, setKeyringMsg] = useState(null);
  const [wrappedB64, setWrappedB64] = useState('');
  const [sessionKeyB64, setSessionKeyB64] = useState('');
  const [rsaStatus, setRsaStatus] = useState(null);

  const [peerEcdh, setPeerEcdh] = useState(null);
  const [ecdhResult, setEcdhResult] = useState(null);

  const rotateRsa = async () => {
    const pair = await generateRsaOaepKeyPair(2048);
    setRsaKeys(pair);
    setWrappedB64('');
    setRsaStatus(null);
  };

  const rotateEcdh = async () => {
    const pair = await generateEcdhKeyPair();
    setEcdhKeys(pair);
    setEcdhResult(null);
  };

  const testRsaWrapUnwrap = async () => {
    if (!rsaKeys) return;
    const rawAes = generateRandomBytes(32);
    const wrapped = await rsaOaepWrap(rsaKeys.publicKey, rawAes);
    const unwrapped = await rsaOaepUnwrap(rsaKeys.privateKey, wrapped);
    const match = bytesToHex(rawAes) === bytesToHex(unwrapped);
    setSessionKeyB64(bytesToBase64(rawAes));
    setWrappedB64(bytesToBase64(wrapped));
    setRsaStatus({
      ok: match,
      msg: match
        ? 'RSA-OAEP wrapped 256-bit AES key and unwrapped it identically.'
        : 'Unwrapped key mismatch.',
    });
  };

  const runEcdhAgreement = async () => {
    if (!ecdhKeys) return;
    const bob = await generateEcdhKeyPair();
    setPeerEcdh(bob);
    const aliceDerived = await deriveEcdhAesKey(ecdhKeys.privateKey, bob.publicKey);
    const bobDerived = await deriveEcdhAesKey(bob.privateKey, ecdhKeys.publicKey);
    const match =
      bytesToHex(aliceDerived.derivedKeyBytes) === bytesToHex(bobDerived.derivedKeyBytes);
    setEcdhResult({
      match,
      sharedSecretHex: aliceDerived.sharedSecretHex,
      aliceAes: bytesToBase64(aliceDerived.derivedKeyBytes),
      bobAes: bytesToBase64(bobDerived.derivedKeyBytes),
    });
  };

  const handleExportKeyring = () => {
    if (!rsaKeys || !ecdhKeys || !ecdsaKeys) return;
    const payload = JSON.stringify(
      {
        version: 1,
        exportedAt: new Date().toISOString(),
        rsa: { pubPem: rsaKeys.pubPem, privPem: rsaKeys.privPem },
        ecdh: { pubPem: ecdhKeys.pubPem, privPem: ecdhKeys.privPem },
        ecdsa: { pubPem: ecdsaKeys.pubPem, privPem: ecdsaKeys.privPem },
      },
      null,
      2
    );
    downloadBytes(new TextEncoder().encode(payload), 'vaultshare-keyring.json', 'application/json');
    setKeyringMsg({ ok: true, text: 'Exported RSA, ECDH, and ECDSA keys to vaultshare-keyring.json.' });
  };

  const handleImportKeyring = async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const parsed = JSON.parse(await file.text());
      const [rsaPub, rsaPriv, ecdhPub, ecdhPriv, ecdsaPub, ecdsaPriv] = await Promise.all([
        importRsaOaepPublicKey(parsed.rsa.pubPem),
        importRsaOaepPrivateKey(parsed.rsa.privPem),
        importEcdhPublicKey(parsed.ecdh.pubPem),
        importEcdhPrivateKey(parsed.ecdh.privPem),
        importEcdsaPublicKey(parsed.ecdsa.pubPem),
        importEcdsaPrivateKey(parsed.ecdsa.privPem),
      ]);
      setRsaKeys({ publicKey: rsaPub, privateKey: rsaPriv, pubPem: parsed.rsa.pubPem, privPem: parsed.rsa.privPem });
      setEcdhKeys({ publicKey: ecdhPub, privateKey: ecdhPriv, pubPem: parsed.ecdh.pubPem, privPem: parsed.ecdh.privPem });
      setEcdsaKeys?.({ publicKey: ecdsaPub, privateKey: ecdsaPriv, pubPem: parsed.ecdsa.pubPem, privPem: parsed.ecdsa.privPem });
      setKeyringMsg({ ok: true, text: 'Imported and activated keyring from file.' });
    } catch {
      setKeyringMsg({ ok: false, text: 'Invalid keyring JSON file.' });
    }
    e.target.value = '';
  };

  const handleResetAllKeys = async () => {
    const [rsa, ecdh, ecdsa] = await Promise.all([
      generateRsaOaepKeyPair(2048),
      generateEcdhKeyPair(),
      generateEcdsaKeyPair(),
    ]);
    setRsaKeys(rsa);
    setEcdhKeys(ecdh);
    setEcdsaKeys?.(ecdsa);
    setWrappedB64('');
    setRsaStatus(null);
    setEcdhResult(null);
    setKeyringMsg({ ok: true, text: 'Generated fresh RSA-2048, ECDH-P256, and ECDSA-P256 keys.' });
  };

  return (
    <div>
      <div className="page-header">
        <h1>Key Vault &amp; Key Exchange</h1>
        <p>Manage persistent RSA-2048 (OAEP) key wrapping and ECDH (P-256) + HKDF key agreement.</p>
      </div>

      <div className="row" style={{ marginBottom: 16 }}>
        <button type="button" className="btn btn-primary" onClick={handleExportKeyring}>
          <Download size={14} /> Export Keyring (.json)
        </button>
        <button type="button" className="btn" onClick={() => importInputRef.current?.click()}>
          <Upload size={14} /> Import Keyring (.json)
        </button>
        <input
          ref={importInputRef}
          type="file"
          accept=".json"
          style={{ display: 'none' }}
          onChange={handleImportKeyring}
        />
        <button type="button" className="btn" onClick={handleResetAllKeys}>
          <RefreshCw size={14} /> Regenerate All Keys
        </button>
      </div>

      {keyringMsg && (
        <div className={`banner ${keyringMsg.ok ? 'success' : 'danger'}`} style={{ marginBottom: 16 }}>
          {keyringMsg.ok ? <CheckCircle2 size={15} /> : <AlertTriangle size={15} />}
          <span>{keyringMsg.text}</span>
        </div>
      )}

      <div className="grid-2">
        <div className="card stack">
          <div className="card-title">
            <span>RSA-2048 OAEP Keypair</span>
            <button type="button" className="btn btn-sm" onClick={rotateRsa}>
              <RefreshCw size={13} /> Rotate RSA
            </button>
          </div>
          {rsaKeys && (
            <>
              <div className="field">
                <label style={{ display: 'flex', justifyContent: 'space-between' }}>
                  <span>Public Key (SPKI PEM)</span>
                  <CopyButton text={rsaKeys.pubPem} label="Copy Public" />
                </label>
                <textarea rows={5} readOnly className="mono" value={rsaKeys.pubPem} />
              </div>
              <div className="field">
                <label style={{ display: 'flex', justifyContent: 'space-between' }}>
                  <span>Private Key (PKCS#8 PEM)</span>
                  <CopyButton text={rsaKeys.privPem} label="Copy Private" />
                </label>
                <textarea rows={4} readOnly className="mono" value={rsaKeys.privPem} />
              </div>
              <button type="button" className="btn btn-primary" onClick={testRsaWrapUnwrap}>
                <Key size={14} /> Wrap &amp; Unwrap 256-bit Session Key
              </button>
              {rsaStatus && (
                <div className={`banner ${rsaStatus.ok ? 'success' : 'danger'}`}>
                  {rsaStatus.ok ? <CheckCircle2 size={15} /> : <AlertTriangle size={15} />}
                  <div>
                    <div style={{ fontWeight: 600 }}>{rsaStatus.msg}</div>
                    <div className="mono" style={{ fontSize: 11, marginTop: 4 }}>
                      AES Key: {sessionKeyB64}
                    </div>
                    <div className="mono" style={{ fontSize: 11 }}>
                      Wrapped ({base64ToBytes(wrappedB64).length} B): {wrappedB64.slice(0, 64)}...
                    </div>
                  </div>
                </div>
              )}
            </>
          )}
        </div>

        <div className="card stack">
          <div className="card-title">
            <span>ECDH (P-256) + HKDF Key Agreement</span>
            <button type="button" className="btn btn-sm" onClick={rotateEcdh}>
              <RefreshCw size={13} /> Rotate ECC
            </button>
          </div>
          {ecdhKeys && (
            <>
              <div className="field">
                <label style={{ display: 'flex', justifyContent: 'space-between' }}>
                  <span>Your ECC Public Key (Alice)</span>
                  <CopyButton text={ecdhKeys.pubPem} label="Copy Public" />
                </label>
                <textarea rows={4} readOnly className="mono" value={ecdhKeys.pubPem} />
              </div>
              <button type="button" className="btn btn-primary" onClick={runEcdhAgreement}>
                <ArrowLeftRight size={14} /> Simulate Peer (Bob) &amp; Derive Shared AES Key
              </button>
              {ecdhResult && (
                <div className="stack" style={{ gap: 8 }}>
                  <div className={`banner ${ecdhResult.match ? 'success' : 'danger'}`}>
                    <CheckCircle2 size={15} />
                    <span>
                      {ecdhResult.match
                        ? 'Both parties independently derived the exact same 256-bit AES key via HKDF-SHA256.'
                        : 'Key agreement mismatch.'}
                    </span>
                  </div>
                  <div className="kv-grid">
                    <span className="kv-key">ECDH Secret</span>
                    <span className="kv-val">{ecdhResult.sharedSecretHex}</span>
                    <span className="kv-key">Alice HKDF Key</span>
                    <span className="kv-val">{ecdhResult.aliceAes}</span>
                    <span className="kv-key">Bob HKDF Key</span>
                    <span className="kv-val">{ecdhResult.bobAes}</span>
                  </div>
                  {peerEcdh && (
                    <div className="field">
                      <label>Generated Peer Public Key (Bob)</label>
                      <textarea rows={3} readOnly className="mono" value={peerEcdh.pubPem} />
                    </div>
                  )}
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
}
