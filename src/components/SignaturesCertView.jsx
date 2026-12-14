import React, { useState } from 'react';
import { FileSignature, Award, CheckCircle2, ShieldAlert, RefreshCw } from 'lucide-react';
import { FileDropzone, CopyButton } from './Common';
import {
  generateEcdsaKeyPair,
  signEcdsa,
  verifyEcdsa,
  createIdentityCertificate,
  verifyIdentityCertificate,
  bytesToBase64,
  base64ToBytes,
} from '../lib/crypto';

export default function SignaturesCertView({ ecdsaKeys, setEcdsaKeys }) {
  const [commonName, setCommonName] = useState('Alice (Sender)');
  const [organization, setOrganization] = useState('VaultShare PKI');
  const [cert, setCert] = useState(null);
  const [certCheck, setCertCheck] = useState(null);

  const [file, setFile] = useState(null);
  const [signatureB64, setSignatureB64] = useState('');
  const [sigCheck, setSigCheck] = useState(null);

  const handleRotate = async () => {
    const pair = await generateEcdsaKeyPair();
    setEcdsaKeys(pair);
    setCert(null);
    setCertCheck(null);
    setSignatureB64('');
    setSigCheck(null);
  };

  const handleIssueCert = async () => {
    if (!ecdsaKeys) return;
    const issued = await createIdentityCertificate({
      commonName,
      organization,
      daysValid: 365,
      keyPair: ecdsaKeys,
    });
    setCert(issued);
    setCertCheck(await verifyIdentityCertificate(issued));
  };

  const handleSignFile = async () => {
    if (!file || !ecdsaKeys) return;
    const sig = await signEcdsa(ecdsaKeys.privateKey, file.bytes);
    setSignatureB64(bytesToBase64(sig));
    setSigCheck(null);
  };

  const handleVerifyFile = async (tamper = false) => {
    if (!file || !ecdsaKeys || !signatureB64) return;
    const data = tamper ? new Uint8Array([...file.bytes, 0x21]) : file.bytes;
    const ok = await verifyEcdsa(ecdsaKeys.publicKey, data, base64ToBytes(signatureB64));
    setSigCheck({
      ok,
      msg: ok
        ? 'ECDSA-P256 signature is valid. Sender authenticity & data integrity confirmed.'
        : tamper
        ? 'Tamper Test Passed: Appending 1 byte invalidated the digital signature!'
        : 'Signature verification failed.',
    });
  };

  return (
    <div>
      <div className="page-header">
        <h1>Digital Signatures &amp; Identity Certificate</h1>
        <p>Sign files with ECDSA P-256 and issue a verifiable self-signed identity certificate.</p>
      </div>

      <div className="grid-2">
        <div className="card stack">
          <div className="card-title">
            <span>Identity Certificate (ECDSA P-256)</span>
            <button type="button" className="btn btn-sm" onClick={handleRotate}>
              <RefreshCw size={13} /> New Identity Key
            </button>
          </div>
          <div className="grid-2">
            <div className="field">
              <label>Common Name (CN)</label>
              <input type="text" value={commonName} onChange={(e) => setCommonName(e.target.value)} />
            </div>
            <div className="field">
              <label>Organization (O)</label>
              <input type="text" value={organization} onChange={(e) => setOrganization(e.target.value)} />
            </div>
          </div>
          <button type="button" className="btn btn-primary" onClick={handleIssueCert}>
            <Award size={14} /> Issue Self-Signed Certificate
          </button>

          {cert && (
            <div className="stack" style={{ gap: 10 }}>
              {certCheck && (
                <div className={`banner ${certCheck.valid ? 'success' : 'danger'}`}>
                  <CheckCircle2 size={15} />
                  <span>{certCheck.reason}</span>
                </div>
              )}
              <div className="kv-grid">
                <span className="kv-key">Serial</span>
                <span className="kv-val">{cert.serialNumber}</span>
                <span className="kv-key">Subject</span>
                <span className="kv-val">CN={cert.subject.CN}, O={cert.subject.O}</span>
                <span className="kv-key">Valid Until</span>
                <span className="kv-val">{new Date(cert.notAfter).toLocaleDateString()}</span>
                <span className="kv-key">Fingerprint</span>
                <span className="kv-val">{cert.publicKeyFingerprint}</span>
              </div>
              <CopyButton text={JSON.stringify(cert, null, 2)} label="Copy Certificate JSON" />
            </div>
          )}
        </div>

        <div className="card stack">
          <div className="card-title">File Signing &amp; Tamper Check</div>
          <FileDropzone selectedFile={file} onFileSelected={setFile} />
          <div className="row">
            <button type="button" className="btn btn-primary" onClick={handleSignFile} disabled={!file}>
              <FileSignature size={14} /> Sign File
            </button>
            <button type="button" className="btn" onClick={() => handleVerifyFile(false)} disabled={!signatureB64}>
              Verify Signature
            </button>
            <button type="button" className="btn btn-danger" onClick={() => handleVerifyFile(true)} disabled={!signatureB64}>
              <ShieldAlert size={14} /> Tamper Test
            </button>
          </div>
          {signatureB64 && (
            <div className="field">
              <label style={{ display: 'flex', justifyContent: 'space-between' }}>
                <span>ECDSA Signature (Base64)</span>
                <CopyButton text={signatureB64} />
              </label>
              <div className="code-box">{signatureB64}</div>
            </div>
          )}
          {sigCheck && (
            <div className={`banner ${sigCheck.ok ? 'success' : 'danger'}`}>
              {sigCheck.ok ? <CheckCircle2 size={15} /> : <ShieldAlert size={15} />}
              <span>{sigCheck.msg}</span>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
