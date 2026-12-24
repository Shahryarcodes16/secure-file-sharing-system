import React, { useState } from 'react';
import { Play, CheckCircle2, AlertTriangle } from 'lucide-react';
import {
  caesarCipher,
  vigenereCipher,
  gcdBigInt,
  modInverseBigInt,
  modExpBigInt,
  generateRsaOaepKeyPair,
  generateEcdsaKeyPair,
  generateRandomBytes,
  encryptAesGcm,
  decryptAesGcm,
  rsaOaepWrap,
  rsaOaepUnwrap,
  signEcdsa,
  verifyEcdsa,
  sha256,
  bytesToHex,
} from '../lib/crypto';
import { SAMPLE_FILE_CONTENT } from './Common';
import AsymmetricMathView from './AsymmetricMathView';

export default function PipelineClassicalView({ onLogAudit }) {
  const [subtab, setSubtab] = useState('pipeline');

  // Pipeline state
  const [steps, setSteps] = useState([]);
  const [running, setRunning] = useState(false);

  // Classical state
  const [plain, setPlain] = useState('Meet at midnight near the library.');
  const [caesarShift, setCaesarShift] = useState(5);
  const [vigKey, setVigKey] = useState('CIPHER');
  const [classicalMode, setClassicalMode] = useState('caesar');
  const [classicalOut, setClassicalOut] = useState('');

  // Math state
  const [gcdA, setGcdA] = useState('48');
  const [gcdB, setGcdB] = useState('18');
  const [invA, setInvA] = useState('7');
  const [invM, setInvM] = useState('26');
  const [expB, setExpB] = useState('7');
  const [expE, setExpE] = useState('13');
  const [expM, setExpM] = useState('17');

  const runPipeline = async () => {
    setRunning(true);
    const log = [];
    const push = (title, detail) => {
      log.push({ title, detail });
      setSteps([...log]);
    };

    try {
      const sampleBytes = new TextEncoder().encode(SAMPLE_FILE_CONTENT);
      const origHash = await sha256(sampleBytes);
      push('1. Original File Hashed (SHA-256)', origHash);

      const bobRsa = await generateRsaOaepKeyPair(2048);
      const aliceEcdsa = await generateEcdsaKeyPair();
      push('2. Key Generation', 'Generated Bob RSA-2048 OAEP keypair + Alice ECDSA P-256 signing keypair.');

      const aesKey = generateRandomBytes(32);
      const enc = await encryptAesGcm(sampleBytes, aesKey, 'Alice->Bob');
      push('3. AES-256-GCM Encryption', `Nonce: ${enc.iv} | Ciphertext length: ${enc.ciphertext.length} chars`);

      const sig = await signEcdsa(aliceEcdsa.privateKey, sampleBytes);
      push('4. ECDSA Digital Signature', `Signature (${sig.length} bytes): ${bytesToHex(sig).slice(0, 48)}...`);

      const wrappedKey = await rsaOaepWrap(bobRsa.publicKey, aesKey);
      push('5. RSA-OAEP Key Wrapping', `Wrapped 256-bit AES key into ${wrappedKey.length} bytes.`);

      await onLogAudit({
        event: 'PIPELINE_SIMULATION',
        sender: 'Alice',
        receiver: 'Bob',
        filename: 'sample.txt',
        file_hash: origHash,
        cipher: 'AES-256-GCM + RSA-OAEP + ECDSA',
      });
      push('6. Blockchain Audit Recorded', 'Appended immutable FILE_SHARE block to audit ledger.');

      const unwrappedKey = await rsaOaepUnwrap(bobRsa.privateKey, wrappedKey);
      const decrypted = await decryptAesGcm(enc, unwrappedKey);
      const recvHash = await sha256(decrypted);
      const sigOk = await verifyEcdsa(aliceEcdsa.publicKey, decrypted, sig);

      push(
        '7. Bob Unwraps, Decrypts & Verifies',
        `SHA-256 Match: ${recvHash === origHash} | ECDSA Signature Valid: ${sigOk}`
      );
    } finally {
      setRunning(false);
    }
  };

  const gcdRes = (() => {
    try {
      return gcdBigInt(gcdA || '0', gcdB || '0');
    } catch {
      return { result: 'Invalid input', steps: [] };
    }
  })();

  const invRes = (() => {
    try {
      const r = modInverseBigInt(invA || '0', invM || '2');
      return r === null ? 'No inverse (not coprime)' : r;
    } catch {
      return 'Invalid input';
    }
  })();

  const expRes = (() => {
    try {
      return modExpBigInt(expB || '0', expE || '0', expM || '2');
    } catch {
      return 'Invalid input';
    }
  })();

  return (
    <div>
      <div className="page-header">
        <h1>End-to-End Pipeline &amp; Crypto Lab</h1>
        <p>Run the complete Alice → Bob cryptographic workflow or explore classical ciphers and modular arithmetic.</p>
      </div>

      <div className="segmented">
        <button type="button" className={subtab === 'pipeline' ? 'active' : ''} onClick={() => setSubtab('pipeline')}>
          End-to-End Pipeline
        </button>
        <button type="button" className={subtab === 'asymmetric' ? 'active' : ''} onClick={() => setSubtab('asymmetric')}>
          RSA, ElGamal, DH &amp; ECC
        </button>
        <button type="button" className={subtab === 'classical' ? 'active' : ''} onClick={() => setSubtab('classical')}>
          Classical Ciphers &amp; Math
        </button>
      </div>

      {subtab === 'asymmetric' ? (
        <AsymmetricMathView />
      ) : subtab === 'pipeline' ? (
        <div className="card stack">
          <div className="card-title">
            <span>Alice → Bob Complete Cryptographic Workflow</span>
            <button type="button" className="btn btn-primary" onClick={runPipeline} disabled={running}>
              <Play size={14} /> {running ? 'Running...' : 'Run Full Workflow'}
            </button>
          </div>
          {steps.length === 0 ? (
            <div style={{ color: 'var(--text-muted)', fontSize: 13 }}>
              Click &ldquo;Run Full Workflow&rdquo; to execute SHA-256 hashing, AES-256-GCM encryption, ECDSA signing, RSA-OAEP key wrapping, audit logging, and receiver verification.
            </div>
          ) : (
            <div className="stack" style={{ gap: 8 }}>
              {steps.map((s, idx) => (
                <div key={idx} className="banner success">
                  <CheckCircle2 size={15} style={{ flexShrink: 0, marginTop: 2 }} />
                  <div>
                    <div style={{ fontWeight: 600 }}>{s.title}</div>
                    <div className="mono" style={{ fontSize: 11.5, wordBreak: 'break-all' }}>{s.detail}</div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      ) : (
        <div className="grid-2">
          <div className="card stack">
            <div className="card-title">Classical Ciphers (Educational Only)</div>
            <div className="banner warning">
              <AlertTriangle size={15} style={{ flexShrink: 0 }} />
              <span>Classical ciphers are vulnerable to frequency analysis and are never used for file protection.</span>
            </div>
            <div className="field">
              <label>Input Text</label>
              <textarea rows={3} value={plain} onChange={(e) => setPlain(e.target.value)} />
            </div>
            <div className="grid-2">
              <div className="field">
                <label>Cipher</label>
                <select value={classicalMode} onChange={(e) => setClassicalMode(e.target.value)}>
                  <option value="caesar">Caesar Cipher</option>
                  <option value="vigenere">Vigenère Cipher</option>
                </select>
              </div>
              {classicalMode === 'caesar' ? (
                <div className="field">
                  <label>Shift ({caesarShift})</label>
                  <input
                    type="number"
                    min={1}
                    max={25}
                    value={caesarShift}
                    onChange={(e) => setCaesarShift(Number(e.target.value))}
                  />
                </div>
              ) : (
                <div className="field">
                  <label>Keyword</label>
                  <input type="text" value={vigKey} onChange={(e) => setVigKey(e.target.value)} />
                </div>
              )}
            </div>
            <div className="row">
              <button
                type="button"
                className="btn btn-primary"
                onClick={() =>
                  setClassicalOut(
                    classicalMode === 'caesar'
                      ? caesarCipher(plain, caesarShift, false)
                      : vigenereCipher(plain, vigKey, false)
                  )
                }
              >
                Encrypt
              </button>
              <button
                type="button"
                className="btn"
                onClick={() =>
                  setClassicalOut(
                    classicalMode === 'caesar'
                      ? caesarCipher(classicalOut || plain, caesarShift, true)
                      : vigenereCipher(classicalOut || plain, vigKey, true)
                  )
                }
              >
                Decrypt
              </button>
            </div>
            {classicalOut && <div className="code-box">{classicalOut}</div>}
          </div>

          <div className="card stack">
            <div className="card-title">Cryptographic Modular Arithmetic</div>
            <div className="field">
              <label>Euclidean GCD(a, b) = {gcdRes.result}</label>
              <div className="grid-2">
                <input type="number" value={gcdA} onChange={(e) => setGcdA(e.target.value)} />
                <input type="number" value={gcdB} onChange={(e) => setGcdB(e.target.value)} />
              </div>
              {gcdRes.steps.length > 0 && (
                <div className="code-box" style={{ fontSize: 11.5 }}>{gcdRes.steps.join('\n')}</div>
              )}
            </div>

            <div className="field">
              <label>Modular Inverse: a⁻¹ mod m = {invRes}</label>
              <div className="grid-2">
                <input type="number" value={invA} onChange={(e) => setInvA(e.target.value)} placeholder="a" />
                <input type="number" value={invM} onChange={(e) => setInvM(e.target.value)} placeholder="m" />
              </div>
            </div>

            <div className="field">
              <label>Modular Exponentiation: base^exp mod m = {expRes}</label>
              <div className="grid-3">
                <input type="number" value={expB} onChange={(e) => setExpB(e.target.value)} placeholder="base" />
                <input type="number" value={expE} onChange={(e) => setExpE(e.target.value)} placeholder="exp" />
                <input type="number" value={expM} onChange={(e) => setExpM(e.target.value)} placeholder="mod" />
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
