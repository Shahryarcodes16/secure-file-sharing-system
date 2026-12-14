import React, { useEffect, useState } from 'react';
import { CheckCircle2, XCircle, Hash } from 'lucide-react';
import { FileDropzone, CopyButton } from './Common';
import { sha256, sha512, hexToBytes } from '../lib/crypto';

function bitDifferencePercent(hexA, hexB) {
  if (!hexA || !hexB || hexA.length !== hexB.length) return 0;
  const a = hexToBytes(hexA);
  const b = hexToBytes(hexB);
  let diffBits = 0;
  for (let i = 0; i < a.length; i++) {
    let x = a[i] ^ b[i];
    while (x) {
      diffBits += x & 1;
      x >>= 1;
    }
  }
  return ((diffBits / (a.length * 8)) * 100).toFixed(1);
}

export default function IntegrityHashView() {
  const [fileA, setFileA] = useState(null);
  const [hashA256, setHashA256] = useState('');
  const [hashA512, setHashA512] = useState('');

  const [fileB, setFileB] = useState(null);
  const [expectedHash, setExpectedHash] = useState('');

  // Avalanche demo
  const [text1, setText1] = useState('Transfer $1000 to Alice');
  const [text2, setText2] = useState('Transfer $1000 to Bob');
  const [av1, setAv1] = useState('');
  const [av2, setAv2] = useState('');

  useEffect(() => {
    (async () => {
      setAv1(await sha256(text1));
      setAv2(await sha256(text2));
    })();
  }, [text1, text2]);

  const handleFileA = async (f) => {
    setFileA(f);
    setHashA256(await sha256(f.bytes));
    setHashA512(await sha512(f.bytes));
  };

  const handleFileB = async (f) => {
    setFileB(f);
    setExpectedHash(await sha256(f.bytes));
  };

  const normalizedExpected = expectedHash.trim().toLowerCase();
  const isMatch = hashA256 && normalizedExpected && hashA256 === normalizedExpected;
  const hasComparison = Boolean(hashA256 && normalizedExpected);

  return (
    <div>
      <div className="page-header">
        <h1>Integrity &amp; Hash Inspector</h1>
        <p>Compute SHA-256 / SHA-512 checksums, compare files, and observe the cryptographic avalanche effect.</p>
      </div>

      <div className="grid-2">
        <div className="card stack">
          <div className="card-title">Primary File Checksum</div>
          <FileDropzone selectedFile={fileA} onFileSelected={handleFileA} />
          {hashA256 && (
            <div className="stack" style={{ gap: 8 }}>
              <div className="field">
                <label>SHA-256 (256-bit)</label>
                <div className="row">
                  <input type="text" readOnly className="mono" value={hashA256} style={{ flex: 1 }} />
                  <CopyButton text={hashA256} />
                </div>
              </div>
              <div className="field">
                <label>SHA-512 (512-bit)</label>
                <div className="row">
                  <input type="text" readOnly className="mono" value={hashA512} style={{ flex: 1 }} />
                  <CopyButton text={hashA512} />
                </div>
              </div>
            </div>
          )}
        </div>

        <div className="card stack">
          <div className="card-title">Compare Against File or Expected SHA-256</div>
          <FileDropzone
            selectedFile={fileB}
            onFileSelected={handleFileB}
            title="Drop second file to compare"
            showSampleButton={false}
          />
          <div className="field">
            <label>Or Paste Expected SHA-256</label>
            <input
              type="text"
              className="mono"
              placeholder="64-character hex digest..."
              value={expectedHash}
              onChange={(e) => setExpectedHash(e.target.value)}
            />
          </div>
          {hasComparison && (
            <div className={`banner ${isMatch ? 'success' : 'danger'}`}>
              {isMatch ? <CheckCircle2 size={16} /> : <XCircle size={16} />}
              <div>
                <div style={{ fontWeight: 600 }}>
                  {isMatch ? 'Integrity Verified — Hashes Match' : 'Mismatch — File Differs'}
                </div>
                {!isMatch && hashA256.length === normalizedExpected.length && (
                  <div style={{ fontSize: 12 }}>
                    Bit difference: {bitDifferencePercent(hashA256, normalizedExpected)}% of 256 bits differ.
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      </div>

      <div className="card stack" style={{ marginTop: 16 }}>
        <div className="card-title">
          <span>Avalanche Effect Visualizer</span>
          <span className="badge">
            <Hash size={12} /> {bitDifferencePercent(av1, av2)}% bits flipped
          </span>
        </div>
        <div className="grid-2">
          <div className="field">
            <label>Input A</label>
            <input type="text" value={text1} onChange={(e) => setText1(e.target.value)} />
            <div className="code-box" style={{ fontSize: 11.5 }}>{av1}</div>
          </div>
          <div className="field">
            <label>Input B (change 1 character)</label>
            <input type="text" value={text2} onChange={(e) => setText2(e.target.value)} />
            <div className="code-box" style={{ fontSize: 11.5 }}>{av2}</div>
          </div>
        </div>
      </div>
    </div>
  );
}
