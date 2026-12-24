import React, { useEffect, useState } from 'react';
import QRCode from 'qrcode';
import {
  Send,
  Download,
  ShieldCheck,
  AlertTriangle,
  Link as LinkIcon,
  QrCode,
  FileCheck,
  Lock,
  Unlock,
  Eye,
  EyeOff,
  Wand2,
  Files,
  FileText,
  Trash2,
} from 'lucide-react';
import { FileDropzone, CopyButton, downloadBytes } from './Common';
import { formatBytes, sha256 } from '../lib/crypto';
import {
  createSharePackage,
  openSharePackage,
  decodeShareLinkHash,
  packFilesBundle,
  BUNDLE_MIME,
  NOTE_MIME,
  MAX_LINK_BYTES,
  MIN_PASSPHRASE_LENGTH,
  evaluatePassphraseStrength,
  generateStrongPassphrase,
} from '../lib/sharePackage';

export default function ShareReceiveView({
  rsaKeys,
  ecdsaKeys,
  onLogAudit,
  initialPackageFromUrl,
  onClearUrlPackage,
}) {
  const [tab, setTab] = useState(initialPackageFromUrl ? 'receive' : 'send');

  // Send state
  const [payloadKind, setPayloadKind] = useState('files'); // 'files' | 'note'
  const [sendFiles, setSendFiles] = useState([]);
  const [secretNote, setSecretNote] = useState('');
  const [noteTitle, setNoteTitle] = useState('secret-note.txt');
  const [sendHash, setSendHash] = useState('');
  const [mode, setMode] = useState('passphrase');
  const [passphrase, setPassphrase] = useState('');
  const [showPassphrase, setShowPassphrase] = useState(false);
  const [recipientRsaPub, setRecipientRsaPub] = useState('');
  const [senderName, setSenderName] = useState('Alice');
  const [recipientName, setRecipientName] = useState('Bob');
  const [expiryHours, setExpiryHours] = useState(24);
  const [signPackage, setSignPackage] = useState(true);
  const [sendResult, setSendResult] = useState(null);
  const [qrDataUrl, setQrDataUrl] = useState('');
  const [sendError, setSendError] = useState('');
  const [busySend, setBusySend] = useState(false);

  // Receive state
  const [recvPackage, setRecvPackage] = useState(initialPackageFromUrl || null);
  const [recvFileName, setRecvFileName] = useState(
    initialPackageFromUrl ? 'Shared Link Payload' : ''
  );
  const [recvPassphrase, setRecvPassphrase] = useState('');
  const [recvRawKey, setRecvRawKey] = useState('');
  const [recvRsaPriv, setRecvRsaPriv] = useState('');
  const [recvResult, setRecvResult] = useState(null);
  const [recvError, setRecvError] = useState('');
  const [busyRecv, setBusyRecv] = useState(false);

  useEffect(() => {
    if (initialPackageFromUrl) {
      setTab('receive');
      setRecvPackage(initialPackageFromUrl);
      setRecvFileName('Shared Link Payload');
      setRecvResult(null);
      setRecvError('');
    }
  }, [initialPackageFromUrl]);

  useEffect(() => {
    if (rsaKeys?.pubPem && !recipientRsaPub) {
      setRecipientRsaPub(rsaKeys.pubPem);
    }
    if (rsaKeys?.privPem && !recvRsaPriv) {
      setRecvRsaPriv(rsaKeys.privPem);
    }
  }, [rsaKeys]);

  const handleSelectSendFiles = async (files) => {
    setSendFiles(files);
    setSendResult(null);
    setSendError('');
    setQrDataUrl('');
    if (files.length === 1) {
      setSendHash(await sha256(files[0].bytes));
    } else if (files.length > 1) {
      const combined = await packFilesBundle(files);
      setSendHash(await sha256(combined));
    } else {
      setSendHash('');
    }
  };

  const handleRemoveSendFile = async (idx) => {
    const next = sendFiles.filter((_, i) => i !== idx);
    await handleSelectSendFiles(next);
  };

  const handleCreateShare = async () => {
    let targetBytes;
    let targetName;
    let targetMime;

    if (payloadKind === 'note') {
      if (!secretNote.trim()) {
        setSendError('Enter a secret note or message to encrypt.');
        return;
      }
      targetBytes = new TextEncoder().encode(secretNote);
      targetName = (noteTitle || 'secret-note.txt').trim();
      targetMime = NOTE_MIME;
    } else {
      if (sendFiles.length === 0) {
        setSendError('Select at least one file first.');
        return;
      }
      if (sendFiles.length === 1) {
        targetBytes = sendFiles[0].bytes;
        targetName = sendFiles[0].name;
        targetMime = sendFiles[0].type;
      } else {
        targetBytes = await packFilesBundle(sendFiles);
        targetName = `bundle-${sendFiles.length}-files.vaultbundle`;
        targetMime = BUNDLE_MIME;
      }
    }

    setBusySend(true);
    setSendError('');
    setQrDataUrl('');
    try {
      const res = await createSharePackage({
        fileBytes: targetBytes,
        fileName: targetName,
        mimeType: targetMime,
        mode,
        passphrase,
        recipientRsaPubPem: recipientRsaPub,
        senderName: senderName.trim() || 'Alice',
        recipientName: recipientName.trim() || 'Bob',
        expiresInHours: Number(expiryHours),
        signingKeyPair: signPackage ? ecdsaKeys : null,
      });
      setSendResult({ ...res, targetName });
      if (res.shareLink) {
        const qr = await QRCode.toDataURL(res.shareLink, {
          width: 180,
          margin: 1,
          color: { dark: '#0d1117', light: '#ffffff' },
        });
        setQrDataUrl(qr);
      }
      await onLogAudit({
        event: payloadKind === 'note' ? 'NOTE_SHARE' : sendFiles.length > 1 ? 'BUNDLE_SHARE' : 'FILE_SHARE',
        sender: senderName.trim() || 'Alice',
        receiver: recipientName.trim() || 'Bob',
        filename: targetName,
        file_hash: res.originalHash,
        cipher: mode === 'rsa-oaep' ? 'AES-256-GCM + RSA-OAEP' : 'AES-256-GCM',
      });
    } catch (err) {
      setSendError(err.message || 'Failed to package payload.');
    } finally {
      setBusySend(false);
    }
  };

  const handleSelectRecvFile = async (file) => {
    setRecvError('');
    setRecvResult(null);
    try {
      const text = new TextDecoder().decode(file.bytes);
      const parsed = JSON.parse(text);
      setRecvPackage(parsed);
      setRecvFileName(file.name);
      if (onClearUrlPackage) onClearUrlPackage();
    } catch {
      setRecvError('Selected file is not a valid .vaultshare JSON package.');
      setRecvPackage(null);
    }
  };

  const handleOpenLinkPaste = (val) => {
    setRecvError('');
    try {
      const pkg = decodeShareLinkHash(val);
      if (pkg) {
        setRecvPackage(pkg);
        setRecvFileName('Pasted Share Link');
        setRecvResult(null);
      }
    } catch {
      setRecvError('Could not decode pasted share link.');
    }
  };

  const handleDecryptPackage = async () => {
    if (!recvPackage) return;
    setBusyRecv(true);
    setRecvError('');
    setRecvResult(null);
    try {
      const out = await openSharePackage({
        packageObj: recvPackage,
        passphrase: recvPassphrase,
        rawKeyBase64: recvRawKey,
        recipientRsaPrivPem: recvRsaPriv,
      });
      setRecvResult(out);
      await onLogAudit({
        event: 'FILE_RECEIVED',
        sender: out.sender,
        receiver: out.recipient,
        filename: out.fileName,
        file_hash: out.computedHash,
        cipher: recvPackage.mode,
      });
    } catch (err) {
      setRecvError(err.message || 'Decryption failed.');
    } finally {
      setBusyRecv(false);
    }
  };

  const previewText =
    recvResult &&
    (recvResult.mimeType.startsWith('text/') || recvResult.fileName.endsWith('.txt') || recvResult.fileName.endsWith('.md') || recvResult.fileName.endsWith('.json'))
      ? new TextDecoder().decode(recvResult.plainBytes.slice(0, 4000))
      : null;

  return (
    <div>
      <div className="page-header">
        <h1>Secure File Sharing</h1>
        <p>
          End-to-end encrypted file packaging in your browser. Files are encrypted with AES-256-GCM before leaving your device.
        </p>
      </div>

      <div className="segmented">
        <button type="button" className={tab === 'send' ? 'active' : ''} onClick={() => setTab('send')}>
          <Send size={14} /> Send & Encrypt
        </button>
        <button type="button" className={tab === 'receive' ? 'active' : ''} onClick={() => setTab('receive')}>
          <Download size={14} /> Receive & Decrypt
        </button>
      </div>

      {tab === 'send' ? (
        <div className="grid-2">
          <div className="stack">
            <div className="card stack">
              <div className="card-title">
                <span>1. Choose Payload</span>
                <div className="segmented" style={{ marginBottom: 0 }}>
                  <button
                    type="button"
                    className={payloadKind === 'files' ? 'active' : ''}
                    onClick={() => {
                      setPayloadKind('files');
                      setSendResult(null);
                    }}
                  >
                    <Files size={13} /> File(s)
                  </button>
                  <button
                    type="button"
                    className={payloadKind === 'note' ? 'active' : ''}
                    onClick={() => {
                      setPayloadKind('note');
                      setSendResult(null);
                    }}
                  >
                    <FileText size={13} /> Secret Note
                  </button>
                </div>
              </div>

              {payloadKind === 'files' ? (
                <>
                  <FileDropzone
                    multiple
                    selectedFiles={sendFiles}
                    onFilesSelected={handleSelectSendFiles}
                    title="Drop one or multiple files here, or click to browse"
                    subtitle="Multiple files are automatically bundled into an encrypted .vaultshare archive"
                  />
                  {sendFiles.length > 0 && (
                    <div className="stack" style={{ gap: 6 }}>
                      {sendFiles.map((f, idx) => (
                        <div
                          key={`${f.name}-${idx}`}
                          className="row"
                          style={{
                            justifyContent: 'space-between',
                            padding: '6px 10px',
                            border: '1px solid var(--border)',
                            borderRadius: 6,
                            background: 'var(--bg-canvas)',
                          }}
                        >
                          <span className="mono" style={{ fontSize: 12 }}>
                            {f.name} ({formatBytes(f.size)})
                          </span>
                          <button
                            type="button"
                            className="btn btn-sm"
                            onClick={() => handleRemoveSendFile(idx)}
                            title="Remove file"
                          >
                            <Trash2 size={12} />
                          </button>
                        </div>
                      ))}
                    </div>
                  )}
                  {sendHash && (
                    <div className="banner">
                      <FileCheck size={16} style={{ flexShrink: 0, marginTop: 2 }} />
                      <div style={{ minWidth: 0 }}>
                        <div style={{ fontWeight: 500 }}>SHA-256 Fingerprint</div>
                        <div className="mono" style={{ fontSize: 11.5, wordBreak: 'break-all', color: 'var(--text-secondary)' }}>
                          {sendHash}
                        </div>
                      </div>
                    </div>
                  )}
                </>
              ) : (
                <div className="stack" style={{ gap: 10 }}>
                  <div className="field">
                    <label>Note Filename</label>
                    <input
                      type="text"
                      value={noteTitle}
                      onChange={(e) => setNoteTitle(e.target.value)}
                      placeholder="secret-note.txt"
                    />
                  </div>
                  <div className="field">
                    <label>Confidential Text / API Key / Message</label>
                    <textarea
                      rows={5}
                      className="mono"
                      placeholder="Paste credentials, recovery codes, or confidential notes..."
                      value={secretNote}
                      onChange={(e) => setSecretNote(e.target.value)}
                    />
                  </div>
                </div>
              )}
            </div>

            <div className="card stack">
              <div className="card-title">2. Key Protection Mode</div>
              <div className="stack" style={{ gap: 8 }}>
                <div
                  className={`option-card ${mode === 'passphrase' ? 'selected' : ''}`}
                  onClick={() => setMode('passphrase')}
                >
                  <div className="option-card-title">Passphrase (PBKDF2 + AES-256-GCM)</div>
                  <div className="option-card-desc">
                    Best for sharing with anyone via a shared secret passphrase (210,000 PBKDF2-SHA256 iterations).
                  </div>
                </div>
                <div
                  className={`option-card ${mode === 'rsa-oaep' ? 'selected' : ''}`}
                  onClick={() => setMode('rsa-oaep')}
                >
                  <div className="option-card-title">Recipient RSA-OAEP Public Key</div>
                  <div className="option-card-desc">
                    Wraps the random 256-bit file key with the recipient&apos;s RSA-2048 public key.
                  </div>
                </div>
                <div
                  className={`option-card ${mode === 'raw-key' ? 'selected' : ''}`}
                  onClick={() => setMode('raw-key')}
                >
                  <div className="option-card-title">Out-of-Band 256-bit Key</div>
                  <div className="option-card-desc">
                    Generates a random AES-256 key you copy and send over a separate channel.
                  </div>
                </div>
              </div>

              {mode === 'passphrase' && (
                <div className="field">
                  <label style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <span>Decryption Passphrase (min {MIN_PASSPHRASE_LENGTH} chars)</span>
                    {passphrase && (
                      <span
                        style={{
                          fontSize: 11.5,
                          fontWeight: 600,
                          color: `var(--${evaluatePassphraseStrength(passphrase).tone})`,
                        }}
                      >
                        {evaluatePassphraseStrength(passphrase).label}
                      </span>
                    )}
                  </label>
                  <div className="row">
                    <input
                      type={showPassphrase ? 'text' : 'password'}
                      placeholder={`Enter a strong passphrase (min ${MIN_PASSPHRASE_LENGTH} chars)`}
                      value={passphrase}
                      onChange={(e) => setPassphrase(e.target.value)}
                      style={{ flex: 1 }}
                    />
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => setShowPassphrase((v) => !v)}
                      title={showPassphrase ? 'Hide passphrase' : 'Show passphrase'}
                    >
                      {showPassphrase ? <EyeOff size={14} /> : <Eye size={14} />}
                    </button>
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => {
                        setPassphrase(generateStrongPassphrase());
                        setShowPassphrase(true);
                      }}
                    >
                      <Wand2 size={13} /> Generate
                    </button>
                    {passphrase && <CopyButton text={passphrase} label="Copy" />}
                  </div>
                </div>
              )}

              {mode === 'rsa-oaep' && (
                <div className="field">
                  <label>Recipient RSA Public Key (PEM)</label>
                  <textarea
                    rows={4}
                    className="mono"
                    placeholder="-----BEGIN PUBLIC KEY-----"
                    value={recipientRsaPub}
                    onChange={(e) => setRecipientRsaPub(e.target.value)}
                  />
                </div>
              )}
            </div>
          </div>

          <div className="stack">
            <div className="card stack">
              <div className="card-title">3. Metadata, Expiry & Signature</div>
              <div className="grid-2">
                <div className="field">
                  <label>Sender Label</label>
                  <input type="text" value={senderName} onChange={(e) => setSenderName(e.target.value)} />
                </div>
                <div className="field">
                  <label>Recipient Label</label>
                  <input type="text" value={recipientName} onChange={(e) => setRecipientName(e.target.value)} />
                </div>
              </div>
              <div className="grid-2">
                <div className="field">
                  <label>Link / Package Expiry</label>
                  <select value={expiryHours} onChange={(e) => setExpiryHours(e.target.value)}>
                    <option value={1}>1 hour</option>
                    <option value={24}>24 hours</option>
                    <option value={168}>7 days</option>
                    <option value={0}>No expiration</option>
                  </select>
                </div>
                <div className="field" style={{ justifyContent: 'flex-end' }}>
                  <label style={{ display: 'flex', alignItems: 'center', gap: 8, cursor: 'pointer', paddingBottom: 8 }}>
                    <input
                      type="checkbox"
                      checked={signPackage}
                      onChange={(e) => setSignPackage(e.target.checked)}
                      style={{ width: 'auto' }}
                    />
                    <span>Sign with ECDSA-P256 key</span>
                  </label>
                </div>
              </div>

              {sendError && (
                <div className="banner danger">
                  <AlertTriangle size={16} />
                  <span>{sendError}</span>
                </div>
              )}

              <button
                type="button"
                className="btn btn-primary"
                onClick={handleCreateShare}
                disabled={busySend || (payloadKind === 'files' ? sendFiles.length === 0 : !secretNote.trim())}
              >
                <Lock size={15} />
                {busySend ? 'Encrypting...' : 'Encrypt & Generate Share Package'}
              </button>
            </div>

            {sendResult && (
              <div className="card stack">
                <div className="card-title">
                  <span>Ready to Share</span>
                  <span className="badge success">AES-256-GCM</span>
                </div>

                <div className="row">
                  <button
                    type="button"
                    className="btn btn-success"
                    onClick={() =>
                      downloadBytes(
                        new TextEncoder().encode(sendResult.packageJson),
                        `${sendResult.targetName || 'package'}.vaultshare`,
                        'application/json'
                      )
                    }
                  >
                    <Download size={14} /> Download .vaultshare File
                  </button>
                  <CopyButton text={sendResult.packageJson} label="Copy JSON Envelope" />
                </div>

                {sendResult.rawKeyBase64 && (
                  <div className="field">
                    <label>Out-of-Band AES-256 Key (Send Separately)</label>
                    <div className="row">
                      <input type="text" readOnly className="mono" value={sendResult.rawKeyBase64} style={{ flex: 1 }} />
                      <CopyButton text={sendResult.rawKeyBase64} label="Copy Key" />
                    </div>
                  </div>
                )}

                {sendResult.shareLink ? (
                  <div className="stack" style={{ gap: 10 }}>
                    <div className="field">
                      <label style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                        <LinkIcon size={13} /> Zero-Knowledge Share Link (payload stays in URL #fragment)
                      </label>
                      <div className="row">
                        <input type="text" readOnly className="mono" value={sendResult.shareLink} style={{ flex: 1 }} />
                        <CopyButton text={sendResult.shareLink} label="Copy Link" />
                      </div>
                    </div>
                    {qrDataUrl && (
                      <div className="row" style={{ alignItems: 'center', gap: 14 }}>
                        <img
                          src={qrDataUrl}
                          alt="Share QR Code"
                          style={{ width: 112, height: 112, borderRadius: 6, border: '1px solid var(--border)' }}
                        />
                        <div style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
                          <div style={{ fontWeight: 600, color: 'var(--text-primary)', display: 'flex', alignItems: 'center', gap: 5 }}>
                            <QrCode size={14} /> Scan to open on mobile
                          </div>
                          <div>The encrypted bundle is embedded in the URL fragment and never touches a backend server.</div>
                        </div>
                      </div>
                    )}
                  </div>
                ) : (
                  <div className="banner warning">
                    <AlertTriangle size={16} style={{ flexShrink: 0 }} />
                    <span>
                      File exceeds {formatBytes(MAX_LINK_BYTES)} URL limit — share the downloaded <code>.vaultshare</code> file directly.
                    </span>
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      ) : (
        <div className="grid-2">
          <div className="card stack">
            <div className="card-title">1. Load Encrypted Package</div>
            <FileDropzone
              accept=".vaultshare,.sfs,.json"
              title="Drop a .vaultshare file here or click to browse"
              subtitle="Or paste a #sfs= share link below"
              selectedFile={recvFileName ? { name: recvFileName, size: 0 } : null}
              onFileSelected={handleSelectRecvFile}
              showSampleButton={false}
            />
            <div className="field">
              <label>Or Paste Share Link</label>
              <input
                type="text"
                placeholder="https://.../#sfs=..."
                onChange={(e) => handleOpenLinkPaste(e.target.value)}
              />
            </div>

            {recvPackage && (
              <div className="stack" style={{ gap: 10 }}>
                <div className="card-title" style={{ marginBottom: 4 }}>Envelope Metadata</div>
                <div className="kv-grid">
                  <span className="kv-key">File</span>
                  <span className="kv-val">{recvPackage.file?.name} ({formatBytes(recvPackage.file?.size || 0)})</span>
                  <span className="kv-key">Sender → To</span>
                  <span className="kv-val">{recvPackage.sender} → {recvPackage.recipient}</span>
                  <span className="kv-key">Protection</span>
                  <span className="kv-val">{recvPackage.mode} ({recvPackage.crypto?.algorithm})</span>
                  <span className="kv-key">Signature</span>
                  <span className="kv-val">{recvPackage.signature ? recvPackage.signature.algorithm : 'None'}</span>
                  <span className="kv-key">Expires</span>
                  <span className="kv-val">
                    {recvPackage.expiresAt ? new Date(recvPackage.expiresAt).toLocaleString() : 'Never'}
                  </span>
                </div>
              </div>
            )}
          </div>

          <div className="card stack">
            <div className="card-title">2. Decrypt & Verify</div>
            {!recvPackage ? (
              <div style={{ color: 'var(--text-muted)', fontSize: 13 }}>
                Load a <code>.vaultshare</code> file or open a share link to inspect and decrypt it.
              </div>
            ) : (
              <>
                {recvPackage.mode === 'passphrase' && (
                  <div className="field">
                    <label>Decryption Passphrase</label>
                    <input
                      type="password"
                      placeholder="Enter passphrase from sender"
                      value={recvPassphrase}
                      onChange={(e) => setRecvPassphrase(e.target.value)}
                    />
                  </div>
                )}
                {recvPackage.mode === 'raw-key' && (
                  <div className="field">
                    <label>Base64 AES-256 Key</label>
                    <input
                      type="text"
                      className="mono"
                      placeholder="Paste 256-bit Base64 key"
                      value={recvRawKey}
                      onChange={(e) => setRecvRawKey(e.target.value)}
                    />
                  </div>
                )}
                {recvPackage.mode === 'rsa-oaep' && (
                  <div className="field">
                    <label>Your RSA Private Key (PEM)</label>
                    <textarea
                      rows={4}
                      className="mono"
                      placeholder="-----BEGIN PRIVATE KEY-----"
                      value={recvRsaPriv}
                      onChange={(e) => setRecvRsaPriv(e.target.value)}
                    />
                  </div>
                )}

                {recvError && (
                  <div className="banner danger">
                    <AlertTriangle size={16} />
                    <span>{recvError}</span>
                  </div>
                )}

                <button
                  type="button"
                  className="btn btn-primary"
                  onClick={handleDecryptPackage}
                  disabled={busyRecv}
                >
                  <Unlock size={15} />
                  {busyRecv ? 'Decrypting & Verifying...' : 'Decrypt & Verify File'}
                </button>

                {recvResult && (
                  <div className="stack" style={{ marginTop: 6 }}>
                    <div className="row">
                      <span className={`badge ${recvResult.integrityOk ? 'success' : 'danger'}`}>
                        <ShieldCheck size={13} />
                        SHA-256: {recvResult.integrityOk ? 'Verified Match' : 'Mismatch'}
                      </span>
                      <span
                        className={`badge ${
                          recvResult.signatureStatus === 'valid'
                            ? 'success'
                            : recvResult.signatureStatus === 'invalid'
                            ? 'danger'
                            : 'warning'
                        }`}
                      >
                        Signature: {recvResult.signatureStatus}
                      </span>
                    </div>

                    {recvResult.bundleFiles ? (
                      <div className="stack" style={{ gap: 8 }}>
                        <div className="row" style={{ justifyContent: 'space-between' }}>
                          <span style={{ fontWeight: 600, fontSize: 13 }}>
                            Unpacked Bundle ({recvResult.bundleFiles.length} files)
                          </span>
                          <button
                            type="button"
                            className="btn btn-sm btn-success"
                            onClick={() =>
                              recvResult.bundleFiles.forEach((bf) =>
                                downloadBytes(bf.bytes, bf.name, bf.mimeType)
                              )
                            }
                          >
                            <Download size={13} /> Save All
                          </button>
                        </div>
                        {recvResult.bundleFiles.map((bf, i) => (
                          <div
                            key={`${bf.name}-${i}`}
                            className="row"
                            style={{
                              justifyContent: 'space-between',
                              padding: '8px 10px',
                              border: '1px solid var(--border)',
                              borderRadius: 6,
                              background: 'var(--bg-canvas)',
                            }}
                          >
                            <div>
                              <div className="mono" style={{ fontSize: 12 }}>{bf.name}</div>
                              <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                                {formatBytes(bf.size)} · SHA-256: {bf.integrityOk ? 'Match' : 'Mismatch'}
                              </div>
                            </div>
                            <button
                              type="button"
                              className="btn btn-sm btn-success"
                              onClick={() => downloadBytes(bf.bytes, bf.name, bf.mimeType)}
                            >
                              <Download size={13} /> Save
                            </button>
                          </div>
                        ))}
                      </div>
                    ) : (
                      <button
                        type="button"
                        className="btn btn-success"
                        onClick={() =>
                          downloadBytes(recvResult.plainBytes, recvResult.fileName, recvResult.mimeType)
                        }
                      >
                        <Download size={14} /> Save Decrypted {recvResult.fileName}
                      </button>
                    )}

                    {previewText !== null && (
                      <div className="field">
                        <label style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                          <span>{recvResult.mimeType === NOTE_MIME ? 'Decrypted Secret Note' : 'Text Preview'}</span>
                          <CopyButton text={previewText} label="Copy Text" />
                        </label>
                        <div className="code-box">{previewText}</div>
                      </div>
                    )}
                  </div>
                )}
              </>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
