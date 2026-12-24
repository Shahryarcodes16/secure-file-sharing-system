import React, { useRef, useState } from 'react';
import { Upload, Check, Copy, FileText } from 'lucide-react';
import { formatBytes } from '../lib/crypto';

export const SAMPLE_FILE_NAME = 'sample.txt';
export const SAMPLE_FILE_CONTENT = `Confidential Project Brief — Secure File Sharing System
Date: 2026-12-14
Author: Alice (Sender) -> Bob (Recipient)

This sample document is used to verify AES-256-GCM authenticated encryption,
SHA-256 integrity hashing, RSA-OAEP key wrapping, ECDSA-P256 digital signatures,
and tamper-evident blockchain audit logging.
`;

export function CopyButton({ text, label = 'Copy', size = 'sm' }) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    if (!text) return;
    await navigator.clipboard.writeText(text);
    setCopied(true);
    setTimeout(() => setCopied(false), 1600);
  };

  return (
    <button
      type="button"
      className={`btn ${size === 'sm' ? 'btn-sm' : ''}`}
      onClick={handleCopy}
      disabled={!text}
    >
      {copied ? <Check size={14} color="var(--success)" /> : <Copy size={14} />}
      <span>{copied ? 'Copied' : label}</span>
    </button>
  );
}

export function FileDropzone({
  onFileSelected,
  onFilesSelected,
  multiple = false,
  accept,
  title = 'Drop a file here or click to browse',
  subtitle = 'Processed locally in your browser — never uploaded to a server',
  selectedFile,
  selectedFiles,
  showSampleButton = true,
}) {
  const inputRef = useRef(null);
  const [dragging, setDragging] = useState(false);

  const handleFiles = async (fileList) => {
    const arr = Array.from(fileList || []);
    if (arr.length === 0) return;

    if (multiple && onFilesSelected) {
      const loaded = await Promise.all(
        arr.map(async (file) => ({
          name: file.name,
          size: file.size,
          type: file.type || 'application/octet-stream',
          bytes: new Uint8Array(await file.arrayBuffer()),
        }))
      );
      onFilesSelected(loaded);
      return;
    }

    const file = arr[0];
    const buf = await file.arrayBuffer();
    onFileSelected?.({
      name: file.name,
      size: file.size,
      type: file.type || 'application/octet-stream',
      bytes: new Uint8Array(buf),
    });
  };

  const loadSample = (e) => {
    e.stopPropagation();
    const bytes = new TextEncoder().encode(SAMPLE_FILE_CONTENT);
    const sample = {
      name: SAMPLE_FILE_NAME,
      size: bytes.byteLength,
      type: 'text/plain',
      bytes,
    };
    if (multiple && onFilesSelected) {
      onFilesSelected([sample]);
    } else {
      onFileSelected?.(sample);
    }
  };

  const summaryText = (() => {
    if (multiple && selectedFiles?.length) {
      if (selectedFiles.length === 1) {
        return `${selectedFiles[0].name} (${formatBytes(selectedFiles[0].size)})`;
      }
      const total = selectedFiles.reduce((acc, f) => acc + f.size, 0);
      return `${selectedFiles.length} files selected (${formatBytes(total)} total)`;
    }
    if (selectedFile) {
      return `${selectedFile.name} (${formatBytes(selectedFile.size)})`;
    }
    return title;
  })();

  return (
    <div
      className={`dropzone ${dragging ? 'dragging' : ''}`}
      onClick={() => inputRef.current?.click()}
      onDragOver={(e) => {
        e.preventDefault();
        setDragging(true);
      }}
      onDragLeave={() => setDragging(false)}
      onDrop={(e) => {
        e.preventDefault();
        setDragging(false);
        handleFiles(e.dataTransfer.files);
      }}
    >
      <input
        ref={inputRef}
        type="file"
        multiple={multiple}
        accept={accept}
        style={{ display: 'none' }}
        onChange={(e) => handleFiles(e.target.files)}
      />
      <Upload size={22} color="var(--text-secondary)" />
      <div className="dropzone-title">{summaryText}</div>
      <div className="dropzone-sub">{subtitle}</div>
      {showSampleButton && (
        <div style={{ marginTop: 10 }}>
          <button type="button" className="btn btn-sm" onClick={loadSample}>
            <FileText size={13} />
            Load sample.txt
          </button>
        </div>
      )}
    </div>
  );
}

export function downloadBytes(bytes, fileName, mimeType = 'application/octet-stream') {
  const blob = new Blob([bytes], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = fileName;
  a.click();
  URL.revokeObjectURL(url);
}
