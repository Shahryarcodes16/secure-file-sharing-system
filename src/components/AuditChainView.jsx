import React, { useEffect, useState } from 'react';
import { ShieldCheck, ShieldAlert, Plus, RotateCcw, Download } from 'lucide-react';
import { validateAuditChain } from '../lib/auditChain';
import { downloadBytes } from './Common';

export default function AuditChainView({ chain, onAddSampleBlock, onTamperBlock, onResetChain }) {
  const [validation, setValidation] = useState(null);

  const runValidation = async (targetChain = chain) => {
    const res = await validateAuditChain(targetChain);
    setValidation(res);
  };

  useEffect(() => {
    runValidation(chain);
  }, [chain]);

  return (
    <div>
      <div className="page-header">
        <h1>Blockchain Audit Ledger</h1>
        <p>
          Every encryption and file-sharing event is recorded in a SHA-256 hash-linked chain. Modifying any block breaks its link.
        </p>
      </div>

      <div className="row" style={{ marginBottom: 16 }}>
        <button type="button" className="btn btn-primary" onClick={() => runValidation(chain)}>
          <ShieldCheck size={14} /> Validate Chain
        </button>
        <button type="button" className="btn" onClick={onAddSampleBlock}>
          <Plus size={14} /> Add Demo Event Block
        </button>
        <button
          type="button"
          className="btn btn-danger"
          onClick={() => onTamperBlock(chain.length - 1)}
          disabled={chain.length < 2}
        >
          <ShieldAlert size={14} /> Simulate Tamper on Latest Block
        </button>
        <button
          type="button"
          className="btn"
          onClick={() =>
            downloadBytes(
              new TextEncoder().encode(JSON.stringify(chain, null, 2)),
              'vaultshare-audit-chain.json',
              'application/json'
            )
          }
        >
          <Download size={14} /> Export JSON
        </button>
        <button type="button" className="btn" onClick={onResetChain}>
          <RotateCcw size={14} /> Reset Ledger
        </button>
      </div>

      {validation && (
        <div className={`banner ${validation.valid ? 'success' : 'danger'}`} style={{ marginBottom: 16 }}>
          {validation.valid ? <ShieldCheck size={16} /> : <ShieldAlert size={16} />}
          <div>
            <div style={{ fontWeight: 600 }}>{validation.valid ? 'Chain Valid' : 'Tampering Detected'}</div>
            <div>{validation.message}</div>
          </div>
        </div>
      )}

      <div className="stack">
        {chain.map((block) => {
          const isBroken = validation && !validation.valid && validation.brokenIndex === block.index;
          return (
            <div
              key={block.index}
              className="card"
              style={isBroken ? { borderColor: 'var(--danger)' } : undefined}
            >
              <div className="card-title">
                <span>
                  Block #{block.index} — {block.data?.event || 'EVENT'}
                </span>
                <span className={`badge ${isBroken ? 'danger' : 'success'}`}>
                  {isBroken ? 'Invalid Hash' : 'Linked'}
                </span>
              </div>
              <div className="kv-grid">
                <span className="kv-key">Timestamp</span>
                <span className="kv-val">{new Date(block.timestamp).toLocaleString()}</span>
                <span className="kv-key">Previous Hash</span>
                <span className="kv-val">{block.previousHash}</span>
                <span className="kv-key">Block Hash</span>
                <span className="kv-val">{block.hash}</span>
                <span className="kv-key">Payload</span>
                <span className="kv-val">{JSON.stringify(block.data)}</span>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
