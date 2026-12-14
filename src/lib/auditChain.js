import { sha256 } from './crypto';

const STORAGE_KEY = 'vaultshare_audit_chain_v1';

async function computeBlockHash(index, timestamp, data, previousHash) {
  const canonical = JSON.stringify({
    index,
    timestamp,
    data,
    previousHash,
  });
  return sha256(canonical);
}

export async function createGenesisChain() {
  const timestamp = new Date().toISOString();
  const data = {
    event: 'GENESIS',
    message: 'VaultShare Audit Ledger initialized',
  };
  const previousHash = '0'.repeat(64);
  const hash = await computeBlockHash(0, timestamp, data, previousHash);
  const chain = [{ index: 0, timestamp, data, previousHash, hash }];
  saveChain(chain);
  return chain;
}

export function loadChain() {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) && parsed.length > 0 ? parsed : null;
  } catch {
    return null;
  }
}

export function saveChain(chain) {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(chain));
  } catch {
    // ignore storage quota errors
  }
}

export async function appendAuditBlock(chain, eventData) {
  const prev = chain[chain.length - 1];
  const index = prev.index + 1;
  const timestamp = new Date().toISOString();
  const hash = await computeBlockHash(index, timestamp, eventData, prev.hash);
  const next = [...chain, { index, timestamp, data: eventData, previousHash: prev.hash, hash }];
  saveChain(next);
  return next;
}

export async function validateAuditChain(chain) {
  for (let i = 0; i < chain.length; i++) {
    const block = chain[i];
    const expectedHash = await computeBlockHash(
      block.index,
      block.timestamp,
      block.data,
      block.previousHash
    );
    if (block.hash !== expectedHash) {
      return {
        valid: false,
        brokenIndex: i,
        message: `Block #${i} hash mismatch — block data was modified after recording.`,
      };
    }
    if (i > 0 && block.previousHash !== chain[i - 1].hash) {
      return {
        valid: false,
        brokenIndex: i,
        message: `Block #${i} previousHash link broken — chain continuity failed.`,
      };
    }
  }
  return {
    valid: true,
    brokenIndex: -1,
    message: `All ${chain.length} blocks verified. Hash chain is intact.`,
  };
}
