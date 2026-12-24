import React, { useEffect, useState } from 'react';
import {
  Share2,
  Lock,
  Hash,
  KeyRound,
  FileSignature,
  Link2,
  Workflow,
  Shield,
  Sun,
  Moon,
  Menu,
  X,
  Dices,
} from 'lucide-react';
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
} from './lib/crypto';
import { decodeShareLinkHash } from './lib/sharePackage';
import {
  loadChain,
  createGenesisChain,
  appendAuditBlock,
  saveChain,
} from './lib/auditChain';
import ShareReceiveView from './components/ShareReceiveView';
import EncryptLabView from './components/EncryptLabView';
import IntegrityHashView from './components/IntegrityHashView';
import KeyVaultView from './components/KeyVaultView';
import SignaturesCertView from './components/SignaturesCertView';
import AuditChainView from './components/AuditChainView';
import PipelineClassicalView from './components/PipelineClassicalView';
import PasswordEntropyView from './components/PasswordEntropyView';

const KEYRING_STORAGE_KEY = 'vaultshare_keyring_v1';

const NAV_GROUPS = [
  {
    label: 'Workspace',
    items: [
      { id: 'share', label: 'Share & Receive', icon: Share2 },
      { id: 'encrypt', label: 'File Encryptor', icon: Lock },
      { id: 'hash', label: 'Integrity & Hash', icon: Hash },
    ],
  },
  {
    label: 'Keys & Trust',
    items: [
      { id: 'keys', label: 'Key Vault (RSA / ECC)', icon: KeyRound },
      { id: 'signatures', label: 'Signatures & Certs', icon: FileSignature },
      { id: 'audit', label: 'Blockchain Audit', icon: Link2 },
    ],
  },
  {
    label: 'Lab & Demo',
    items: [
      { id: 'entropy', label: 'Password & Entropy', icon: Dices },
      { id: 'pipeline', label: 'Pipeline & Math', icon: Workflow },
    ],
  },
];

export default function App() {
  const [activeTab, setActiveTab] = useState('share');
  const [theme, setTheme] = useState(() => localStorage.getItem('vaultshare_theme') || 'dark');
  const [sidebarOpen, setSidebarOpen] = useState(false);

  // Session cryptographic keys
  const [rsaKeys, setRsaKeys] = useState(null);
  const [ecdhKeys, setEcdhKeys] = useState(null);
  const [ecdsaKeys, setEcdsaKeys] = useState(null);

  // Audit chain
  const [chain, setChain] = useState([]);

  // Shared URL payload
  const [urlPackage, setUrlPackage] = useState(null);

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
    localStorage.setItem('vaultshare_theme', theme);
  }, [theme]);

  useEffect(() => {
    (async () => {
      let restored = false;
      try {
        const saved = localStorage.getItem(KEYRING_STORAGE_KEY);
        if (saved) {
          const parsed = JSON.parse(saved);
          if (parsed?.rsa?.pubPem && parsed?.rsa?.privPem && parsed?.ecdh?.pubPem && parsed?.ecdh?.privPem && parsed?.ecdsa?.pubPem && parsed?.ecdsa?.privPem) {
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
            setEcdsaKeys({ publicKey: ecdsaPub, privateKey: ecdsaPriv, pubPem: parsed.ecdsa.pubPem, privPem: parsed.ecdsa.privPem });
            restored = true;
          }
        }
      } catch {
        restored = false;
      }

      if (!restored) {
        const [rsa, ecdh, ecdsa] = await Promise.all([
          generateRsaOaepKeyPair(2048),
          generateEcdhKeyPair(),
          generateEcdsaKeyPair(),
        ]);
        setRsaKeys(rsa);
        setEcdhKeys(ecdh);
        setEcdsaKeys(ecdsa);
      }

      const existing = loadChain();
      if (existing) {
        setChain(existing);
      } else {
        setChain(await createGenesisChain());
      }
    })();
  }, []);

  useEffect(() => {
    if (!rsaKeys || !ecdhKeys || !ecdsaKeys) return;
    try {
      localStorage.setItem(
        KEYRING_STORAGE_KEY,
        JSON.stringify({
          version: 1,
          rsa: { pubPem: rsaKeys.pubPem, privPem: rsaKeys.privPem },
          ecdh: { pubPem: ecdhKeys.pubPem, privPem: ecdhKeys.privPem },
          ecdsa: { pubPem: ecdsaKeys.pubPem, privPem: ecdsaKeys.privPem },
        })
      );
    } catch {
      // ignore storage errors
    }
  }, [rsaKeys, ecdhKeys, ecdsaKeys]);

  useEffect(() => {
    const checkHash = () => {
      try {
        const pkg = decodeShareLinkHash(window.location.hash);
        if (pkg) {
          setUrlPackage(pkg);
          setActiveTab('share');
        }
      } catch {
        // ignore invalid hash
      }
    };
    checkHash();
    window.addEventListener('hashchange', checkHash);
    return () => window.removeEventListener('hashchange', checkHash);
  }, []);

  const handleLogAudit = async (eventData) => {
    setChain((prev) => {
      // run async append safely using current snapshot
      appendAuditBlock(prev.length ? prev : [], eventData).then((next) => {
        setChain(next);
      });
      return prev;
    });
  };

  const handleAddSampleBlock = async () => {
    const next = await appendAuditBlock(chain, {
      event: 'FILE_SHARE',
      sender: 'Alice',
      receiver: 'Bob',
      filename: 'quarterly_report.pdf',
      file_hash: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      cipher: 'AES-256-GCM',
    });
    setChain(next);
  };

  const handleTamperBlock = (index) => {
    if (index <= 0 || index >= chain.length) return;
    const copy = chain.map((b, i) =>
      i === index ? { ...b, data: { ...b.data, filename: 'TAMPERED_PAYLOAD.exe' } } : b
    );
    saveChain(copy);
    setChain(copy);
  };

  const handleResetChain = async () => {
    setChain(await createGenesisChain());
  };

  const currentTitle =
    NAV_GROUPS.flatMap((g) => g.items).find((i) => i.id === activeTab)?.label || 'VaultShare';

  return (
    <div className="app-shell">
      <aside className={`sidebar ${sidebarOpen ? 'open' : ''}`}>
        <div className="brand">
          <div className="brand-mark">
            <Shield size={17} />
          </div>
          <div>
            <div className="brand-title">VaultShare</div>
            <div className="brand-sub">Crypto &amp; File Sharing</div>
          </div>
        </div>

        {NAV_GROUPS.map((group) => (
          <div key={group.label}>
            <div className="nav-section-label">{group.label}</div>
            {group.items.map((item) => {
              const Icon = item.icon;
              return (
                <button
                  key={item.id}
                  type="button"
                  className={`nav-item ${activeTab === item.id ? 'active' : ''}`}
                  onClick={() => {
                    setActiveTab(item.id);
                    setSidebarOpen(false);
                  }}
                >
                  <Icon size={16} />
                  <span>{item.label}</span>
                </button>
              );
            })}
          </div>
        ))}

        <div className="sidebar-footer">
          <div>Zero-knowledge client crypto via Web Crypto API.</div>
          <div>Audit blocks: {chain.length}</div>
        </div>
      </aside>

      <div className="main-area">
        <header className="topbar">
          <div className="topbar-left">
            <button
              type="button"
              className="mobile-menu-btn"
              onClick={() => setSidebarOpen((o) => !o)}
              aria-label="Toggle navigation"
            >
              {sidebarOpen ? <X size={18} /> : <Menu size={18} />}
            </button>
            <span className="topbar-title">{currentTitle}</span>
          </div>

          <div className="topbar-right">
            <span className={`key-pill hide-sm ${rsaKeys ? 'ready' : ''}`}>
              RSA-2048 {rsaKeys ? 'OK' : '...'}
            </span>
            <span className={`key-pill hide-sm ${ecdhKeys ? 'ready' : ''}`}>
              ECDH-P256 {ecdhKeys ? 'OK' : '...'}
            </span>
            <span className={`key-pill hide-sm ${ecdsaKeys ? 'ready' : ''}`}>
              ECDSA {ecdsaKeys ? 'OK' : '...'}
            </span>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => setTheme((t) => (t === 'dark' ? 'light' : 'dark'))}
              title="Toggle theme"
            >
              {theme === 'dark' ? <Sun size={14} /> : <Moon size={14} />}
              <span>{theme === 'dark' ? 'Light' : 'Dark'}</span>
            </button>
          </div>
        </header>

        <main className="content-wrap">
          {activeTab === 'share' && (
            <ShareReceiveView
              rsaKeys={rsaKeys}
              ecdsaKeys={ecdsaKeys}
              onLogAudit={handleLogAudit}
              initialPackageFromUrl={urlPackage}
              onClearUrlPackage={() => {
                setUrlPackage(null);
                if (window.location.hash) {
                  window.history.replaceState(null, '', window.location.pathname);
                }
              }}
            />
          )}
          {activeTab === 'encrypt' && <EncryptLabView onLogAudit={handleLogAudit} />}
          {activeTab === 'hash' && <IntegrityHashView />}
          {activeTab === 'keys' && (
            <KeyVaultView
              rsaKeys={rsaKeys}
              setRsaKeys={setRsaKeys}
              ecdhKeys={ecdhKeys}
              setEcdhKeys={setEcdhKeys}
              ecdsaKeys={ecdsaKeys}
              setEcdsaKeys={setEcdsaKeys}
            />
          )}
          {activeTab === 'signatures' && (
            <SignaturesCertView ecdsaKeys={ecdsaKeys} setEcdsaKeys={setEcdsaKeys} />
          )}
          {activeTab === 'audit' && (
            <AuditChainView
              chain={chain}
              onAddSampleBlock={handleAddSampleBlock}
              onTamperBlock={handleTamperBlock}
              onResetChain={handleResetChain}
            />
          )}
          {activeTab === 'entropy' && <PasswordEntropyView />}
          {activeTab === 'pipeline' && <PipelineClassicalView onLogAudit={handleLogAudit} />}
        </main>
      </div>
    </div>
  );
}
