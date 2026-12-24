import React, { useMemo, useState } from 'react';
import { RefreshCw, ShieldCheck, AlertTriangle, Dices } from 'lucide-react';
import { CopyButton } from './Common';

const WORDLIST = [
  'amber', 'anchor', 'atlas', 'autumn', 'beacon', 'bison', 'blizzard', 'boulder',
  'cactus', 'canyon', 'cascade', 'cedar', 'cobalt', 'compass', 'copper', 'crimson',
  'crystal', 'cypress', 'dagger', 'delta', 'dolphin', 'dune', 'eclipse', 'emerald',
  'falcon', 'fjord', 'flint', 'forest', 'fossil', 'frost', 'galaxy', 'garnet',
  'glacier', 'granite', 'harbor', 'horizon', 'indigo', 'ivory', 'jasper', 'juniper',
  'kestrel', 'lagoon', 'lantern', 'lapis', 'laurel', 'ledge', 'lichen', 'lotus',
  'marble', 'meadow', 'mercury', 'mirage', 'monsoon', 'mosaic', 'nebula', 'nectar',
  'obsidian', 'ochre', 'olive', 'onyx', 'orchid', 'osprey', 'ozone', 'palisade',
  'panther', 'paradox', 'pebble', 'pelican', 'pendulum', 'phoenix', 'pioneer', 'planet',
  'platinum', 'prairie', 'prism', 'pulsar', 'quartz', 'quiver', 'raven', 'redwood',
  'ripple', 'rivet', 'saffron', 'sapphire', 'scarlet', 'sierra', 'silver', 'solstice',
  'sparrow', 'spruce', 'starlight', 'summit', 'thistle', 'thunder', 'timber', 'topaz',
  'tundra', 'turf', 'umber', 'valley', 'velvet', 'vermilion', 'vertex', 'voyager',
  'walnut', 'whisper', 'willow', 'zenith', 'zephyr', 'zircon',
];

function generateRandomChars(length, opts) {
  let pool = '';
  if (opts.lower) pool += opts.noAmbiguous ? 'abcdefghijkmnopqrstuvwxyz' : 'abcdefghijklmnopqrstuvwxyz';
  if (opts.upper) pool += opts.noAmbiguous ? 'ABCDEFGHJKLMNPQRSTUVWXYZ' : 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
  if (opts.digits) pool += opts.noAmbiguous ? '23456789' : '0123456789';
  if (opts.symbols) pool += '!@#$%^&*()-_=+[]{}';
  if (!pool) pool = 'abcdefghijklmnopqrstuvwxyz';

  const buf = window.crypto.getRandomValues(new Uint32Array(length));
  return Array.from(buf, (n) => pool[n % pool.length]).join('');
}

function generateWordPassphrase(wordCount, separator, capitalize) {
  const buf = window.crypto.getRandomValues(new Uint32Array(wordCount));
  return Array.from(buf, (n) => {
    const w = WORDLIST[n % WORDLIST.length];
    return capitalize ? w[0].toUpperCase() + w.slice(1) : w;
  }).join(separator);
}

function estimateEntropyAndCrackTime(str) {
  if (!str) return { bits: 0, crackLabel: 'Instant', rating: 'Weak', tone: 'danger' };
  let charset = 0;
  if (/[a-z]/.test(str)) charset += 26;
  if (/[A-Z]/.test(str)) charset += 26;
  if (/\d/.test(str)) charset += 10;
  if (/[^a-zA-Z0-9]/.test(str)) charset += 32;
  const bits = Math.round(str.length * Math.log2(Math.max(charset, 1)));

  // Assume offline GPU cluster @ 10^10 guesses/sec
  const guessesPerSec = 1e10;
  const seconds = Math.pow(2, Math.min(bits, 120)) / guessesPerSec;

  let crackLabel;
  if (seconds < 1) crackLabel = 'Under 1 second';
  else if (seconds < 60) crackLabel = `${Math.round(seconds)} seconds`;
  else if (seconds < 3600) crackLabel = `${Math.round(seconds / 60)} minutes`;
  else if (seconds < 86400) crackLabel = `${Math.round(seconds / 3600)} hours`;
  else if (seconds < 86400 * 365) crackLabel = `${Math.round(seconds / 86400)} days`;
  else if (seconds < 86400 * 365 * 1000) crackLabel = `${Math.round(seconds / (86400 * 365))} years`;
  else crackLabel = 'Centuries+';

  let rating = 'Weak';
  let tone = 'danger';
  if (bits >= 80) {
    rating = 'Very Strong';
    tone = 'success';
  } else if (bits >= 60) {
    rating = 'Strong';
    tone = 'success';
  } else if (bits >= 40) {
    rating = 'Moderate';
    tone = 'warning';
  }

  return { bits, crackLabel, rating, tone };
}

export default function PasswordEntropyView() {
  const [genMode, setGenMode] = useState('chars'); // 'chars' | 'words'
  const [charLength, setCharLength] = useState(20);
  const [opts, setOpts] = useState({
    upper: true,
    lower: true,
    digits: true,
    symbols: true,
    noAmbiguous: true,
  });
  const [wordCount, setWordCount] = useState(5);
  const [separator, setSeparator] = useState('-');
  const [capitalize, setCapitalize] = useState(true);

  const [generated, setGenerated] = useState(() =>
    generateRandomChars(20, { upper: true, lower: true, digits: true, symbols: true, noAmbiguous: true })
  );
  const [probeInput, setProbeInput] = useState('');

  const handleGenerate = () => {
    if (genMode === 'chars') {
      setGenerated(generateRandomChars(charLength, opts));
    } else {
      setGenerated(generateWordPassphrase(wordCount, separator, capitalize));
    }
  };

  const genStats = useMemo(() => estimateEntropyAndCrackTime(generated), [generated]);
  const probeStats = useMemo(() => estimateEntropyAndCrackTime(probeInput), [probeInput]);

  return (
    <div>
      <div className="page-header">
        <h1>Password &amp; Entropy Lab</h1>
        <p>
          Generate cryptographically random keys and passphrases via <code>crypto.getRandomValues</code> and estimate offline brute-force resistance.
        </p>
      </div>

      <div className="grid-2">
        <div className="card stack">
          <div className="card-title">
            <span>Cryptographic Generator</span>
            <div className="segmented" style={{ marginBottom: 0 }}>
              <button
                type="button"
                className={genMode === 'chars' ? 'active' : ''}
                onClick={() => setGenMode('chars')}
              >
                Characters
              </button>
              <button
                type="button"
                className={genMode === 'words' ? 'active' : ''}
                onClick={() => setGenMode('words')}
              >
                Passphrase
              </button>
            </div>
          </div>

          {genMode === 'chars' ? (
            <div className="stack" style={{ gap: 10 }}>
              <div className="field">
                <label>Length: {charLength} characters</label>
                <input
                  type="range"
                  min={12}
                  max={64}
                  value={charLength}
                  onChange={(e) => setCharLength(Number(e.target.value))}
                />
              </div>
              <div className="row">
                {[
                  ['upper', 'A-Z'],
                  ['lower', 'a-z'],
                  ['digits', '0-9'],
                  ['symbols', '!@#$'],
                  ['noAmbiguous', 'Avoid 0/O/1/l'],
                ].map(([key, label]) => (
                  <label key={key} style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 12.5, cursor: 'pointer' }}>
                    <input
                      type="checkbox"
                      checked={opts[key]}
                      onChange={(e) => setOpts((p) => ({ ...p, [key]: e.target.checked }))}
                      style={{ width: 'auto' }}
                    />
                    {label}
                  </label>
                ))}
              </div>
            </div>
          ) : (
            <div className="grid-3">
              <div className="field">
                <label>Words</label>
                <input
                  type="number"
                  min={3}
                  max={10}
                  value={wordCount}
                  onChange={(e) => setWordCount(Number(e.target.value))}
                />
              </div>
              <div className="field">
                <label>Separator</label>
                <select value={separator} onChange={(e) => setSeparator(e.target.value)}>
                  <option value="-">Hyphen (-)</option>
                  <option value=".">Dot (.)</option>
                  <option value="_">Underscore (_)</option>
                  <option value=" ">Space</option>
                </select>
              </div>
              <div className="field" style={{ justifyContent: 'flex-end' }}>
                <label style={{ display: 'flex', alignItems: 'center', gap: 6, paddingBottom: 8, cursor: 'pointer' }}>
                  <input
                    type="checkbox"
                    checked={capitalize}
                    onChange={(e) => setCapitalize(e.target.checked)}
                    style={{ width: 'auto' }}
                  />
                  Capitalize
                </label>
              </div>
            </div>
          )}

          <div className="row">
            <button type="button" className="btn btn-primary" onClick={handleGenerate}>
              <Dices size={14} /> Generate New
            </button>
            <CopyButton text={generated} label="Copy Secret" />
          </div>

          <div className="code-box" style={{ fontSize: 14, fontWeight: 500 }}>{generated}</div>

          <div className={`banner ${genStats.tone}`}>
            <ShieldCheck size={16} />
            <div>
              <strong>{genStats.rating}</strong> · ~{genStats.bits} bits of entropy · Est. offline crack time: {genStats.crackLabel}
            </div>
          </div>
        </div>

        <div className="card stack">
          <div className="card-title">
            <span>Passphrase Strength Analyzer</span>
            <button type="button" className="btn btn-sm" onClick={() => setProbeInput(generated)}>
              <RefreshCw size={12} /> Test Generated
            </button>
          </div>
          <div className="field">
            <label>Enter any passphrase to inspect its entropy</label>
            <input
              type="text"
              className="mono"
              placeholder="Type or paste a passphrase..."
              value={probeInput}
              onChange={(e) => setProbeInput(e.target.value)}
            />
          </div>
          <div className="kv-grid">
            <span className="kv-key">Length</span>
            <span className="kv-val">{probeInput.length} chars</span>
            <span className="kv-key">Estimated Entropy</span>
            <span className="kv-val">{probeStats.bits} bits</span>
            <span className="kv-key">Offline Crack Est.</span>
            <span className="kv-val">{probeStats.crackLabel} (at 10B guesses/s)</span>
          </div>
          {probeInput && (
            <div className={`banner ${probeStats.tone}`}>
              {probeStats.tone === 'success' ? <ShieldCheck size={16} /> : <AlertTriangle size={16} />}
              <span>
                Rating: <strong>{probeStats.rating}</strong> —{' '}
                {probeInput.length < 12
                  ? 'VaultShare requires at least 12 characters for passphrase-protected file sharing.'
                  : 'Meets VaultShare minimum length requirement.'}
              </span>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
