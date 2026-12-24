import React, { useMemo, useState } from 'react';
import { CheckCircle2, AlertTriangle } from 'lucide-react';
import {
  runRsaMathDemo,
  runElGamalMathDemo,
  runEccMathDemo,
  runDiffieHellmanDemo,
} from '../lib/asymmetricMath';

export default function AsymmetricMathView() {
  // RSA state
  const [rsa, setRsa] = useState({ p: '61', q: '53', e: '17', message: '65' });
  // ElGamal state
  const [elgamal, setElgamal] = useState({ p: '467', g: '2', x: '127', k: '213', message: '331' });
  // Diffie-Hellman state
  const [dh, setDh] = useState({ p: '23', g: '5', a: '6', b: '15' });
  // ECC state (y^2 = x^3 + 2x + 2 mod 17, G=(5,1))
  const [ecc, setEcc] = useState({ p: '17', a: '2', b: '2', gx: '5', gy: '1', da: '3', db: '7' });

  const rsaOut = useMemo(() => {
    try {
      return { ok: true, data: runRsaMathDemo(rsa) };
    } catch (err) {
      return { ok: false, error: err.message };
    }
  }, [rsa]);

  const elgamalOut = useMemo(() => {
    try {
      return { ok: true, data: runElGamalMathDemo(elgamal) };
    } catch (err) {
      return { ok: false, error: err.message };
    }
  }, [elgamal]);

  const dhOut = useMemo(() => {
    try {
      return { ok: true, data: runDiffieHellmanDemo(dh) };
    } catch (err) {
      return { ok: false, error: err.message };
    }
  }, [dh]);

  const eccOut = useMemo(() => {
    try {
      return { ok: true, data: runEccMathDemo(ecc) };
    } catch (err) {
      return { ok: false, error: err.message };
    }
  }, [ecc]);

  return (
    <div className="stack">
      <div className="grid-2">
        {/* RSA Algorithm */}
        <div className="card stack">
          <div className="card-title">
            <span>RSA Algorithm (Modular Exponentiation)</span>
            <span className="badge">Asymmetric</span>
          </div>
          <div className="grid-2">
            <div className="field">
              <label>Prime p</label>
              <input type="number" value={rsa.p} onChange={(e) => setRsa({ ...rsa, p: e.target.value })} />
            </div>
            <div className="field">
              <label>Prime q</label>
              <input type="number" value={rsa.q} onChange={(e) => setRsa({ ...rsa, q: e.target.value })} />
            </div>
            <div className="field">
              <label>Public Exponent e</label>
              <input type="number" value={rsa.e} onChange={(e) => setRsa({ ...rsa, e: e.target.value })} />
            </div>
            <div className="field">
              <label>Plaintext Integer m</label>
              <input type="number" value={rsa.message} onChange={(e) => setRsa({ ...rsa, message: e.target.value })} />
            </div>
          </div>

          {rsaOut.ok ? (
            <div className="stack" style={{ gap: 8 }}>
              <div className="kv-grid">
                <span className="kv-key">Modulus n = p·q</span>
                <span className="kv-val">{rsaOut.data.n}</span>
                <span className="kv-key">Totient φ(n)</span>
                <span className="kv-val">{rsaOut.data.phi}</span>
                <span className="kv-key">Private d = e⁻¹ mod φ</span>
                <span className="kv-val">{rsaOut.data.d}</span>
                <span className="kv-key">Encrypt c = mᵉ mod n</span>
                <span className="kv-val">{rsaOut.data.ciphertext}</span>
                <span className="kv-key">Decrypt m = cᵈ mod n</span>
                <span className="kv-val">{rsaOut.data.decrypted}</span>
              </div>
              <div className={`banner ${rsaOut.data.verified ? 'success' : 'danger'}`}>
                <CheckCircle2 size={15} />
                <span>{rsaOut.data.verified ? 'Recovered m matches original plaintext.' : 'Mismatch'}</span>
              </div>
            </div>
          ) : (
            <div className="banner danger">
              <AlertTriangle size={15} />
              <span>{rsaOut.error}</span>
            </div>
          )}
        </div>

        {/* ElGamal Encryption */}
        <div className="card stack">
          <div className="card-title">
            <span>ElGamal Encryption (Discrete Log)</span>
            <span className="badge">Probabilistic</span>
          </div>
          <div className="grid-3">
            <div className="field">
              <label>Prime p</label>
              <input type="number" value={elgamal.p} onChange={(e) => setElgamal({ ...elgamal, p: e.target.value })} />
            </div>
            <div className="field">
              <label>Generator g</label>
              <input type="number" value={elgamal.g} onChange={(e) => setElgamal({ ...elgamal, g: e.target.value })} />
            </div>
            <div className="field">
              <label>Private x</label>
              <input type="number" value={elgamal.x} onChange={(e) => setElgamal({ ...elgamal, x: e.target.value })} />
            </div>
          </div>
          <div className="grid-2">
            <div className="field">
              <label>Ephemeral Random k</label>
              <input type="number" value={elgamal.k} onChange={(e) => setElgamal({ ...elgamal, k: e.target.value })} />
            </div>
            <div className="field">
              <label>Plaintext Integer m</label>
              <input type="number" value={elgamal.message} onChange={(e) => setElgamal({ ...elgamal, message: e.target.value })} />
            </div>
          </div>

          {elgamalOut.ok ? (
            <div className="stack" style={{ gap: 8 }}>
              <div className="kv-grid">
                <span className="kv-key">Public y = gˣ mod p</span>
                <span className="kv-val">{elgamalOut.data.y}</span>
                <span className="kv-key">c₁ = gᵏ mod p</span>
                <span className="kv-val">{elgamalOut.data.c1}</span>
                <span className="kv-key">c₂ = m·yᵏ mod p</span>
                <span className="kv-val">{elgamalOut.data.c2}</span>
                <span className="kv-key">Mask Inv (c₁ˣ)⁻¹</span>
                <span className="kv-val">{elgamalOut.data.sInv}</span>
                <span className="kv-key">Decrypt m = c₂·s⁻¹</span>
                <span className="kv-val">{elgamalOut.data.decrypted}</span>
              </div>
              <div className={`banner ${elgamalOut.data.verified ? 'success' : 'danger'}`}>
                <CheckCircle2 size={15} />
                <span>{elgamalOut.data.verified ? 'ElGamal ciphertext decrypted cleanly.' : 'Mismatch'}</span>
              </div>
            </div>
          ) : (
            <div className="banner danger">
              <AlertTriangle size={15} />
              <span>{elgamalOut.error}</span>
            </div>
          )}
        </div>
      </div>

      <div className="grid-2">
        {/* Diffie-Hellman Key Exchange */}
        <div className="card stack">
          <div className="card-title">
            <span>Diffie-Hellman Key Exchange (ℤₚ*)</span>
            <span className="badge">Key Exchange</span>
          </div>
          <div className="grid-2">
            <div className="field">
              <label>Prime Modulus p</label>
              <input type="number" value={dh.p} onChange={(e) => setDh({ ...dh, p: e.target.value })} />
            </div>
            <div className="field">
              <label>Generator g</label>
              <input type="number" value={dh.g} onChange={(e) => setDh({ ...dh, g: e.target.value })} />
            </div>
            <div className="field">
              <label>Alice Secret a</label>
              <input type="number" value={dh.a} onChange={(e) => setDh({ ...dh, a: e.target.value })} />
            </div>
            <div className="field">
              <label>Bob Secret b</label>
              <input type="number" value={dh.b} onChange={(e) => setDh({ ...dh, b: e.target.value })} />
            </div>
          </div>

          {dhOut.ok ? (
            <div className="stack" style={{ gap: 8 }}>
              <div className="kv-grid">
                <span className="kv-key">Alice Public A = gᵃ mod p</span>
                <span className="kv-val">{dhOut.data.A}</span>
                <span className="kv-key">Bob Public B = gᵇ mod p</span>
                <span className="kv-val">{dhOut.data.B}</span>
                <span className="kv-key">Alice Key S = Bᵃ mod p</span>
                <span className="kv-val">{dhOut.data.sharedAlice}</span>
                <span className="kv-key">Bob Key S = Aᵇ mod p</span>
                <span className="kv-val">{dhOut.data.sharedBob}</span>
              </div>
              <div className={`banner ${dhOut.data.verified ? 'success' : 'danger'}`}>
                <CheckCircle2 size={15} />
                <span>
                  {dhOut.data.verified
                    ? `Shared Secret Matched: S = ${dhOut.data.sharedAlice}`
                    : 'Shared secrets did not match.'}
                </span>
              </div>
            </div>
          ) : (
            <div className="banner danger">
              <AlertTriangle size={15} />
              <span>{dhOut.error}</span>
            </div>
          )}
        </div>

        {/* Elliptic Curve Cryptography */}
        <div className="card stack">
          <div className="card-title">
            <span>Elliptic Curve Cryptography (Finite Field &amp; ECDH)</span>
            <span className="badge">ECC</span>
          </div>
          <div className="grid-3">
            <div className="field">
              <label>Prime Field p</label>
              <input type="number" value={ecc.p} onChange={(e) => setEcc({ ...ecc, p: e.target.value })} />
            </div>
            <div className="field">
              <label>Curve Param a</label>
              <input type="number" value={ecc.a} onChange={(e) => setEcc({ ...ecc, a: e.target.value })} />
            </div>
            <div className="field">
              <label>Curve Param b</label>
              <input type="number" value={ecc.b} onChange={(e) => setEcc({ ...ecc, b: e.target.value })} />
            </div>
            <div className="field">
              <label>Generator G (x, y)</label>
              <div className="grid-2">
                <input type="number" value={ecc.gx} onChange={(e) => setEcc({ ...ecc, gx: e.target.value })} />
                <input type="number" value={ecc.gy} onChange={(e) => setEcc({ ...ecc, gy: e.target.value })} />
              </div>
            </div>
            <div className="field">
              <label>Alice Scalar dₐ</label>
              <input type="number" value={ecc.da} onChange={(e) => setEcc({ ...ecc, da: e.target.value })} />
            </div>
            <div className="field">
              <label>Bob Scalar d_b</label>
              <input type="number" value={ecc.db} onChange={(e) => setEcc({ ...ecc, db: e.target.value })} />
            </div>
          </div>

          {eccOut.ok ? (
            <div className="stack" style={{ gap: 8 }}>
              <div className="kv-grid">
                <span className="kv-key">Curve Equation</span>
                <span className="kv-val">{eccOut.data.curve}</span>
                <span className="kv-key">Generator G</span>
                <span className="kv-val">{eccOut.data.G}</span>
                <span className="kv-key">Point Doubling 2G</span>
                <span className="kv-val">{eccOut.data.twoG}</span>
                <span className="kv-key">Alice Public Qₐ = dₐ·G</span>
                <span className="kv-val">{eccOut.data.Qa}</span>
                <span className="kv-key">Bob Public Q_b = d_b·G</span>
                <span className="kv-val">{eccOut.data.Qb}</span>
                <span className="kv-key">Shared Secret dₐ·Q_b</span>
                <span className="kv-val">{eccOut.data.Sa}</span>
                <span className="kv-key">Shared Secret d_b·Qₐ</span>
                <span className="kv-val">{eccOut.data.Sb}</span>
              </div>
              <div className={`banner ${eccOut.data.verified ? 'success' : 'danger'}`}>
                <CheckCircle2 size={15} />
                <span>
                  {eccOut.data.verified
                    ? `ECDH Point Agreement Verified: Alice and Bob both arrived at ${eccOut.data.Sa}`
                    : 'Shared secret points did not match.'}
                </span>
              </div>
            </div>
          ) : (
            <div className="banner danger">
              <AlertTriangle size={15} />
              <span>{eccOut.error}</span>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
