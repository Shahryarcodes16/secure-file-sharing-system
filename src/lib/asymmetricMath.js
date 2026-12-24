import { gcdBigInt, modInverseBigInt, modExpBigInt } from './crypto';

function mod(a, m) {
  return ((a % m) + m) % m;
}

export function isPrimeBigInt(nVal) {
  const n = BigInt(nVal);
  if (n < 2n) return false;
  if (n === 2n || n === 3n) return true;
  if (n % 2n === 0n || n % 3n === 0n) return false;
  for (let i = 5n; i * i <= n; i += 6n) {
    if (n % i === 0n || n % (i + 2n) === 0n) return false;
  }
  return true;
}

export function runRsaMathDemo({ p, q, e, message }) {
  const pB = BigInt(p);
  const qB = BigInt(q);
  const eB = BigInt(e);
  const mB = BigInt(message);

  if (!isPrimeBigInt(pB) || !isPrimeBigInt(qB)) {
    throw new Error('Both p and q must be prime numbers.');
  }
  if (pB === qB) {
    throw new Error('Primes p and q must be distinct.');
  }

  const n = pB * qB;
  const phi = (pB - 1n) * (qB - 1n);

  if (eB <= 1n || eB >= phi) {
    throw new Error(`Public exponent e must satisfy 1 < e < φ(n) (${phi}).`);
  }
  if (gcdBigInt(eB, phi).result !== '1') {
    throw new Error(`e=${eB} is not coprime to φ(n)=${phi}. Choose another e.`);
  }
  if (mB < 0n || mB >= n) {
    throw new Error(`Message m must satisfy 0 ≤ m < n (${n}).`);
  }

  const dStr = modInverseBigInt(eB, phi);
  const d = BigInt(dStr);
  const ciphertext = modExpBigInt(mB, eB, n);
  const decrypted = modExpBigInt(ciphertext, d, n);

  return {
    p: pB.toString(),
    q: qB.toString(),
    n: n.toString(),
    phi: phi.toString(),
    e: eB.toString(),
    d: d.toString(),
    message: mB.toString(),
    ciphertext,
    decrypted,
    verified: decrypted === mB.toString(),
  };
}

export function runElGamalMathDemo({ p, g, x, k, message }) {
  const pB = BigInt(p);
  const gB = BigInt(g);
  const xB = BigInt(x);
  const kB = BigInt(k);
  const mB = BigInt(message);

  if (!isPrimeBigInt(pB) || pB < 5n) {
    throw new Error('p must be a prime number ≥ 5.');
  }
  if (gB <= 1n || gB >= pB) {
    throw new Error(`Generator g must satisfy 1 < g < p (${pB}).`);
  }
  if (xB <= 1n || xB >= pB - 1n) {
    throw new Error(`Private key x must satisfy 1 < x < p-1 (${pB - 1n}).`);
  }
  if (kB <= 1n || kB >= pB - 1n) {
    throw new Error(`Ephemeral key k must satisfy 1 < k < p-1 (${pB - 1n}).`);
  }
  if (mB < 0n || mB >= pB) {
    throw new Error(`Message m must satisfy 0 ≤ m < p (${pB}).`);
  }

  const y = BigInt(modExpBigInt(gB, xB, pB));
  const c1 = BigInt(modExpBigInt(gB, kB, pB));
  const sharedMask = BigInt(modExpBigInt(y, kB, pB));
  const c2 = mod(mB * sharedMask, pB);

  const sReceiver = BigInt(modExpBigInt(c1, xB, pB));
  const sInv = BigInt(modInverseBigInt(sReceiver, pB));
  const decrypted = mod(c2 * sInv, pB);

  return {
    p: pB.toString(),
    g: gB.toString(),
    x: xB.toString(),
    y: y.toString(),
    k: kB.toString(),
    message: mB.toString(),
    c1: c1.toString(),
    c2: c2.toString(),
    sharedMask: sharedMask.toString(),
    sInv: sInv.toString(),
    decrypted: decrypted.toString(),
    verified: decrypted === mB,
  };
}

// Elliptic Curve over F_p: y^2 = x^3 + a*x + b (mod p)
function ecAdd(P, Q, a, p) {
  if (!P) return Q;
  if (!Q) return P;
  if (P.x === Q.x && mod(P.y + Q.y, p) === 0n) return null; // Point at infinity

  let lambda;
  if (P.x === Q.x && P.y === Q.y) {
    // Point doubling
    const num = mod(3n * P.x * P.x + a, p);
    const denInv = modInverseBigInt(mod(2n * P.y, p), p);
    if (denInv === null) return null;
    lambda = mod(num * BigInt(denInv), p);
  } else {
    // Point addition
    const num = mod(Q.y - P.y, p);
    const denInv = modInverseBigInt(mod(Q.x - P.x, p), p);
    if (denInv === null) return null;
    lambda = mod(num * BigInt(denInv), p);
  }

  const xr = mod(lambda * lambda - P.x - Q.x, p);
  const yr = mod(lambda * (P.x - xr) - P.y, p);
  return { x: xr, y: yr };
}

function ecMul(k, G, a, p) {
  let result = null;
  let addend = G;
  let scalar = BigInt(k);
  while (scalar > 0n) {
    if (scalar & 1n) {
      result = ecAdd(result, addend, a, p);
    }
    addend = ecAdd(addend, addend, a, p);
    scalar >>= 1n;
  }
  return result;
}

function fmtPoint(pt) {
  return pt ? `(${pt.x.toString()}, ${pt.y.toString()})` : 'O (Point at Infinity)';
}

export function runEccMathDemo({ p, a, b, gx, gy, da, db }) {
  const pB = BigInt(p);
  const aB = BigInt(a);
  const bB = BigInt(b);
  const G = { x: mod(BigInt(gx), pB), y: mod(BigInt(gy), pB) };
  const daB = BigInt(da);
  const dbB = BigInt(db);

  if (!isPrimeBigInt(pB) || pB < 5n) {
    throw new Error('Field prime p must be ≥ 5.');
  }
  const disc = mod(4n * aB * aB * aB + 27n * bB * bB, pB);
  if (disc === 0n) {
    throw new Error('Singular curve (4a³ + 27b² ≡ 0 mod p). Choose different a, b.');
  }

  const lhs = mod(G.y * G.y, pB);
  const rhs = mod(G.x * G.x * G.x + aB * G.x + bB, pB);
  if (lhs !== rhs) {
    throw new Error(`Generator G(${G.x}, ${G.y}) is not on curve y² ≡ x³ + ${aB}x + ${bB} (mod ${pB}).`);
  }
  if (daB < 1n || dbB < 1n) {
    throw new Error('Private scalars dA and dB must be ≥ 1.');
  }

  const twoG = ecAdd(G, G, aB, pB);
  const Qa = ecMul(daB, G, aB, pB);
  const Qb = ecMul(dbB, G, aB, pB);
  const Sa = ecMul(daB, Qb, aB, pB);
  const Sb = ecMul(dbB, Qa, aB, pB);

  const verified = Boolean(Sa && Sb && Sa.x === Sb.x && Sa.y === Sb.y);

  return {
    curve: `y² ≡ x³ + ${aB}x + ${bB} (mod ${pB})`,
    G: fmtPoint(G),
    twoG: fmtPoint(twoG),
    Qa: fmtPoint(Qa),
    Qb: fmtPoint(Qb),
    Sa: fmtPoint(Sa),
    Sb: fmtPoint(Sb),
    verified,
  };
}

export function runDiffieHellmanDemo({ p, g, a, b }) {
  const pB = BigInt(p);
  const gB = BigInt(g);
  const aB = BigInt(a);
  const bB = BigInt(b);

  if (!isPrimeBigInt(pB) || pB < 5n) {
    throw new Error('Prime modulus p must be a prime ≥ 5.');
  }
  if (gB <= 1n || gB >= pB) {
    throw new Error(`Generator g must satisfy 1 < g < p (${pB}).`);
  }
  if (aB <= 1n || aB >= pB - 1n) {
    throw new Error(`Alice private key a must satisfy 1 < a < p-1 (${pB - 1n}).`);
  }
  if (bB <= 1n || bB >= pB - 1n) {
    throw new Error(`Bob private key b must satisfy 1 < b < p-1 (${pB - 1n}).`);
  }

  const A = modExpBigInt(gB, aB, pB);
  const B = modExpBigInt(gB, bB, pB);
  const sharedAlice = modExpBigInt(B, aB, pB);
  const sharedBob = modExpBigInt(A, bB, pB);

  return {
    p: pB.toString(),
    g: gB.toString(),
    a: aB.toString(),
    b: bB.toString(),
    A,
    B,
    sharedAlice,
    sharedBob,
    verified: sharedAlice === sharedBob,
  };
}
