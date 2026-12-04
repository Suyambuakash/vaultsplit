// secp256k1 Curve Constants (Industry-Standard 256-bit Elliptic Curve)
const P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2Fn;
const N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n;
const G = {
  x: 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798n,
  y: 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8n,
};

const mod = (a, m) => ((a % m) + m) % m;

function modInv(a, m) {
  a = mod(a, m);
  if (a === 0n) throw new Error("Modular inverse of 0 does not exist");
  let [oldR, r] = [a, m];
  let [oldS, s] = [1n, 0n];
  while (r !== 0n) {
    const q = oldR / r;
    [oldR, r] = [r, oldR - q * r];
    [oldS, s] = [s, oldS - q * s];
  }
  return mod(oldS, m);
}

function pointAdd(p1, p2) {
  if (!p1) return p2;
  if (!p2) return p1;
  if (p1.x === p2.x && p1.y !== p2.y) return null;
  let lam;
  if (p1.x === p2.x && p1.y === p2.y) {
    if (p1.y === 0n) return null;
    lam = mod(3n * p1.x * p1.x * modInv(2n * p1.y, P), P);
  } else {
    lam = mod((p2.y - p1.y) * modInv(p2.x - p1.x, P), P);
  }
  const x3 = mod(lam * lam - p1.x - p2.x, P);
  const y3 = mod(lam * (p1.x - x3) - p1.y, P);
  return { x: x3, y: y3 };
}

function pointMul(k, pt) {
  k = mod(k, N);
  let res = null;
  let addend = pt;
  while (k > 0n) {
    if (k & 1n) res = pointAdd(res, addend);
    addend = pointAdd(addend, addend);
    k >>= 1n;
  }
  return res;
}

const serializePoint = (pt) => ({ x: pt.x.toString(16), y: pt.y.toString(16) });
const parsePoint = (obj) => ({ x: BigInt("0x" + obj.x), y: BigInt("0x" + obj.y) });

export function randomScalar() {
  const bytes = new Uint8Array(32);
  let val;
  do {
    crypto.getRandomValues(bytes);
    val = BigInt("0x" + Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join(""));
  } while (val <= 0n || val >= N);
  return val;
}

function scalarToBytes32(scalar) {
  const hex = scalar.toString(16).padStart(64, "0");
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function evalPoly(coeffs, x) {
  let res = 0n;
  let xPow = 1n;
  for (const c of coeffs) {
    res = mod(res + c * xPow, N);
    xPow = mod(xPow * x, N);
  }
  return res;
}

// 1. Shamir Split + Feldman VSS Commitments
export function splitSecretWithVSS(secret, threshold, totalShares) {
  const coeffs = [secret];
  for (let k = 1; k < threshold; k++) coeffs.push(randomScalar());

  const commitments = coeffs.map((c) => serializePoint(pointMul(c, G)));
  const shares = [];
  for (let i = 1; i <= totalShares; i++) {
    const x = BigInt(i);
    const y = evalPoly(coeffs, x);
    shares.push({ x: i, y: y.toString(16) });
  }
  return { shares, commitments };
}

// 2. Feldman VSS Individual Share Verification (Catches Fake/Tampered Shares!)
export function verifyShareVSS(share, commitments) {
  try {
    const x = BigInt(share.x);
    const y = BigInt("0x" + share.y);
    const lhs = pointMul(y, G);

    let rhs = null;
    let xPow = 1n;
    for (const cObj of commitments) {
      const cPt = parsePoint(cObj);
      rhs = pointAdd(rhs, pointMul(xPow, cPt));
      xPow = mod(xPow * x, N);
    }
    return lhs !== null && rhs !== null && lhs.x === rhs.x && lhs.y === rhs.y;
  } catch {
    return false;
  }
}

// 3. Proactive Share Rotation (Zero-Intercept Polynomial g(0)=0; Secret Unchanged!)
export function rotateSharesProactive(oldShares, oldCommitments, threshold) {
  const gCoeffs = [0n]; // g(0) = 0 preserves Master AES Key!
  for (let k = 1; k < threshold; k++) gCoeffs.push(randomScalar());

  const newCommitments = oldCommitments.map((cObj, k) => {
    if (k === 0) return cObj;
    const oldPt = parsePoint(cObj);
    const deltaPt = pointMul(gCoeffs[k], G);
    return serializePoint(pointAdd(oldPt, deltaPt));
  });

  const newShares = oldShares.map((s) => {
    const x = BigInt(s.x);
    const yOld = BigInt("0x" + s.y);
    const yNew = mod(yOld + evalPoly(gCoeffs, x), N);
    return { x: s.x, y: yNew.toString(16), epoch: (s.epoch || 1) + 1 };
  });

  return { newShares, newCommitments };
}

// 4. Lagrange Interpolation at x = 0
export function reconstructSecret(shares) {
  let secret = 0n;
  for (let j = 0; j < shares.length; j++) {
    const xj = BigInt(shares[j].x);
    const yj = BigInt("0x" + shares[j].y);
    let num = 1n, den = 1n;
    for (let m = 0; m < shares.length; m++) {
      if (m !== j) {
        const xm = BigInt(shares[m].x);
        num = mod(num * -xm, N);
        den = mod(den * (xj - xm), N);
      }
    }
    const coeff = mod(num * modInv(den, N), N);
    secret = mod(secret + yj * coeff, N);
  }
  return secret;
}

// 5. Client-Side AES-256-GCM File Encryption & Decryption
export async function encryptFileAES(file, secretScalar) {
  const keyBytes = scalarToBytes32(secretScalar);
  const cryptoKey = await crypto.subtle.importKey("raw", keyBytes, "AES-GCM", false, ["encrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const buffer = await file.arrayBuffer();
  const encrypted = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, cryptoKey, buffer);

  const ivHex = Array.from(iv, (b) => b.toString(16).padStart(2, "0")).join("");
  return { encryptedBlob: new Blob([encrypted]), ivHex };
}

export async function decryptFileAES(arrayBuffer, ivHex, secretScalar) {
  const keyBytes = scalarToBytes32(secretScalar);
  const cryptoKey = await crypto.subtle.importKey("raw", keyBytes, "AES-GCM", false, ["decrypt"]);
  const iv = new Uint8Array(ivHex.match(/.{1,2}/g).map((b) => parseInt(b, 16)));
  return await crypto.subtle.decrypt({ name: "AES-GCM", iv }, cryptoKey, arrayBuffer);
}