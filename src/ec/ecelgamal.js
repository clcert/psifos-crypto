/**
 * EC-ElGamal y pruebas de conocimiento cero — espejo exacto de
 * `app/psifos/crypto/ec/elgamal.py` en el backend.
 *
 * Reemplaza al ElGamal multiplicativo de `jscrypto/elgamal.js`, que se conserva
 * intacto para el camino MIXNET/STVNC.
 *
 * Todas las operaciones son negation-free: la negacion se aplica siempre al
 * escalar (`negScalar`), nunca al punto. En JavaScript `Point.negate()` existe
 * y seria valido, pero usar exactamente las mismas formulas que Python reduce
 * la superficie de divergencia, que es el riesgo dominante de esta migracion.
 */

import { InvalidEncoding } from "./curve.js";
import { challengeDisjunctive } from "./hashing.js";

/** Llave publica de la eleccion: Y = x*G. */
export class ECPublicKey {
  constructor(curve, y) {
    this.curve = curve;
    this.y = y;
    this.Y = curve.decodePoint(y);
  }

  static fromPoint(curve, point) {
    return new ECPublicKey(curve, curve.encodePoint(point));
  }

  static fromJSON(curve, data) {
    return new ECPublicKey(curve, data.y);
  }

  /** Combina llaves de custodios: Y = Y1 + Y2. */
  add(other) {
    if (this.curve.name !== other.curve.name) {
      throw new InvalidEncoding("llaves publicas de curvas distintas");
    }
    return ECPublicKey.fromPoint(this.curve, this.Y.add(other.Y));
  }

  equals(other) {
    return other instanceof ECPublicKey && this.y === other.y;
  }
}

/**
 * Un plaintext del camino homomorfico es siempre `v*G` con v entero pequeno.
 * Se cachea `negM = (-v)*G` porque las formulas negation-free lo necesitan en
 * cada verificacion de sub-prueba.
 */
export class ECPlaintext {
  constructor(curve, value) {
    this.curve = curve;
    this.value = value;
    this.m = curve.scalarMulBase(BigInt(value));
    this.negM = curve.scalarMulBase(curve.negScalar(BigInt(value)));
  }
}

/** Candidatos [min*G, ..., max*G] para una prueba disyuntiva. */
export function generatePlaintexts(curve, minPtxt = 0, maxPtxt = 1) {
  const out = [];
  for (let i = minPtxt; i <= maxPtxt; i++) out.push(new ECPlaintext(curve, i));
  return out;
}

/** Prueba de Chaum-Pedersen sobre una tupla Diffie-Hellman. */
export class ECZKProof {
  constructor(commitment, challenge, response) {
    this.commitment = commitment; // { A: hex, B: hex }
    this.challenge = challenge;
    this.response = response;
  }

  static fromJSON(data) {
    return new ECZKProof(
      { A: data.commitment.A, B: data.commitment.B },
      data.challenge,
      data.response
    );
  }

  toJSON() {
    return {
      commitment: { A: this.commitment.A, B: this.commitment.B },
      challenge: this.challenge,
      response: this.response,
    };
  }

  verify(curve, littleG, littleH, bigG, bigH) {
    const commitmentA = curve.decodePoint(this.commitment.A);
    const commitmentB = curve.decodePoint(this.commitment.B);
    const challenge = curve.decodeScalar(this.challenge);
    const response = curve.decodeScalar(this.response);

    // `pointsEqual` y no `.equals()`: en un grupo cociente como ristretto255
    // dos representantes de curva distintos son el mismo elemento del grupo.
    const left1 = curve.scalarMul(littleG, response);
    const right1 = commitmentA.add(curve.scalarMul(bigG, challenge));
    if (!curve.pointsEqual(left1, right1)) return false;

    const left2 = curve.scalarMul(littleH, response);
    const right2 = commitmentB.add(curve.scalarMul(bigH, challenge));
    return curve.pointsEqual(left2, right2);
  }
}

/** Ciphertext EC-ElGamal: (alpha, beta) = (r*G, r*Y + M). */
export class ECCiphertext {
  constructor(curve, alpha, beta, pk) {
    this.curve = curve;
    this.alpha = alpha;
    this.beta = beta;
    this.pk = pk;
    this._alpha = null;
    this._beta = null;
  }

  static fromPoints(curve, alphaPoint, betaPoint, pk) {
    const instance = new ECCiphertext(
      curve,
      curve.encodePoint(alphaPoint),
      curve.encodePoint(betaPoint),
      pk
    );
    instance._alpha = alphaPoint;
    instance._beta = betaPoint;
    return instance;
  }

  static fromJSON(curve, data, pk) {
    return new ECCiphertext(curve, data.alpha, data.beta, pk);
  }

  toJSON() {
    return { alpha: this.alpha, beta: this.beta };
  }

  alphaPoint() {
    if (this._alpha === null) this._alpha = this.curve.decodePoint(this.alpha);
    return this._alpha;
  }

  betaPoint() {
    if (this._beta === null) this._beta = this.curve.decodePoint(this.beta);
    return this._beta;
  }

  /** Suma homomorfica. */
  add(other) {
    return ECCiphertext.fromPoints(
      this.curve,
      this.alphaPoint().add(other.alphaPoint()),
      this.betaPoint().add(other.betaPoint()),
      this.pk
    );
  }

  /** Aplica el peso del votante. */
  scalarMul(weight) {
    return ECCiphertext.fromPoints(
      this.curve,
      this.curve.scalarMul(this.alphaPoint(), BigInt(weight)),
      this.curve.scalarMul(this.betaPoint(), BigInt(weight)),
      this.pk
    );
  }

  /**
   * alpha = O equivale a r = 0: beta queda igual a M y revela el voto en
   * claro, aunque la prueba disyuntiva lo acepte.
   */
  isValid() {
    try {
      return !this.curve.isIdentity(this.alphaPoint());
    } catch (error) {
      if (error instanceof InvalidEncoding) return false;
      throw error;
    }
  }

  verifyEncryptionProof(plaintext, proof) {
    return proof.verify(
      this.curve,
      this.curve.G,
      this.pk.Y,
      this.alphaPoint(),
      this.betaPoint().add(plaintext.negM)
    );
  }

  verifyDisjunctiveEncryptionProof(plaintexts, proofs, challengeGenerator) {
    if (plaintexts.length !== proofs.length) return false;

    const commitments = [];
    let challengeSum = 0n;
    for (let i = 0; i < proofs.length; i++) {
      if (!this.verifyEncryptionProof(plaintexts[i], proofs[i])) return false;
      commitments.push([
        this.curve.decodePoint(proofs[i].commitment.A),
        this.curve.decodePoint(proofs[i].commitment.B),
      ]);
      challengeSum += this.curve.decodeScalar(proofs[i].challenge);
    }

    return (
      challengeGenerator(this.curve, commitments) === this.curve.modN(challengeSum)
    );
  }
}

/** (alpha, beta) = (r*G, r*Y + M). */
export function encrypt(pk, plaintext, randomness) {
  const curve = pk.curve;
  return ECCiphertext.fromPoints(
    curve,
    curve.scalarMulBase(randomness),
    curve.scalarMul(pk.Y, randomness).add(plaintext.m),
    pk
  );
}

/** Prueba real de conocimiento de `randomness`. */
export function generateProof(pk, ciphertext, randomness, challengeGenerator, rng) {
  const curve = pk.curve;
  const w = rng(curve);
  const commitmentA = curve.scalarMulBase(w);
  const commitmentB = curve.scalarMul(pk.Y, w);
  const challenge = challengeGenerator([commitmentA, commitmentB]);
  const response = curve.modN(w + challenge * randomness);

  return new ECZKProof(
    { A: curve.encodePoint(commitmentA), B: curve.encodePoint(commitmentB) },
    curve.encodeScalar(challenge),
    curve.encodeScalar(response)
  );
}

/**
 * Prueba simulada para un candidato que no es el valor real.
 *
 *   A = s*G + (-c)*alpha
 *   B = s*Y + (-c)*(beta + negM)
 */
export function simulateProof(pk, ciphertext, plaintext, rng) {
  const curve = pk.curve;
  const challenge = rng(curve);
  const response = rng(curve);
  const negChallenge = curve.negScalar(challenge);

  const commitmentA = curve
    .scalarMulBase(response)
    .add(curve.scalarMul(ciphertext.alphaPoint(), negChallenge));
  const commitmentB = curve
    .scalarMul(pk.Y, response)
    .add(curve.scalarMul(ciphertext.betaPoint().add(plaintext.negM), negChallenge));

  return new ECZKProof(
    { A: curve.encodePoint(commitmentA), B: curve.encodePoint(commitmentB) },
    curve.encodeScalar(challenge),
    curve.encodeScalar(response)
  );
}

/**
 * Prueba disyuntiva CDS: una sub-prueba real y el resto simuladas.
 *
 * `realIndex` es un NUMBER, no un BigInt ni un objeto: el worker actual del
 * booth usa `plaintext_index = BigInt.ONE` y la comparacion `p_num === real_index`
 * da false siempre, de modo que ambas sub-pruebas se simulan y solo funciona
 * por accidente. Aqui la comparacion tiene que ser una identidad real.
 */
export function generateDisjunctiveProof(
  pk,
  ciphertext,
  plaintexts,
  realIndex,
  randomness,
  rng
) {
  const curve = pk.curve;
  if (typeof realIndex !== "number") {
    throw new TypeError(`realIndex debe ser number, llego ${typeof realIndex}`);
  }

  const proofs = new Array(plaintexts.length).fill(null);
  for (let i = 0; i < plaintexts.length; i++) {
    if (i !== realIndex) {
      proofs[i] = simulateProof(pk, ciphertext, plaintexts[i], rng);
    }
  }

  const deriveRealChallenge = (commitment) => {
    const commitments = [];
    for (let i = 0; i < proofs.length; i++) {
      if (i === realIndex) {
        commitments.push(commitment);
      } else {
        commitments.push([
          curve.decodePoint(proofs[i].commitment.A),
          curve.decodePoint(proofs[i].commitment.B),
        ]);
      }
    }
    const overall = challengeDisjunctive(curve, commitments);
    let simulatedSum = 0n;
    for (let i = 0; i < proofs.length; i++) {
      if (i !== realIndex) simulatedSum += curve.decodeScalar(proofs[i].challenge);
    }
    // modN y no `%`: `overall - simulatedSum` puede ser negativo.
    return curve.modN(overall - simulatedSum);
  };

  proofs[realIndex] = generateProof(
    pk,
    ciphertext,
    randomness,
    deriveRealChallenge,
    rng
  );
  return proofs;
}

/** Coeficiente de interpolacion de Lagrange en 0, mod N. */
export function ecLagrange(curve, indices, index) {
  let result = 1n;
  for (const other of indices) {
    if (other === index) continue;
    const numerator = BigInt(other);
    const denominator = curve.modN(BigInt(other) - BigInt(index));
    result = curve.modN(result * numerator * modInverse(denominator, curve.N));
  }
  return result;
}

function modInverse(value, modulus) {
  let [old_r, r] = [value, modulus];
  let [old_s, s] = [1n, 0n];
  while (r !== 0n) {
    const quotient = old_r / r;
    [old_r, r] = [r, old_r - quotient * r];
    [old_s, s] = [s, old_s - quotient * s];
  }
  return ((old_s % modulus) + modulus) % modulus;
}

/** Combina desencriptaciones parciales y devuelve el punto M. */
export function decrypt(curve, ciphertext, decryptionFactors) {
  const indices = decryptionFactors.map(([index]) => index);
  let result = ciphertext.betaPoint();
  for (const [index, factor] of decryptionFactors) {
    const coefficient = ecLagrange(curve, indices, index);
    result = result.add(curve.scalarMul(factor, curve.negScalar(coefficient)));
  }
  return result;
}
