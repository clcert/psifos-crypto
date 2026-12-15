/**
 * Desencriptacion parcial del escrutinio por parte de un custodio — espejo de
 * `app/psifos/crypto/ec/tally.py`.
 *
 * Sustituye a `HomomorphicTally.doDecrypt` de `jscrypto/tally.js`, que se
 * conserva intacto para MIXNET/STVNC.
 *
 * El custodio nunca ve el resultado: produce `d = x * alpha` para cada opcion
 * y una prueba de que lo hizo con su clave, sin revelarla. Es el servidor
 * quien combina las de todos y resuelve el conteo.
 */

import { getCurve, InvalidEncoding } from "./curve.js";
import { challengeFiatshamir } from "./hashing.js";
import { ECCiphertext, ECZKProof, ecLagrange } from "./ecelgamal.js";

/**
 * Factor de desencriptacion de una opcion y su prueba de tupla DH.
 *
 * `nonce` solo se inyecta desde los tests con vectores. En produccion sale del
 * CSPRNG: repetirlo con dos ciphertexts distintos revela la clave del custodio.
 */
export function decryptionFactorAndProof(curve, secret, ciphertext, nonce = null) {
  const alpha = ciphertext.alphaPoint();
  const factor = curve.scalarMul(alpha, secret);

  const w = nonce === null ? curve.randomScalar() : nonce;
  const commitmentA = curve.scalarMulBase(w);
  const commitmentB = curve.scalarMul(alpha, w);
  const challenge = challengeFiatshamir(curve, [commitmentA, commitmentB]);
  const response = curve.modN(w + challenge * secret);

  return {
    factor: curve.encodePoint(factor),
    proof: new ECZKProof(
      { A: curve.encodePoint(commitmentA), B: curve.encodePoint(commitmentB) },
      curve.encodeScalar(challenge),
      curve.encodeScalar(response)
    ),
  };
}

/**
 * Desencripta parcialmente el tally completo.
 *
 * @returns el payload de POST /{short_name}/trustee/decrypt-and-prove
 */
export function decryptTally({
  curve,
  secret,
  encryptedTally,
  pk = null,
  nonces = null,
  onProgress = null,
}) {
  const factors = [];
  const proofs = [];

  encryptedTally.forEach((raw, index) => {
    const ciphertext =
      raw instanceof ECCiphertext ? raw : ECCiphertext.fromJSON(curve, raw, pk);
    const { factor, proof } = decryptionFactorAndProof(
      curve,
      secret,
      ciphertext,
      nonces ? nonces[index] : null
    );
    factors.push(factor);
    proofs.push(proof.toJSON());
    if (onProgress) onProgress((index + 1) / encryptedTally.length);
  });

  return {
    tally_type: "homomorphic",
    decryption_factors: factors,
    decryption_proofs: proofs,
  };
}

/**
 * Verifica las desencriptaciones parciales de un custodio.
 *
 * Se expone en el cliente para que el propio custodio pueda comprobar lo que
 * va a enviar antes de enviarlo, y para el verificador independiente.
 */
export function verifyDecryptionFactors({
  curve,
  verificationKey,
  encryptedTally,
  decryption,
  pk = null,
}) {
  const factors = decryption.decryption_factors;
  const proofs = decryption.decryption_proofs;
  if (encryptedTally.length !== factors.length) return false;
  if (encryptedTally.length !== proofs.length) return false;

  try {
    const trusteeKey = curve.decodePoint(verificationKey);
    for (let index = 0; index < encryptedTally.length; index++) {
      const raw = encryptedTally[index];
      const ciphertext =
        raw instanceof ECCiphertext ? raw : ECCiphertext.fromJSON(curve, raw, pk);
      const factor = curve.decodePoint(factors[index]);
      const proof = ECZKProof.fromJSON(proofs[index]);

      const okG = proof.verify(
        curve,
        curve.G,
        ciphertext.alphaPoint(),
        trusteeKey,
        factor
      );
      if (!okG) return false;

      // El reto tiene que salir del commitment, no venir dado: si no, un
      // custodio podria elegirlo a conveniencia.
      const commitmentA = curve.decodePoint(proof.commitment.A);
      const commitmentB = curve.decodePoint(proof.commitment.B);
      if (
        challengeFiatshamir(curve, [commitmentA, commitmentB]) !==
        curve.decodeScalar(proof.challenge)
      ) {
        return false;
      }
    }
  } catch (error) {
    if (error instanceof InvalidEncoding) return false;
    throw error;
  }
  return true;
}

/**
 * Combina las desencriptaciones parciales y devuelve el punto `m*G` de cada
 * opcion.
 *
 * Resolver `m` es un logaritmo discreto acotado por el numero de votantes; lo
 * hace el servidor, que es quien tiene la tabla precomputada. Aqui se expone
 * la combinacion para el verificador independiente.
 */
export function combineDecryptions({ curve, encryptedTally, decryptions, pk = null }) {
  const indices = decryptions.map((d) => d.trustee_id);

  return encryptedTally.map((raw, option) => {
    const ciphertext =
      raw instanceof ECCiphertext ? raw : ECCiphertext.fromJSON(curve, raw, pk);
    let result = ciphertext.betaPoint();
    for (const decryption of decryptions) {
      const coefficient = ecLagrange(curve, indices, decryption.trustee_id);
      const factor = curve.decodePoint(decryption.decryption_factors[option]);
      result = result.add(curve.scalarMul(factor, curve.negScalar(coefficient)));
    }
    return result;
  });
}

/** Resuelve el conteo por busqueda directa, para rangos pequenos. */
export function resolveCounts({ curve, points, maxCount }) {
  const table = new Map();
  let accumulated = curve.identity();
  table.set(curve.encodePoint(accumulated), 0);
  for (let m = 1; m <= maxCount; m++) {
    accumulated = accumulated.add(curve.G);
    table.set(curve.encodePoint(accumulated), m);
  }
  return points.map((point) => {
    const value = table.get(curve.encodePoint(point));
    return value === undefined ? null : value;
  });
}

export { getCurve };
