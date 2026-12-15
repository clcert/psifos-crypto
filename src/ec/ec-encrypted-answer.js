/**
 * Respuesta cifrada de una pregunta CLOSED, sobre EC — espejo de
 * `app/psifos/crypto/tally/homomorphic/encrypted_answer.py`.
 *
 * Sustituye a `EncryptedCloseAnswer` de `jscrypto/encypted-answers.js`, que se
 * conserva intacto para MIXNET/STVNC.
 *
 * Lo que produce es exactamente el JSON del contrato (docs/ecc-wire-format.md):
 * el worker puede devolverlo tal cual, sin round-trip por un `fromJSONObject`.
 */

import { challengeDisjunctive } from "./hashing.js";
import {
  ECCiphertext,
  ECZKProof,
  encrypt,
  generateDisjunctiveProof,
  generatePlaintexts,
} from "./ecelgamal.js";

/**
 * Agrupa las opciones mutuamente excluyentes por la etiqueta entre parentesis
 * de `formal_options`, p.ej. "Juana Perez (Lista A)" -> grupo "Lista A".
 *
 * El orden de los grupos es el de primera aparicion, que es el que el backend
 * reconstruye al verificar. Devuelve un array de arrays de indices.
 */
export function groupExcludedOptions(formalOptions) {
  const groups = new Map();
  formalOptions.forEach((option, index) => {
    const match = /\(([^)]*)\)/.exec(option);
    if (!match) return;
    const tag = match[1];
    if (!groups.has(tag)) groups.set(tag, []);
    groups.get(tag).push(index);
  });
  return [...groups.values()];
}

/**
 * Cifra una respuesta y genera todas sus pruebas.
 *
 * @param {object} params
 * @param {ECPublicKey} params.pk
 * @param {number} params.totalOptions
 * @param {number} params.minAnswers
 * @param {number} params.maxAnswers
 * @param {number[]} params.answer  indices de las opciones marcadas
 * @param {number[][]} [params.excludedGroups]  grupos de indices excluyentes
 * @param {function} [params.rng]  inyectable para reproducir vectores
 * @param {function} [params.onProgress]
 * @returns {object} el JSON canonico de `EncryptedAnswer`
 */
export function encryptClosedAnswer({
  pk,
  totalOptions,
  minAnswers,
  maxAnswers,
  answer,
  excludedGroups = null,
  rng = (curve) => curve.randomScalar(),
  onProgress = null,
}) {
  const curve = pk.curve;
  const selected = new Set(answer);
  const binary = generatePlaintexts(curve, 0, 1);

  const choices = [];
  const randomness = [];
  const individualProofs = [];

  for (let index = 0; index < totalOptions; index++) {
    // `plaintextIndex` es un NUMBER. El worker de Zp usa `BigInt.ONE` aqui y
    // la comparacion `p_num === real_index` da false siempre: ambas
    // sub-pruebas se simulan y solo funciona por accidente.
    const plaintextIndex = selected.has(index) ? 1 : 0;
    const r = rng(curve);
    const ciphertext = encrypt(pk, binary[plaintextIndex], r);

    choices.push(ciphertext);
    randomness.push(r);
    individualProofs.push(
      generateDisjunctiveProof(pk, ciphertext, binary, plaintextIndex, r, rng)
    );

    if (onProgress) onProgress((index + 1) / (totalOptions + 1));
  }

  const excludedProofs = [];
  for (const members of excludedGroups || []) {
    // Un grupo de una sola opcion ya queda cubierto por su prueba individual.
    if (members.length === 1) {
      excludedProofs.push([]);
      continue;
    }
    const groupSum = members
      .map((i) => choices[i])
      .reduce((acc, c) => (acc === null ? c : acc.add(c)), null);
    const groupRandomness = curve.modN(
      members.reduce((acc, i) => acc + randomness[i], 0n)
    );
    const groupValue = members.filter((i) => selected.has(i)).length;
    excludedProofs.push(
      generateDisjunctiveProof(pk, groupSum, binary, groupValue, groupRandomness, rng)
    );
  }

  const total = choices.reduce((acc, c) => (acc === null ? c : acc.add(c)), null);
  const totalRandomness = curve.modN(randomness.reduce((a, b) => a + b, 0n));
  const overallPlaintexts = generatePlaintexts(curve, minAnswers, maxAnswers);
  const overallProof = generateDisjunctiveProof(
    pk,
    total,
    overallPlaintexts,
    selected.size - minAnswers,
    totalRandomness,
    rng
  );

  if (onProgress) onProgress(1);

  return {
    enc_ans_type: "encrypted_closed_answer",
    choices: choices.map((c) => c.toJSON()),
    individual_proofs: individualProofs.map((g) => g.map((p) => p.toJSON())),
    excluded_proofs: excludedGroups
      ? excludedProofs.map((g) => g.map((p) => p.toJSON()))
      : null,
    overall_proof: overallProof.map((p) => p.toJSON()),
  };
}

/**
 * Verifica una respuesta cifrada con la misma logica que el servidor.
 *
 * Sirve para que el votante pueda auditar su propia papeleta antes de
 * enviarla, sin depender de que el servidor la acepte.
 */
export function verifyClosedAnswer({
  pk,
  encryptedAnswer,
  minAnswers,
  maxAnswers,
  excludedGroups = null,
}) {
  const curve = pk.curve;
  const binary = generatePlaintexts(curve, 0, 1);
  const choices = encryptedAnswer.choices.map((c) =>
    ECCiphertext.fromJSON(curve, c, pk)
  );

  if (choices.length !== encryptedAnswer.individual_proofs.length) return false;

  for (let index = 0; index < choices.length; index++) {
    if (!choices[index].isValid()) return false;
    const proofs = encryptedAnswer.individual_proofs[index].map(ECZKProof.fromJSON);
    if (
      !choices[index].verifyDisjunctiveEncryptionProof(
        binary,
        proofs,
        challengeDisjunctive
      )
    ) {
      return false;
    }
  }

  if (excludedGroups) {
    if (!encryptedAnswer.excluded_proofs) return false;
    if (encryptedAnswer.excluded_proofs.length !== excludedGroups.length) return false;

    for (let g = 0; g < excludedGroups.length; g++) {
      const members = excludedGroups[g];
      const proofs = encryptedAnswer.excluded_proofs[g].map(ECZKProof.fromJSON);
      if (members.length === 1 && proofs.length === 0) continue;

      const groupSum = members
        .map((i) => choices[i])
        .reduce((acc, c) => (acc === null ? c : acc.add(c)), null);
      if (
        !groupSum.verifyDisjunctiveEncryptionProof(binary, proofs, challengeDisjunctive)
      ) {
        return false;
      }
    }
  }

  if (maxAnswers === null || maxAnswers === undefined) return true;

  const total = choices.reduce((acc, c) => (acc === null ? c : acc.add(c)), null);
  const overallPlaintexts = generatePlaintexts(curve, minAnswers, maxAnswers);
  const overallProofs = encryptedAnswer.overall_proof.map(ECZKProof.fromJSON);
  return total.verifyDisjunctiveEncryptionProof(
    overallPlaintexts,
    overallProofs,
    challengeDisjunctive
  );
}
