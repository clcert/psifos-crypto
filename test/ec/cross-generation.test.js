/**
 * Los cuatro tests cruzados que dan sentido a los vectores.
 *
 *   1. Python verifica 05_encrypted_answer.json   -> backend, test_ec_vectors.py
 *   2. JS genera con la misma aleatoriedad y coincide BYTE A BYTE  -> aqui
 *   3. JS verifica 05_encrypted_answer.json                        -> aqui
 *   4. Python genera lo mismo que JS               -> implicito en (2), porque
 *      los vectores los produjo Python
 *
 * (2) es el unico test que detecta una divergencia en la GENERACION: los demas
 * solo cubren la verificacion, y un generador roto en el navegador produciria
 * papeletas que el servidor rechaza sin que ningun test lo avise.
 *
 * Para que (2) sea posible, `generateDisjunctiveProof` acepta un `rng`
 * inyectable, y aqui se replica el PRNG determinista de
 * `scripts/generate_ec_vectors.py`. Ese PRNG es deterministico A PROPOSITO y
 * no debe salir nunca de los tests.
 */

import { readFileSync, existsSync, readdirSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { sha256 } from "@noble/hashes/sha2.js";
import { describe, expect, it } from "vitest";

import { getCurve } from "../../src/ec/curve.js";
import { challengeDisjunctive } from "../../src/ec/hashing.js";
import {
  ECCiphertext,
  ECPublicKey,
  ECZKProof,
  decrypt,
  encrypt,
  generateDisjunctiveProof,
  generatePlaintexts,
} from "../../src/ec/ecelgamal.js";

const here = dirname(fileURLToPath(import.meta.url));
const VECTORS_ROOT = resolve(here, "..", "vectors", "ecc");

const CURVE_DIRS = existsSync(VECTORS_ROOT)
  ? readdirSync(VECTORS_ROOT, { withFileTypes: true })
      .filter((entry) => entry.isDirectory())
      .map((entry) => entry.name)
      .sort()
  : [];

function load(curveName, filename) {
  return JSON.parse(readFileSync(join(VECTORS_ROOT, curveName, filename), "utf-8"));
}

const SEED = new TextEncoder().encode("psifos/ecc/v1/test-vectors");

/** Replica exacta de `DeterministicRNG` de scripts/generate_ec_vectors.py. */
function makeDeterministicRNG(label) {
  const labelBytes = new TextEncoder().encode(label);
  let counter = 0;
  return (curve) => {
    for (;;) {
      counter += 1;
      const counterBytes = new Uint8Array(8);
      new DataView(counterBytes.buffer).setBigUint64(0, BigInt(counter), false);
      const payload = new Uint8Array(SEED.length + labelBytes.length + 8);
      payload.set(SEED, 0);
      payload.set(labelBytes, SEED.length);
      payload.set(counterBytes, SEED.length + labelBytes.length);

      const digest = sha256(payload).slice(0, curve.scalarBytes);
      let hex = "";
      for (const byte of digest) hex += byte.toString(16).padStart(2, "0");
      const candidate = BigInt("0x" + hex);
      if (candidate >= 1n && candidate < curve.N) return candidate;
    }
  };
}

describe.each(CURVE_DIRS)("tests cruzados [%s]", (curveName) => {
  // --- (3) JS verifica lo que genero Python ------------------------------

  it("verifica las pruebas disyuntivas del backend", () => {
    const data = load(curveName, "03_proofs.json");
    const curve = getCurve(data.curve);
    const pk = ECPublicKey.fromJSON(curve, data.public_key);

    for (const entry of data.valid) {
      const ciphertext = ECCiphertext.fromJSON(curve, entry.ciphertext, pk);
      const proofs = entry.proof.map(ECZKProof.fromJSON);
      const plaintexts = generatePlaintexts(curve, 0, entry.num_candidates - 1);
      expect(
        ciphertext.verifyDisjunctiveEncryptionProof(plaintexts, proofs, challengeDisjunctive),
        entry.label
      ).toBe(true);
    }
  });

  it("rechaza las pruebas alteradas del backend", () => {
    const data = load(curveName, "03_proofs.json");
    const curve = getCurve(data.curve);
    const pk = ECPublicKey.fromJSON(curve, data.public_key);
    const plaintexts = generatePlaintexts(curve, 0, 1);

    for (const entry of data.mutated) {
      const ciphertext = ECCiphertext.fromJSON(curve, entry.ciphertext, pk);
      const proofs = entry.proof.map(ECZKProof.fromJSON);
      expect(
        ciphertext.verifyDisjunctiveEncryptionProof(plaintexts, proofs, challengeDisjunctive),
        entry.label
      ).toBe(false);
    }
  });

  it("verifica la papeleta completa del backend", () => {
    const data = load(curveName, "05_encrypted_answer.json");
    const curve = getCurve(data.curve);
    const pk = ECPublicKey.fromJSON(curve, data.public_key);
    const question = data.question;
    const answer = data.encrypted_answer;

    const binary = generatePlaintexts(curve, 0, 1);
    const choices = answer.choices.map((c) => ECCiphertext.fromJSON(curve, c, pk));
    expect(choices.length).toBe(question.total_options);

    choices.forEach((ciphertext, index) => {
      expect(ciphertext.isValid(), `alpha invalido en la opcion ${index}`).toBe(true);
      const proofs = answer.individual_proofs[index].map(ECZKProof.fromJSON);
      expect(
        ciphertext.verifyDisjunctiveEncryptionProof(binary, proofs, challengeDisjunctive),
        `prueba individual ${index}`
      ).toBe(true);
    });

    question.excluded_groups.forEach((members, groupIndex) => {
      const groupSum = members
        .map((i) => choices[i])
        .reduce((acc, ciphertext) => (acc === null ? ciphertext : acc.add(ciphertext)), null);
      const proofs = answer.excluded_proofs[groupIndex].map(ECZKProof.fromJSON);
      expect(
        groupSum.verifyDisjunctiveEncryptionProof(binary, proofs, challengeDisjunctive),
        `grupo excluido ${groupIndex}`
      ).toBe(true);
    });

    const total = choices.reduce((acc, c) => (acc === null ? c : acc.add(c)), null);
    const overallPlaintexts = generatePlaintexts(
      curve,
      question.min_answers,
      question.max_answers
    );
    const overall = answer.overall_proof.map(ECZKProof.fromJSON);
    expect(
      total.verifyDisjunctiveEncryptionProof(overallPlaintexts, overall, challengeDisjunctive),
      "prueba global"
    ).toBe(true);
  });

  it("descifra la papeleta del backend al voto esperado", () => {
    const data = load(curveName, "05_encrypted_answer.json");
    const curve = getCurve(data.curve);
    const pk = ECPublicKey.fromJSON(curve, data.public_key);
    const secret = curve.decodeScalar(data.secret_key);
    const selected = new Set(data.answer);

    data.encrypted_answer.choices.forEach((raw, index) => {
      const ciphertext = ECCiphertext.fromJSON(curve, raw, pk);
      const factor = curve.scalarMul(ciphertext.alphaPoint(), secret);
      const plaintext = decrypt(curve, ciphertext, [[1, factor]]);
      const value = plaintext.equals(curve.G) ? 1 : 0;
      expect(value, `opcion ${index}`).toBe(selected.has(index) ? 1 : 0);
    });
  });

  // --- (2) JS genera lo mismo que Python, byte a byte --------------------

  it("genera las mismas pruebas disyuntivas que el backend, byte a byte", () => {
    const data = load(curveName, "03_proofs.json");
    const curve = getCurve(data.curve);
    const rng = makeDeterministicRNG(`proofs/${curve.name}`);

    const secret = rng(curve);
    expect(curve.encodeScalar(secret)).toBe(data.secret_key);

    const pk = ECPublicKey.fromPoint(curve, curve.scalarMulBase(secret));
    expect(pk.y).toBe(data.public_key.y);

    for (const entry of data.valid) {
      const plaintexts = generatePlaintexts(curve, 0, entry.num_candidates - 1);
      const randomness = rng(curve);
      expect(curve.encodeScalar(randomness), `randomness de "${entry.label}"`).toBe(
        entry.randomness
      );

      const ciphertext = encrypt(pk, plaintexts[entry.real_index], randomness);
      expect(ciphertext.toJSON(), `ciphertext de "${entry.label}"`).toEqual(entry.ciphertext);

      const proofs = generateDisjunctiveProof(
        pk,
        ciphertext,
        plaintexts,
        entry.real_index,
        randomness,
        rng
      );
      expect(
        proofs.map((p) => p.toJSON()),
        `prueba de "${entry.label}"`
      ).toEqual(entry.proof);
    }
  });

  it("genera la misma papeleta que el backend, byte a byte", () => {
    const data = load(curveName, "05_encrypted_answer.json");
    const curve = getCurve(data.curve);
    const rng = makeDeterministicRNG(`answer/${curve.name}`);

    const secret = rng(curve);
    const pk = ECPublicKey.fromPoint(curve, curve.scalarMulBase(secret));
    expect(pk.y).toBe(data.public_key.y);

    const question = data.question;
    const selected = new Set(data.answer);
    const binary = generatePlaintexts(curve, 0, 1);

    const choices = [];
    const randomnessList = [];
    const individualProofs = [];

    for (let index = 0; index < question.total_options; index++) {
      const value = selected.has(index) ? 1 : 0;
      const randomness = rng(curve);
      const ciphertext = encrypt(pk, binary[value], randomness);
      choices.push(ciphertext);
      randomnessList.push(randomness);
      individualProofs.push(
        generateDisjunctiveProof(pk, ciphertext, binary, value, randomness, rng)
      );
    }

    const excludedProofs = [];
    for (const members of question.excluded_groups) {
      const groupSum = members
        .map((i) => choices[i])
        .reduce((acc, c) => (acc === null ? c : acc.add(c)), null);
      const groupRandomness = curve.modN(
        members.reduce((acc, i) => acc + randomnessList[i], 0n)
      );
      const groupValue = members.filter((i) => selected.has(i)).length;
      excludedProofs.push(
        generateDisjunctiveProof(pk, groupSum, binary, groupValue, groupRandomness, rng)
      );
    }

    const total = choices.reduce((acc, c) => (acc === null ? c : acc.add(c)), null);
    const totalRandomness = curve.modN(randomnessList.reduce((a, b) => a + b, 0n));
    const overallPlaintexts = generatePlaintexts(
      curve,
      question.min_answers,
      question.max_answers
    );
    const overallProof = generateDisjunctiveProof(
      pk,
      total,
      overallPlaintexts,
      data.answer.length - question.min_answers,
      totalRandomness,
      rng
    );

    const produced = {
      enc_ans_type: "encrypted_closed_answer",
      choices: choices.map((c) => c.toJSON()),
      individual_proofs: individualProofs.map((group) => group.map((p) => p.toJSON())),
      excluded_proofs: excludedProofs.map((group) => group.map((p) => p.toJSON())),
      overall_proof: overallProof.map((p) => p.toJSON()),
    };

    // Comparacion estructural, no de bytes de JSON: el backend serializa con
    // `sort_keys=True` y el orden de claves de un objeto JSON no forma parte
    // del contrato. Es seguro que no lo forme porque el transcript de
    // Fiat-Shamir no hashea JSON, sino los puntos como bytes crudos de ancho
    // fijo; ninguna reordenacion de claves puede alterar un reto.
    expect(produced).toEqual(data.encrypted_answer);

    // Lo que si es byte a byte son los VALORES: cada punto y cada escalar.
    const flatten = (obj) => JSON.stringify(obj, Object.keys(obj).sort());
    expect(flatten(produced)).toBe(flatten(data.encrypted_answer));
  });
});

// --- guardias de regresion --------------------------------------------------

describe("guardias", () => {
  it("generateDisjunctiveProof exige un realIndex numerico", () => {
    // El worker actual del booth pasa `BigInt.ONE`, y la comparacion
    // `p_num === real_index` da false siempre: ambas sub-pruebas se simulan y
    // solo funciona por accidente. Un port literal lo repetiria en silencio.
    const curve = getCurve("P-256");
    const pk = ECPublicKey.fromPoint(curve, curve.scalarMulBase(12345n));
    const plaintexts = generatePlaintexts(curve, 0, 1);
    const ciphertext = encrypt(pk, plaintexts[1], 7n);
    const rng = makeDeterministicRNG("guardia");

    expect(() =>
      generateDisjunctiveProof(pk, ciphertext, plaintexts, 1n, 7n, rng)
    ).toThrow(TypeError);
  });
});
