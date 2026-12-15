/**
 * Escrutinio en el cliente: espejo de `tests/unit/crypto/test_ec_tally.py`.
 *
 * El gate de la Fase 4 es el vector 07: las desencriptaciones parciales que
 * produce el navegador deben coincidir byte a byte con las del servidor, y las
 * del servidor deben verificar aqui. Sin eso, un custodio podria generar
 * desencriptaciones que el backend rechaza al final del escrutinio, cuando la
 * eleccion ya esta cerrada.
 */

import { readFileSync, existsSync, readdirSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

import { CURVE_REGISTRY, getCurve } from "../../src/ec/curve.js";
import { ECCiphertext, ECPublicKey, encrypt, generatePlaintexts } from "../../src/ec/ecelgamal.js";
import {
  combineDecryptions,
  decryptTally,
  resolveCounts,
  verifyDecryptionFactors,
} from "../../src/ec/ec-tally.js";

const here = dirname(fileURLToPath(import.meta.url));
const VECTORS_ROOT = resolve(here, "..", "vectors", "ecc");
const CURVE_DIRS = existsSync(VECTORS_ROOT)
  ? readdirSync(VECTORS_ROOT, { withFileTypes: true })
      .filter((e) => e.isDirectory())
      .map((e) => e.name)
      .sort()
  : [];

// --- gate de la Fase 4: vector 07 -----------------------------------------

describe.each(CURVE_DIRS)("escrutinio contra el vector 07 [%s]", (curveName) => {
  const path = join(VECTORS_ROOT, curveName, "07_tally.json");
  if (!existsSync(path)) return;

  const data = JSON.parse(readFileSync(path, "utf-8"));
  const curve = getCurve(data.curve);
  const pk = ECPublicKey.fromJSON(curve, data.public_key);

  it("verifica las desencriptaciones parciales del backend", () => {
    for (const decryption of data.decryptions) {
      expect(
        verifyDecryptionFactors({
          curve,
          verificationKey: decryption.verification_key,
          encryptedTally: data.encrypted_tally,
          decryption,
          pk,
        }),
        `custodio ${decryption.trustee_id}`
      ).toBe(true);
    }
  });

  it("genera las mismas desencriptaciones parciales, byte a byte", () => {
    for (const expected of data.decryptions) {
      const produced = decryptTally({
        curve,
        secret: curve.decodeScalar(expected.secret),
        encryptedTally: data.encrypted_tally,
        pk,
        nonces: expected.nonces.map((n) => curve.decodeScalar(n)),
      });

      expect(produced.decryption_factors).toEqual(expected.decryption_factors);
      expect(produced.decryption_proofs).toEqual(expected.decryption_proofs);
    }
  });

  it("combina las desencriptaciones y reproduce el conteo esperado", () => {
    const points = combineDecryptions({
      curve,
      encryptedTally: data.encrypted_tally,
      decryptions: data.decryptions,
      pk,
    });
    const counts = resolveCounts({ curve, points, maxCount: data.num_tallied });
    expect(counts).toEqual(data.expected_result);
  });

  it("rechaza un factor falsificado", () => {
    const decryption = JSON.parse(JSON.stringify(data.decryptions[0]));
    decryption.decryption_factors[0] = curve.encodePoint(curve.scalarMulBase(999n));
    expect(
      verifyDecryptionFactors({
        curve,
        verificationKey: decryption.verification_key,
        encryptedTally: data.encrypted_tally,
        decryption,
        pk,
      })
    ).toBe(false);
  });

  it("rechaza una prueba con el reto manipulado", () => {
    // Si el reto no se derivara del commitment, un custodio podria elegirlo.
    const decryption = JSON.parse(JSON.stringify(data.decryptions[0]));
    decryption.decryption_proofs[0].challenge = curve.encodeScalar(
      curve.modN(curve.decodeScalar(decryption.decryption_proofs[0].challenge) + 1n)
    );
    expect(
      verifyDecryptionFactors({
        curve,
        verificationKey: decryption.verification_key,
        encryptedTally: data.encrypted_tally,
        decryption,
        pk,
      })
    ).toBe(false);
  });

  it("rechaza las desencriptaciones atribuidas a otro custodio", () => {
    const decryption = data.decryptions[0];
    const otherKey = data.decryptions[1].verification_key;
    expect(
      verifyDecryptionFactors({
        curve,
        verificationKey: otherKey,
        encryptedTally: data.encrypted_tally,
        decryption,
        pk,
      })
    ).toBe(false);
  });
});

// --- comportamiento -------------------------------------------------------

describe.each(Object.keys(CURVE_REGISTRY))("escrutinio [%s]", (curveName) => {
  const curve = getCurve(curveName);

  function buildTally(secret, ballots) {
    const pk = ECPublicKey.fromPoint(curve, curve.scalarMulBase(secret));
    const binary = generatePlaintexts(curve, 0, 1);
    const options = ballots[0].length;

    const tally = [];
    for (let option = 0; option < options; option++) {
      let accumulated = null;
      for (const ballot of ballots) {
        const ciphertext = encrypt(pk, binary[ballot[option]], curve.randomScalar());
        accumulated = accumulated === null ? ciphertext : accumulated.add(ciphertext);
      }
      tally.push(accumulated);
    }
    return { pk, tally };
  }

  it("un solo custodio descifra el conteo", () => {
    const secret = curve.randomScalar();
    const ballots = [
      [1, 0, 0],
      [1, 1, 0],
      [0, 1, 0],
    ];
    const { pk, tally } = buildTally(secret, ballots);

    const decryption = decryptTally({ curve, secret, encryptedTally: tally, pk });
    const points = combineDecryptions({
      curve,
      encryptedTally: tally,
      decryptions: [{ trustee_id: 1, ...decryption }],
      pk,
    });
    expect(resolveCounts({ curve, points, maxCount: ballots.length })).toEqual([2, 2, 0]);
  });

  it("una opcion sin votos cuenta cero", () => {
    const secret = curve.randomScalar();
    const { pk, tally } = buildTally(secret, [[0, 0]]);
    const decryption = decryptTally({ curve, secret, encryptedTally: tally, pk });
    const points = combineDecryptions({
      curve,
      encryptedTally: tally,
      decryptions: [{ trustee_id: 1, ...decryption }],
      pk,
    });
    expect(resolveCounts({ curve, points, maxCount: 1 })).toEqual([0, 0]);
  });

  it("un conteo fuera del rango precomputado devuelve null y no un valor falso", () => {
    const secret = curve.randomScalar();
    const { pk, tally } = buildTally(secret, [[1], [1], [1]]);
    const decryption = decryptTally({ curve, secret, encryptedTally: tally, pk });
    const points = combineDecryptions({
      curve,
      encryptedTally: tally,
      decryptions: [{ trustee_id: 1, ...decryption }],
      pk,
    });
    expect(resolveCounts({ curve, points, maxCount: 1 })).toEqual([null]);
  });

  it("las desencriptaciones que produce se verifican a si mismas", () => {
    const secret = curve.randomScalar();
    const { pk, tally } = buildTally(secret, [[1, 0]]);
    const decryption = decryptTally({ curve, secret, encryptedTally: tally, pk });

    expect(
      verifyDecryptionFactors({
        curve,
        verificationKey: curve.encodePoint(curve.scalarMulBase(secret)),
        encryptedTally: tally.map((c) => c.toJSON()),
        decryption,
        pk,
      })
    ).toBe(true);
  });

  it("el payload tiene la forma que espera el backend", () => {
    const secret = curve.randomScalar();
    const { pk, tally } = buildTally(secret, [[1, 0]]);
    const decryption = decryptTally({ curve, secret, encryptedTally: tally, pk });

    expect(decryption.tally_type).toBe("homomorphic");
    expect(decryption.decryption_factors).toHaveLength(2);
    expect(decryption.decryption_proofs).toHaveLength(2);
    for (const proof of decryption.decryption_proofs) {
      expect(Object.keys(proof).sort()).toEqual(["challenge", "commitment", "response"]);
    }
  });
});
