/**
 * El flujo del panel de custodios, de punta a punta en el cliente.
 *
 * Reproduce lo que hace `decrypt-worker.js` sin instanciar un Worker: el
 * custodio carga su semilla, descifra las shares que recibio, reconstruye su
 * secreto y desencripta parcialmente el escrutinio. Es el camino en el que un
 * error no se descubre hasta el dia del recuento.
 */

import { describe, expect, it } from "vitest";

import { CURVE_REGISTRY, assertParamsMatch, getCurve } from "../../src/ec/curve.js";
import { ECCiphertext, ECPublicKey } from "../../src/ec/ecelgamal.js";
import { combineElectionPublicKey, createTrustee } from "../../src/ec/ec-trustee.js";
import {
  combineDecryptions,
  decryptTally,
  resolveCounts,
  verifyDecryptionFactors,
} from "../../src/ec/ec-tally.js";
import { encryptClosedAnswer } from "../../src/ec/ec-encrypted-answer.js";

const CURVE_NAMES = Object.keys(CURVE_REGISTRY);

/** Los mismos params que devuelve `GET /{short_name}/get-eg-params`. */
function serverParams(curve, totalTrustees) {
  return {
    crypto_system: "EC",
    curve: curve.name,
    g: curve.encodePoint(curve.G),
    n: curve.encodeScalar(curve.N - 1n),
    l: totalTrustees,
    t: Math.floor(totalTrustees / 2),
  };
}

/** DKG completo entre custodios, con los shares cifrados de verdad. */
function runDkg(curve, count, threshold) {
  const trustees = [];
  for (let i = 1; i <= count; i++) {
    trustees.push(
      createTrustee({
        curve,
        trusteeId: i,
        seedHex: String(i).repeat(64).slice(0, 64),
        threshold,
      })
    );
  }

  // Cada emisor cifra un share hacia cada receptor.
  const inbox = new Map(trustees.map((t) => [t.trusteeId, []]));
  for (const sender of trustees) {
    for (const receiver of trustees) {
      inbox
        .get(receiver.trusteeId)
        .push(sender.generatePoint(receiver.trusteeId, receiver.encryptionKey));
    }
  }

  const electionPk = ECPublicKey.fromPoint(
    curve,
    combineElectionPublicKey(
      curve,
      trustees.map((t) => curve.encodePoint(t.commitments[0]))
    )
  );

  return { trustees, inbox, electionPk };
}

describe.each(CURVE_NAMES)("panel de custodios [%s]", (curveName) => {
  const curve = getCurve(curveName);
  const COUNT = 3;
  const THRESHOLD = 1;

  it("valida los parametros que envia el servidor", () => {
    expect(assertParamsMatch(serverParams(curve, COUNT)).name).toBe(curve.name);
  });

  it("rechaza parametros con un generador cambiado", () => {
    // Sin esta comprobacion, un servidor comprometido podria hacer que el
    // custodio operara sobre parametros que el eligio.
    const params = serverParams(curve, COUNT);
    params.g = curve.encodePoint(curve.scalarMulBase(7n));
    expect(() => assertParamsMatch(params)).toThrow();
  });

  it("rechaza una curva que no esta en el registro", () => {
    const params = serverParams(curve, COUNT);
    params.curve = "curva-inventada";
    expect(() => assertParamsMatch(params)).toThrow();
  });

  it("el custodio reconstruye su secreto desde su semilla", () => {
    const { trustees, inbox } = runDkg(curve, COUNT, THRESHOLD);

    for (const trustee of trustees) {
      const shares = inbox.get(trustee.trusteeId).map((p) => trustee.decryptPoint(p));
      const secret = trustee.combineShares(shares);

      // El mismo secreto sale de sumar las shares en claro.
      const expected = curve.modN(
        trustees.reduce((acc, sender) => acc + sender.shareFor(trustee.trusteeId), 0n)
      );
      expect(secret).toBe(expected);
    }
  });

  it("una clave privada equivocada falla al descifrar las shares", () => {
    // Es el criterio de "Clave incorrecta" del worker: el tag de AES-CCM no
    // valida y `decryptPoint` lanza.
    const { trustees, inbox } = runDkg(curve, COUNT, THRESHOLD);
    const impostor = createTrustee({
      curve,
      trusteeId: 1,
      seedHex: "ab".repeat(32),
      threshold: THRESHOLD,
    });

    expect(() => inbox.get(1).map((p) => impostor.decryptPoint(p))).toThrow();
    expect(trustees).toHaveLength(COUNT);
  });

  it("desencripta el escrutinio y el resultado cuadra con los votos", () => {
    const { trustees, inbox, electionPk } = runDkg(curve, COUNT, THRESHOLD);

    // Tres papeletas sobre 4 opciones.
    const ballots = [[0, 1], [1], [1, 3]];
    const encrypted = ballots.map((answer) =>
      encryptClosedAnswer({
        pk: electionPk,
        totalOptions: 4,
        minAnswers: 0,
        maxAnswers: 2,
        answer,
      })
    );

    // Suma homomorfica, que es lo que hace el servidor.
    const tally = [];
    for (let option = 0; option < 4; option++) {
      let accumulated = null;
      for (const answer of encrypted) {
        const ciphertext = ECCiphertext.fromJSON(curve, answer.choices[option], electionPk);
        accumulated = accumulated === null ? ciphertext : accumulated.add(ciphertext);
      }
      tally.push(accumulated.toJSON());
    }

    // Cada custodio desencripta como lo hara el worker.
    const decryptions = [];
    for (const trustee of trustees) {
      const shares = inbox.get(trustee.trusteeId).map((p) => trustee.decryptPoint(p));
      const secret = trustee.combineShares(shares);

      const decryption = decryptTally({
        curve,
        secret,
        encryptedTally: tally,
        pk: electionPk,
      });

      expect(
        verifyDecryptionFactors({
          curve,
          verificationKey: trustee.verificationKey(secret),
          encryptedTally: tally,
          decryption,
          pk: electionPk,
        }),
        `las desencriptaciones del custodio ${trustee.trusteeId} no verifican`
      ).toBe(true);

      decryptions.push({ trustee_id: trustee.trusteeId, ...decryption });
    }

    const points = combineDecryptions({
      curve,
      encryptedTally: tally,
      decryptions,
      pk: electionPk,
    });
    const counts = resolveCounts({ curve, points, maxCount: ballots.length });

    const expected = [0, 1, 2, 3].map(
      (option) => ballots.filter((b) => b.includes(option)).length
    );
    expect(counts).toEqual(expected);
  });

  it("el payload tiene la forma que ensambla DecryptAndProve", () => {
    // `DecryptAndProve` concatena `decryption_factors` y `decryption_proofs`
    // de cada worker y copia `tally_type`. Si esta forma cambia, el ensamblado
    // produce basura sin avisar.
    const { trustees, inbox, electionPk } = runDkg(curve, COUNT, THRESHOLD);
    const trustee = trustees[0];
    const secret = trustee.combineShares(
      inbox.get(trustee.trusteeId).map((p) => trustee.decryptPoint(p))
    );

    const answer = encryptClosedAnswer({
      pk: electionPk,
      totalOptions: 2,
      minAnswers: 0,
      maxAnswers: 1,
      answer: [0],
    });

    const decryption = decryptTally({
      curve,
      secret,
      encryptedTally: answer.choices,
      pk: electionPk,
    });

    expect(Object.keys(decryption).sort()).toEqual([
      "decryption_factors",
      "decryption_proofs",
      "tally_type",
    ]);
    expect(decryption.tally_type).toBe("homomorphic");
    expect(decryption.decryption_factors).toHaveLength(2);
    // Sobrevive al structured clone de postMessage.
    expect(JSON.parse(JSON.stringify(decryption))).toEqual(decryption);
  });
});
