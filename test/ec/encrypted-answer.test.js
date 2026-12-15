/**
 * Papeleta completa en el cliente: espejo de
 * `tests/unit/crypto/test_ec_encrypted_answer.py`.
 *
 * El test que cierra el gate de la Fase 2 es el que reproduce el vector 05
 * byte a byte: es el unico que detecta una divergencia en la GENERACION de la
 * papeleta, y una papeleta mal generada en el navegador la rechaza el servidor
 * sin que ningun otro test lo avise.
 */

import { readFileSync, existsSync, readdirSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { sha256 } from "@noble/hashes/sha2.js";
import { describe, expect, it } from "vitest";

import { CURVE_REGISTRY, getCurve } from "../../src/ec/curve.js";
import { ECPublicKey } from "../../src/ec/ecelgamal.js";
import {
  encryptClosedAnswer,
  groupExcludedOptions,
  verifyClosedAnswer,
} from "../../src/ec/ec-encrypted-answer.js";
import { ECEncryptedVote } from "../../src/ec/ec-encrypted-vote.js";

const here = dirname(fileURLToPath(import.meta.url));
const VECTORS_ROOT = resolve(here, "..", "vectors", "ecc");
const CURVE_DIRS = existsSync(VECTORS_ROOT)
  ? readdirSync(VECTORS_ROOT, { withFileTypes: true })
      .filter((e) => e.isDirectory())
      .map((e) => e.name)
      .sort()
  : [];

const SEED = new TextEncoder().encode("psifos/ecc/v1/test-vectors");

/** Replica de `DeterministicRNG` de scripts/generate_ec_vectors.py. */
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

function makePk(curve) {
  return ECPublicKey.fromPoint(curve, curve.scalarMulBase(curve.randomScalar()));
}

// --- gate de la Fase 2 ----------------------------------------------------

describe.each(CURVE_DIRS)("papeleta contra el vector 05 [%s]", (curveName) => {
  const data = JSON.parse(
    readFileSync(join(VECTORS_ROOT, curveName, "05_encrypted_answer.json"), "utf-8")
  );
  const curve = getCurve(data.curve);
  const pk = ECPublicKey.fromJSON(curve, data.public_key);
  const q = data.question;

  it("verifica la papeleta que genero el backend", () => {
    expect(
      verifyClosedAnswer({
        pk,
        encryptedAnswer: data.encrypted_answer,
        minAnswers: q.min_answers,
        maxAnswers: q.max_answers,
        excludedGroups: q.excluded_groups,
      })
    ).toBe(true);
  });

  it("genera la misma papeleta que el backend, byte a byte", () => {
    const rng = makeDeterministicRNG(`answer/${curve.name}`);
    rng(curve); // el backend consume un escalar para el secreto antes de nada

    const produced = encryptClosedAnswer({
      pk,
      totalOptions: q.total_options,
      minAnswers: q.min_answers,
      maxAnswers: q.max_answers,
      answer: data.answer,
      excludedGroups: q.excluded_groups,
      rng,
    });

    expect(produced).toEqual(data.encrypted_answer);
  });
});

// --- comportamiento -------------------------------------------------------

describe.each(Object.keys(CURVE_REGISTRY))("papeleta [%s]", (curveName) => {
  const curve = getCurve(curveName);

  it("una papeleta recien cifrada se verifica a si misma", () => {
    const pk = makePk(curve);
    const answer = encryptClosedAnswer({
      pk,
      totalOptions: 6,
      minAnswers: 0,
      maxAnswers: 2,
      answer: [1, 4],
    });
    expect(
      verifyClosedAnswer({ pk, encryptedAnswer: answer, minAnswers: 0, maxAnswers: 2 })
    ).toBe(true);
  });

  it("con grupos excluidos y una opcion marcada del grupo", () => {
    // Es el caso que el bug de `BigInt.ONE` del worker de Zp hace fallar, y
    // que hoy no cubre ningun test del camino actual.
    const pk = makePk(curve);
    const groups = [[0, 1, 2], [3, 4]];
    const answer = encryptClosedAnswer({
      pk,
      totalOptions: 5,
      minAnswers: 0,
      maxAnswers: 2,
      answer: [1, 4],
      excludedGroups: groups,
    });
    expect(
      verifyClosedAnswer({
        pk,
        encryptedAnswer: answer,
        minAnswers: 0,
        maxAnswers: 2,
        excludedGroups: groups,
      })
    ).toBe(true);
  });

  it("rechaza una opcion alterada", () => {
    const pk = makePk(curve);
    const answer = encryptClosedAnswer({
      pk,
      totalOptions: 5,
      minAnswers: 0,
      maxAnswers: 2,
      answer: [2],
    });
    answer.choices[1].beta = curve.encodePoint(
      curve.decodePoint(answer.choices[1].beta).add(curve.G)
    );
    expect(
      verifyClosedAnswer({ pk, encryptedAnswer: answer, minAnswers: 0, maxAnswers: 2 })
    ).toBe(false);
  });

  it("rechaza alpha = identidad (papeleta con r = 0)", () => {
    const pk = makePk(curve);
    const answer = encryptClosedAnswer({
      pk,
      totalOptions: 4,
      minAnswers: 0,
      maxAnswers: 2,
      answer: [1],
    });
    answer.choices[0].alpha = curve.encodePoint(curve.identity());
    expect(
      verifyClosedAnswer({ pk, encryptedAnswer: answer, minAnswers: 0, maxAnswers: 2 })
    ).toBe(false);
  });

  it("una papeleta en blanco es valida cuando min = 0", () => {
    const pk = makePk(curve);
    const answer = encryptClosedAnswer({
      pk,
      totalOptions: 4,
      minAnswers: 0,
      maxAnswers: 2,
      answer: [],
    });
    expect(
      verifyClosedAnswer({ pk, encryptedAnswer: answer, minAnswers: 0, maxAnswers: 2 })
    ).toBe(true);
  });
});

// --- agrupacion de opciones excluyentes -----------------------------------

describe("groupExcludedOptions", () => {
  it("agrupa por la etiqueta entre parentesis, en orden de aparicion", () => {
    expect(
      groupExcludedOptions([
        "Ana (Lista A)",
        "Beto (Lista B)",
        "Carla (Lista A)",
        "Dani (Lista B)",
      ])
    ).toEqual([
      [0, 2],
      [1, 3],
    ]);
  });

  it("ignora las opciones sin etiqueta", () => {
    expect(groupExcludedOptions(["Blanco", "Ana (Lista A)"])).toEqual([[1]]);
  });
});

// --- papeleta completa ----------------------------------------------------

describe("ECEncryptedVote", () => {
  it("ensambla el payload de cast-vote y su hash", () => {
    const curve = getCurve("P-256");
    const pk = makePk(curve);
    const answer = encryptClosedAnswer({
      pk,
      totalOptions: 3,
      minAnswers: 0,
      maxAnswers: 1,
      answer: [0],
    });

    const vote = new ECEncryptedVote("mi-eleccion", [answer]);
    const parsed = JSON.parse(vote.toEncryptedVoteString());

    expect(parsed.short_name).toBe("mi-eleccion");
    expect(parsed.answers).toHaveLength(1);
    expect(parsed.answers[0].enc_ans_type).toBe("encrypted_closed_answer");
    expect(typeof vote.getHash()).toBe("string");
    expect(vote.getHash()).toBe(vote.getHash());
  });
});
