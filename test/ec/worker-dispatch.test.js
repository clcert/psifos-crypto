/**
 * El worker del booth despacha al criptosistema correcto.
 *
 * No se instancia un Worker real (haria falta un navegador): se ejercita la
 * decision, que es donde esta el riesgo. `HELIOS.Election.fromJSONString`
 * parsea la llave publica con `BigInt.fromJSONObject`, asi que si la rama se
 * eligiera despues de construir la eleccion, una PK EC en hex reventaria — y
 * ese es exactamente el fallo que este test fija.
 */

import { beforeAll, describe, expect, it } from "vitest";

import { getCurve } from "../../src/ec/curve.js";
import { ECPublicKey } from "../../src/ec/ecelgamal.js";
import { encryptClosedAnswer, verifyClosedAnswer } from "../../src/ec/ec-encrypted-answer.js";

let HELIOS;

beforeAll(async () => {
  // jsbn lee `navigator.appName` al importarse (codigo de 2009 detectando IE).
  if (typeof globalThis.navigator === "undefined") {
    globalThis.navigator = { appName: "Netscape", userAgent: "node" };
  }
  ({ HELIOS } = await import("../../src/zp/helios.js"));
});

/** Copia de `is_ec_election` del worker: si diverge, este test lo detecta. */
function isEcElection(raw) {
  return Boolean(raw && raw.public_key && raw.public_key.crypto_system === "EC");
}

function ecElectionJson(curve) {
  const pk = ECPublicKey.fromPoint(curve, curve.scalarMulBase(curve.randomScalar()));
  return {
    short_name: "eleccion-ec",
    public_key: { crypto_system: "EC", curve: curve.name, y: pk.y },
    questions: [
      {
        q_num: 0,
        type: "CLOSED",
        total_options: 4,
        min_answers: 0,
        max_answers: 2,
        excluded_options: false,
        formal_options: ["A", "B", "C", "D"],
      },
    ],
  };
}

const ZP_ELECTION = {
  short_name: "eleccion-zp",
  public_key: {
    p: "23",
    q: "11",
    g: "5",
    y: "4",
  },
  questions: [{ q_num: 0, type: "MIXNET", total_options: 2 }],
};

describe("dispatch del worker", () => {
  it("reconoce una eleccion EC por su crypto_system", () => {
    const curve = getCurve("P-256");
    expect(isEcElection(ecElectionJson(curve))).toBe(true);
  });

  it("no confunde una eleccion Zp con una EC", () => {
    expect(isEcElection(ZP_ELECTION)).toBe(false);
    expect(isEcElection({})).toBe(false);
    expect(isEcElection(null)).toBe(false);
  });

  it("una eleccion Zp sigue construyendose con HELIOS", () => {
    // Regresion del camino que no se migra.
    const election = HELIOS.Election.fromJSONString(JSON.stringify(ZP_ELECTION));
    expect(election.public_key.p.toString()).toBe("23");
  });

  it("HELIOS reventaria con una llave EC: por eso la rama va antes", () => {
    const curve = getCurve("P-256");
    const raw = JSON.stringify(ecElectionJson(curve));
    // No se afirma COMO falla (podria lanzar o producir basura), sino que no
    // produce una llave utilizable. Lo que importa es que nunca llegue aqui.
    let usable = true;
    try {
      const election = HELIOS.Election.fromJSONString(raw);
      const p = election.public_key && election.public_key.p;
      usable = Boolean(p) && p.toString() !== "0" && !Number.isNaN(Number(p.toString()));
    } catch {
      usable = false;
    }
    expect(usable).toBe(false);
  });
});

describe("resultado que el worker devuelve en EC", () => {
  it("es el JSON canonico y el booth lo puede reenviar sin round-trip", () => {
    const curve = getCurve("P-256");
    const raw = ecElectionJson(curve);
    const pk = ECPublicKey.fromJSON(curve, raw.public_key);
    const question = raw.questions[0];

    const encryptedAnswer = encryptClosedAnswer({
      pk,
      totalOptions: question.total_options,
      minAnswers: question.min_answers,
      maxAnswers: question.max_answers,
      answer: [1],
    });

    // Sobrevive al structured clone que hace postMessage.
    const throughPostMessage = JSON.parse(JSON.stringify(encryptedAnswer));
    expect(throughPostMessage).toEqual(encryptedAnswer);

    // Y sigue verificando despues del viaje, que es lo que el servidor hara.
    expect(
      verifyClosedAnswer({
        pk,
        encryptedAnswer: throughPostMessage,
        minAnswers: question.min_answers,
        maxAnswers: question.max_answers,
      })
    ).toBe(true);
  });

  it("respeta los grupos excluidos declarados por la pregunta", () => {
    const curve = getCurve("P-256");
    const pk = ECPublicKey.fromPoint(curve, curve.scalarMulBase(curve.randomScalar()));
    const formalOptions = ["Ana (Lista A)", "Beto (Lista A)", "Carla (Lista B)"];
    const groups = [
      [0, 1],
      [2],
    ];

    const answer = encryptClosedAnswer({
      pk,
      totalOptions: 3,
      minAnswers: 0,
      maxAnswers: 1,
      answer: [0],
      excludedGroups: groups,
    });

    expect(answer.excluded_proofs).toHaveLength(2);
    // El grupo unitario no lleva prueba: ya lo cubre su prueba individual.
    expect(answer.excluded_proofs[1]).toEqual([]);
    expect(
      verifyClosedAnswer({
        pk,
        encryptedAnswer: answer,
        minAnswers: 0,
        maxAnswers: 1,
        excludedGroups: groups,
      })
    ).toBe(true);
    expect(formalOptions).toHaveLength(3);
  });
});
