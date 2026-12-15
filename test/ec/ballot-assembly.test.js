/**
 * Ensamblado de la papeleta completa, tal como lo hace el booth.
 *
 * Los tests cubrian el cifrado de cada respuesta y el envio, pero no el paso
 * intermedio: envolver las respuestas en una papeleta. Ahi se coló un fallo —
 * `booth.js` llamaba a `EncryptedVote.fromEncryptedAnswers` de Zp sobre el
 * JSON plano de EC, y reventaba con `ea.toJSONObject is not a function` justo
 * despues de cifrar, con el votante mirando.
 *
 * La condicion que se fija: las dos papeletas exponen la MISMA interfaz, para
 * que `booth.js` no tenga que saber cual tiene delante.
 */

import { beforeAll, describe, expect, it } from "vitest";

import { CURVE_REGISTRY, getCurve } from "../../src/ec/curve.js";
import { ECPublicKey } from "../../src/ec/ecelgamal.js";
import { encryptClosedAnswer } from "../../src/ec/ec-encrypted-answer.js";
import { ECEncryptedVote } from "../../src/ec/ec-encrypted-vote.js";

let ZpEncryptedVote;

beforeAll(async () => {
  if (typeof globalThis.navigator === "undefined") {
    globalThis.navigator = { appName: "Netscape", userAgent: "node" };
  }
  ZpEncryptedVote = (await import("../../src/zp/encrypted-vote.js")).default;
});

function makeAnswer(curve, options = 3) {
  const pk = ECPublicKey.fromPoint(curve, curve.scalarMulBase(curve.randomScalar()));
  return encryptClosedAnswer({
    pk,
    totalOptions: options,
    minAnswers: 0,
    maxAnswers: 1,
    answer: [0],
  });
}

describe("interfaz comun de las papeletas", () => {
  it("ECEncryptedVote expone los metodos que booth.js usa", () => {
    // `booth.js` llama a `toJSONObject()` sin saber de que criptosistema es la
    // papeleta. Si ECEncryptedVote deja de tenerlo, el voto falla en el
    // navegador y ningun otro test lo nota.
    const vote = new ECEncryptedVote("x", []);
    for (const method of [
      "toJSONObject",
      "toJSON",
      "toEncryptedVoteString",
      "getHash",
      "clearPlaintexts",
      "get_audit_trail",
    ]) {
      expect(typeof vote[method], `falta ${method}`).toBe("function");
    }
  });

  it("el metodo de Zp que booth.js usa sigue existiendo", () => {
    expect(typeof ZpEncryptedVote.prototype.toJSONObject).toBe("function");
  });
});

describe.each(Object.keys(CURVE_REGISTRY))("papeleta EC [%s]", (curveName) => {
  const curve = getCurve(curveName);

  it("envuelve las respuestas sin tocarlas", () => {
    // En EC el worker ya devuelve el JSON canonico: la papeleta solo lo
    // envuelve. Reserializar aqui es lo que abriria una divergencia entre lo
    // que se probó y lo que se envia.
    const answers = [makeAnswer(curve), makeAnswer(curve, 4)];
    const vote = new ECEncryptedVote("mi-eleccion", answers);
    const json = vote.toJSONObject();

    expect(json.short_name).toBe("mi-eleccion");
    expect(json.answers).toBe(answers);
    expect(json.answers[0]).toEqual(answers[0]);
  });

  it("produce el payload de cast-vote y un hash estable", () => {
    const vote = new ECEncryptedVote("mi-eleccion", [makeAnswer(curve)]);
    const parsed = JSON.parse(vote.toEncryptedVoteString());

    expect(Object.keys(parsed).sort()).toEqual(["answers", "short_name"]);
    expect(parsed.answers[0].enc_ans_type).toBe("encrypted_closed_answer");
    expect(vote.getHash()).toBe(vote.getHash());
  });

  it("respeta el orden de las preguntas", () => {
    // El orden de `answers` SI es significativo: el servidor los empareja por
    // posicion con las preguntas.
    const first = makeAnswer(curve, 2);
    const second = makeAnswer(curve, 5);
    const json = new ECEncryptedVote("x", [first, second]).toJSONObject();

    expect(json.answers[0].choices).toHaveLength(2);
    expect(json.answers[1].choices).toHaveLength(5);
  });

  it("una papeleta de una sola pregunta sobrevive al viaje", () => {
    const vote = new ECEncryptedVote("x", [makeAnswer(curve)]);
    const roundTrip = JSON.parse(vote.toEncryptedVoteString());
    expect(roundTrip).toEqual(vote.toJSONObject());
  });
});
