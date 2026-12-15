/**
 * La cabina fuera del navegador: el worker se simula con el mismo cifrado EC
 * que hace `workers/booth.worker.js`, asi que lo que se fija es el recorrido
 * completo de la papeleta (setup, cifrar cada pregunta, sellar y hash).
 */
import { beforeAll, describe, expect, it, vi } from "vitest";

import { getCurve } from "../../src/ec/curve.js";
import { ECPublicKey } from "../../src/ec/ecelgamal.js";
import { encryptClosedAnswer, verifyClosedAnswer } from "../../src/ec/ec-encrypted-answer.js";
import { fakeWorkers, installBrowserGlobals } from "../helpers.js";

let Booth;
let b64_sha256;

beforeAll(async () => {
  installBrowserGlobals();
  if (typeof globalThis.Worker === "undefined") {
    globalThis.Worker = class {};
  }
  ({ Booth } = await import("../../src/booth/booth.js"));
  ({ b64_sha256 } = await import("../../src/zp/sha2.js"));
});

const curve = getCurve("P-256");
const pk = ECPublicKey.fromPoint(curve, curve.scalarMulBase(curve.randomScalar()));
const question = {
  q_num: 0,
  type: "CLOSED",
  total_options: 4,
  min_answers: 0,
  max_answers: 2,
  excluded_options: false,
  formal_options: ["A", "B", "C", "D"],
};
const electionJson = JSON.stringify({
  short_name: "eleccion-ec",
  public_key: { crypto_system: "EC", curve: curve.name, y: pk.y },
  questions: [question],
});

/** Lo mismo que responde el worker real en el camino EC. */
const respond = (message) => {
  if (message.type !== "encrypt") return undefined;
  return {
    type: "result",
    crypto_system: "EC",
    q_num: message.q_num,
    id: message.id,
    encrypted_answer: encryptClosedAnswer({
      pk,
      totalOptions: question.total_options,
      minAnswers: question.min_answers,
      maxAnswers: question.max_answers,
      answer: message.answer,
    }),
  };
};

describe("Booth", () => {
  it("exige workerFactory", () => {
    expect(() => new Booth()).toThrow(/workerFactory/);
  });

  it("prepara la eleccion EC y le pasa al worker el JSON crudo", () => {
    const workers = fakeWorkers({ respond });
    const booth = new Booth({ workerFactory: workers.workerFactory });

    booth.init(electionJson, { randomize_answer_order: false });

    expect(booth.ec_mode).toBe(true);
    expect(booth.synchronous).toBe(false);
    expect(booth.election.hash).toBe(b64_sha256(electionJson));
    expect(workers.state.posted[0]).toEqual({ type: "setup", election: electionJson });
  });

  it("cifra, sella y calcula el hash de la papeleta", async () => {
    const workers = fakeWorkers({ respond });
    const booth = new Booth({ workerFactory: workers.workerFactory });
    booth.init(electionJson, {});

    booth.ballot.answers = [[1, 3]];
    booth.ballot.open_answers = [];
    booth.validate_question(0);
    booth.seal_ballot();

    await vi.waitFor(() => expect(booth.encrypted_ballot_hash).toBeDefined());

    const vote = JSON.parse(booth.encrypted_vote_json);
    expect(vote.short_name).toBe("eleccion-ec");
    expect(vote.answers).toHaveLength(1);
    expect(
      verifyClosedAnswer({
        pk,
        totalOptions: 4,
        minAnswers: 0,
        maxAnswers: 2,
        encryptedAnswer: vote.answers[0],
      })
    ).toBe(true);
    expect(booth.encrypted_ballot_hash).toBe(b64_sha256(booth.encrypted_vote_json));
  });

  it("descarta el resultado de un cifrado viejo de la misma pregunta", () => {
    const workers = fakeWorkers();
    const booth = new Booth({ workerFactory: workers.workerFactory });
    booth.init(electionJson, {});
    booth.answer_timestamps[0] = 2;

    booth.worker.onmessage({ data: { type: "result", crypto_system: "EC", q_num: 0, id: 1, encrypted_answer: {} } });

    expect(booth.encrypted_answers[0]).toBeNull();
  });

  it("onBeforeUnload solo avisa con una papeleta en curso", () => {
    const booth = new Booth({ workerFactory: fakeWorkers().workerFactory });
    expect(booth.onBeforeUnload({})).toBeUndefined();

    booth.started_p = true;
    const evt = {};
    expect(booth.onBeforeUnload(evt)).toMatch(/ballot will be lost/);
    expect(evt.returnValue).toMatch(/ballot will be lost/);
  });
});
