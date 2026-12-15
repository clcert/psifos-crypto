/**
 * DecryptAndProve con transporte y workers falsos.
 *
 * Reune los casos que cubria el council (clcert/psifos-council#34 y #38: volver
 * al paso 0 ante cualquier fallo, esperar `afterSend`, reintentar con la clave
 * correcta) y el flujo mixnet por paquetes que solo tenia el frontend.
 */
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

import { fakeBackend, fakeWorkers, installBrowserGlobals, withStatus } from "../helpers.js";

let DecryptAndProve;

beforeAll(async () => {
  installBrowserGlobals();
  ({ default: DecryptAndProve } = await import("../../src/DecryptAndProve.js"));
});

beforeEach(() => {
  vi.spyOn(console, "error").mockImplementation(() => {});
});

afterEach(() => {
  vi.restoreAllMocks();
});

const SHORT = "consejo";

function setup({ routes, afterSend, setProgress, respond } = {}) {
  const backend = fakeBackend(routes || {});
  const workers = fakeWorkers({ respond });
  const steps = [];
  const messages = [];
  const feedbacks = [];
  const engine = new DecryptAndProve(
    SHORT,
    0,
    (_index, text) => feedbacks.push(text),
    setProgress,
    {
      transport: backend.transport,
      workerFactory: workers.workerFactory,
      afterSend,
      reactFunctions: {
        setActualStep: (step) => steps.push(step),
        setFeedbackMessage: (message) => messages.push(message),
      },
    }
  );
  return { engine, steps, messages, feedbacks, backend, workers };
}

const homomorphicData = () => ({
  certificates: "[]",
  points: "[]",
  election: {},
  trustee: {},
  trustee_crypto: {},
  encrypted_tally: [{ group: "", with_votes: true, encrypted_tally: "[1, 2]", tally_type: "homomorphic" }],
});

const homomorphicResult = {
  type: "result",
  tally_factors_and_proof: { decryption_factors: [1], decryption_proofs: [2], tally_type: "homomorphic" },
};

const decryptRoutes = (overrides = {}) => ({
  [`GET /${SHORT}/get-eg-params`]: () => ({ params: "{}" }),
  [`GET /${SHORT}/trustee/decrypt-and-prove`]: () => homomorphicData(),
  [`POST /${SHORT}/trustee/decrypt-and-prove`]: () => ({ message: "ok" }),
  ...overrides,
});

describe("DecryptAndProve: opciones obligatorias", () => {
  it("exige transport", () => {
    expect(() => new DecryptAndProve(SHORT, 0, () => {}, null, { workerFactory: () => ({}) })).toThrow(
      /transport/
    );
  });

  it("exige workerFactory", () => {
    const { transport } = fakeBackend({});
    expect(() => new DecryptAndProve(SHORT, 0, () => {}, null, { transport })).toThrow(/workerFactory/);
  });
});

describe("DecryptAndProve.sendDecrypt", () => {
  it("vuelve al paso 0 si el servidor rechaza la desencriptación", async () => {
    const { engine, steps, messages } = setup({
      routes: { [`POST /${SHORT}/trustee/decrypt-and-prove`]: () => withStatus(400, { detail: "Invalid" }) },
    });

    await engine.sendDecrypt([]);

    expect(steps).toEqual([0]);
    expect(messages.at(-1)).toContain("Error al enviar información");
  });

  it("vuelve al paso 0 si falla la conexión al enviar", async () => {
    const { engine, steps, messages, backend } = setup();
    backend.fetch.mockImplementation(async () => {
      throw new TypeError("Failed to fetch");
    });

    await engine.sendDecrypt([]);

    expect(steps).toEqual([0]);
    expect(messages.at(-1)).toContain("Error de conexión");
  });

  it("pasa al paso 2 si el servidor acepta la desencriptación", async () => {
    const { engine, steps, messages, backend } = setup({ routes: decryptRoutes() });

    await engine.sendDecrypt([{ group: "", decryptions: [] }]);

    expect(steps).toEqual([2]);
    expect(messages.at(-1)).toBe("Desencriptación Parcial Completada ✓");
    expect(backend.calls.at(-1)).toMatchObject({
      method: "POST",
      path: `/${SHORT}/trustee/decrypt-and-prove`,
      body: [{ group: "", decryptions: [] }],
    });
  });
});

describe("DecryptAndProve: afterSend (clcert/psifos-council#38)", () => {
  it("espera a afterSend antes de dar por completada la desencriptación", async () => {
    let finish = () => {};
    const afterSend = vi.fn(() => new Promise((resolve) => (finish = resolve)));
    const { engine, steps, messages } = setup({ routes: decryptRoutes(), afterSend });

    const sending = engine.sendDecrypt([]);
    await vi.waitFor(() => expect(afterSend).toHaveBeenCalledTimes(1));

    // Mientras espera sigue "Enviando información..." y no hay paso 2.
    expect(steps).toEqual([]);
    expect(messages.at(-1)).toBe(": Enviando información...");

    finish();
    await sending;

    expect(steps).toEqual([2]);
  });

  it("completa igual si afterSend falla, porque la desencriptación ya se envió", async () => {
    const { engine, steps } = setup({
      routes: decryptRoutes(),
      afterSend: () => Promise.reject(new Error("boom")),
    });

    await engine.sendDecrypt([]);

    expect(steps).toEqual([2]);
  });

  it("no llama a afterSend si el servidor rechaza la desencriptación", async () => {
    const afterSend = vi.fn(async () => {});
    const { engine, steps } = setup({
      routes: { [`POST /${SHORT}/trustee/decrypt-and-prove`]: () => withStatus(400) },
      afterSend,
    });

    await engine.sendDecrypt([]);

    expect(afterSend).not.toHaveBeenCalled();
    expect(steps).toEqual([0]);
  });
});

describe("DecryptAndProve.handlerDecrypt", () => {
  it("vuelve al paso 0 si no se pueden obtener los datos para desencriptar", async () => {
    const { engine, steps, messages, backend } = setup();
    backend.fetch.mockImplementation(async () => {
      throw new TypeError("Failed to fetch");
    });

    await engine.handlerDecrypt("abc");

    expect(steps).toEqual([0]);
    expect(messages).toEqual(["Error al procesar la clave privada"]);
  });

  it("vuelve al paso 0 si el archivo no trae clave", async () => {
    const { engine, steps, messages } = setup({ routes: decryptRoutes() });

    await engine.handlerDecrypt("");

    expect(steps).toEqual([0]);
    expect(messages).toEqual(["Formato de archivo incorrecto"]);
  });

  it("entrega al worker los parametros, los datos del custodio y la clave", async () => {
    const { engine, steps, workers } = setup({ routes: decryptRoutes() });
    workers.state.replies = [homomorphicResult];

    await engine.handlerDecrypt("clave");
    await vi.waitFor(() => expect(steps).toEqual([2]));

    expect(workers.state.posted).toHaveLength(1);
    expect(workers.state.posted[0]).toMatchObject({
      params: {},
      secretKey: "clave",
      certificates: [],
      points: [],
      tally: { encrypted_tally: [1, 2] },
    });
  });

  it("vuelve al paso 0 con el mensaje del worker cuando la clave es incorrecta", async () => {
    const progress = [];
    const { engine, steps, messages, workers } = setup({
      routes: decryptRoutes(),
      setProgress: (_i, p) => progress.push(p),
    });
    workers.state.replies = [{ type: "error", message: "Clave incorrecta" }];

    await engine.handlerDecrypt("mala");
    await vi.waitFor(() => expect(steps).toEqual([0]));

    expect(messages.at(-1)).toBe("Clave incorrecta");
    expect(progress.at(-1)).toMatchObject({ phase: "invalid_key" });
  });

  describe("al reintentar tras un fallo", () => {
    it("envía la desencriptación con la clave correcta aunque antes se haya fallado", async () => {
      const { engine, steps, workers, backend } = setup({ routes: decryptRoutes() });

      workers.state.replies = [{ type: "error", message: "Clave incorrecta" }];
      await engine.handlerDecrypt("mala");
      await vi.waitFor(() => expect(steps).toEqual([0]));

      workers.state.replies = [homomorphicResult];
      await engine.handlerDecrypt("buena");
      await vi.waitFor(() => expect(steps).toEqual([0, 2]));

      const posts = backend.calls.filter((c) => c.method === "POST");
      expect(posts).toHaveLength(1);
      expect(posts[0].body).toHaveLength(1);
    });

    it("cierra los workers del intento anterior", async () => {
      const { engine, workers } = setup({ routes: decryptRoutes() });

      workers.state.replies = [{ type: "error", message: "Clave incorrecta" }];
      await engine.handlerDecrypt("mala");
      workers.state.replies = [homomorphicResult];
      await engine.handlerDecrypt("buena");

      expect(workers.state.created[0].terminated).toBe(true);
      expect(workers.state.created[1].terminated).toBe(false);
    });
  });
});

describe("DecryptAndProve: mixnet por paquetes", () => {
  const votes = Array.from({ length: 120 }, (_, i) => i);
  const mixnetData = () => ({
    ...homomorphicData(),
    encrypted_tally: [
      { group: "A", with_votes: true, encrypted_tally: JSON.stringify(votes), tally_type: "mixnet" },
    ],
  });
  // Cada worker recibe un trozo del escrutinio y devuelve un factor por voto.
  const respond = (message) => ({
    type: "result",
    tally_factors_and_proof: {
      decryption_factors: message.tally.encrypted_tally.map((v) => `f${v}`),
      decryption_proofs: message.tally.encrypted_tally.map((v) => `p${v}`),
      tally_type: "mixnet",
    },
  });

  it("sube paquetes de a 50 votos como mucho, finaliza y espera la verificación", async () => {
    const afterSend = vi.fn(async () => {});
    const progress = [];
    const { engine, steps, workers, backend } = setup({
      afterSend,
      respond,
      setProgress: (_i, p) => progress.push(p),
      routes: decryptRoutes({
        [`GET /${SHORT}/trustee/decrypt-and-prove`]: () => mixnetData(),
        [`POST /${SHORT}/trustee/mixnet/decrypt-chunk`]: () => ({ ok: true }),
        [`POST /${SHORT}/trustee/mixnet/finalize`]: () => ({ ok: true }),
        [`GET /${SHORT}/trustee/mixnet/decrypt-status`]: () => ({ verified: 3, all_verified: true }),
      }),
    });

    await engine.handlerDecrypt("clave");
    await vi.waitFor(() => expect(steps).toEqual([2]));

    const chunks = backend.calls.filter((c) => c.path.endsWith("/mixnet/decrypt-chunk"));
    // Los paquetes cubren los 120 votos sin huecos ni solapes, cada uno con su offset absoluto.
    const ranges = chunks
      .map((c) => [c.body.vote_offset, c.body.vote_count])
      .sort((a, b) => a[0] - b[0]);
    expect(ranges.every(([, count]) => count > 0 && count <= 50)).toBe(true);
    let next = 0;
    for (const [offset, count] of ranges) {
      expect(offset).toBe(next);
      next += count;
    }
    expect(next).toBe(120);
    expect(chunks[0].body).toMatchObject({ group: "A", question_index: 1, with_votes: true });
    expect(workers.state.created.length).toBeGreaterThan(0);

    expect(backend.calls.some((c) => c.path.endsWith("/mixnet/finalize"))).toBe(true);
    expect(backend.calls.some((c) => c.method === "POST" && c.path.endsWith("/decrypt-and-prove"))).toBe(
      false
    );
    expect(afterSend).toHaveBeenCalledOnce();
    expect(progress.at(-1)).toMatchObject({ phase: "done", percentage: 100 });
  });

  it("no finaliza si un paquete no se pudo subir", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout"] });
    try {
      const { engine, steps, backend } = setup({
        respond,
        routes: decryptRoutes({
          [`GET /${SHORT}/trustee/decrypt-and-prove`]: () => mixnetData(),
          [`POST /${SHORT}/trustee/mixnet/decrypt-chunk`]: () => withStatus(500),
        }),
      });

      await engine.handlerDecrypt("clave");
      // Cada paquete reintenta 5 veces con espera exponencial (0,5 s a 8 s).
      for (let i = 0; i < 20 && steps.length === 0; i++) {
        await vi.advanceTimersByTimeAsync(20_000);
      }

      expect(steps).toEqual([0]);
      expect(backend.calls.some((c) => c.path.endsWith("/mixnet/finalize"))).toBe(false);
    } finally {
      vi.useRealTimers();
    }
  });
});
