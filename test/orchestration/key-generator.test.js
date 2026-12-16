/**
 * KeyGenerator y CheckSecretKey con un backend falso.
 *
 * Lo que fijan: las rutas y payloads que el custodio envia, que la descarga y
 * los avisos pasan por las opciones de la app (sin DOM), y que una clave se
 * reconoce al volver a subirla tras recargar, en Z_p y en EC.
 */
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";

import { getCurve } from "../../src/ec/curve.js";
import { ZP_G, ZP_P, ZP_Q } from "../../src/ec/benchmark.js";
import { fakeBackend, installBrowserGlobals } from "../helpers.js";

let KeyGenerator;
let CheckSecretKey;
let ECKeyGen;
let ElGamal;
let Heliosc;

beforeAll(async () => {
  installBrowserGlobals();
  ({ default: KeyGenerator } = await import("../../src/KeyGenerator.js"));
  ({ default: CheckSecretKey } = await import("../../src/CheckSecretKey.js"));
  ({ ECKeyGen } = await import("../../src/ec/keygen.js"));
  ({ ElGamal } = await import("../../src/zp/elgamal.js"));
  ({ default: Heliosc } = await import("../../src/zp/heliosc-trustee.js"));
});

const live = [];
afterEach(() => {
  live.splice(0).forEach((kg) => kg.stopProcess());
  vi.restoreAllMocks();
});

const SHORT = "eleccion";
const curve = getCurve("P-256");

const ecParams = () => ({
  crypto_system: "EC",
  curve: curve.name,
  g: curve.encodePoint(curve.G),
  n: curve.encodeScalar(curve.N - 1n),
  l: 2,
  t: 1,
});

const zpParams = () => ({ p: ZP_P, q: ZP_Q, g: ZP_G, l: 2, t: 1 });

function trusteeRoutes(params, { currentStep = 1, certificate, extra = {} } = {}) {
  return {
    [`GET /${SHORT}/trustee/crypto`]: () => ({
      trustee: { name: "Custodio 1", username: "c1" },
      trustee_crypto: { trustee_election_id: 1, current_step: currentStep },
    }),
    [`GET /${SHORT}/get-eg-params`]: () => ({ params: JSON.stringify(params) }),
    [`GET /${SHORT}/get-randomness`]: () => ({ randomness: "server-entropy" }),
    [`GET /${SHORT}/trustee/check-sk`]: () => certificate || {},
    [`GET /${SHORT}/trustee/get-step`]: () => ({ status: 0 }),
    [`POST /${SHORT}/trustee/upload-pk`]: () => ({ message: "ok" }),
    ...extra,
  };
}

function makeKeyGenerator(routes, options = {}) {
  const backend = fakeBackend(routes);
  const calls = {};
  const reactFunctions = new Proxy(
    {},
    {
      has: () => true,
      get: (_t, name) => (value) => {
        (calls[name] ||= []).push(value);
      },
    }
  );
  const steps = [];
  const kg = new KeyGenerator(SHORT, 0, (_i, text) => steps.push(text), {
    transport: backend.transport,
    reactFunctions,
    ...options,
  });
  live.push(kg);
  return { kg, backend, calls, steps };
}

describe("KeyGenerator: opciones", () => {
  it("exige transport", () => {
    expect(() => new KeyGenerator(SHORT, 0, () => {}, {})).toThrow(/transport/);
  });
});

describe("KeyGenerator.initParams", () => {
  it("elige el camino EC con parametros EC", async () => {
    const { kg, calls } = makeKeyGenerator(trusteeRoutes(ecParams()));

    await kg.initParams();

    expect(kg.ec).not.toBeNull();
    expect(kg.ec.trusteeId).toBe(1);
    expect(calls.setEnabledButtonInit).toEqual([true]);
    expect(calls.setActualStep[0]).toBe(1);
  });

  it("elige el camino Z_p con parametros Z_p", async () => {
    const { kg } = makeKeyGenerator(trusteeRoutes(zpParams()));

    await kg.initParams();

    expect(kg.ec).toBeNull();
    expect(kg.elGamalParams.p.toString()).toBe(ZP_P);
    expect(kg.elGamalParams.trustee_id).toBe(1);
  });
});

describe("KeyGenerator.step_0 (generar y descargar la clave)", () => {
  it("entrega el archivo a saveKeyFile y avisa a la app, sin tocar el DOM", async () => {
    const saveKeyFile = vi.fn(() => false);
    const { kg, calls } = makeKeyGenerator(trusteeRoutes(ecParams()), { saveKeyFile });
    await kg.initParams();

    kg.step_0();

    expect(calls.onKeyGenerationStart).toHaveLength(1);
    expect(saveKeyFile).toHaveBeenCalledOnce();
    const [text, filename, content] = saveKeyFile.mock.calls[0];
    expect(filename).toBe(`trustee_key_c1_${SHORT}.txt`);
    expect(content).toEqual({ trustee: "Custodio 1", private_key: kg.getSecretKey() });
    expect(JSON.parse(text)).toEqual(content);
    expect(calls.setSecretKey).toEqual([kg.getSecretKey()]);
    expect(calls.setDownloadFallbackContent).toBeUndefined();
  });

  it("entrega el texto para copiarlo si la app no puede descargar", async () => {
    const { kg, calls } = makeKeyGenerator(trusteeRoutes(ecParams()));
    await kg.initParams();

    kg.step_0();

    expect(JSON.parse(calls.setDownloadFallbackContent[0]).private_key).toBe(kg.getSecretKey());
  });

  it("avisa por onError si no se puede generar el par de claves", async () => {
    const onError = vi.fn();
    const { kg } = makeKeyGenerator(trusteeRoutes(ecParams()), { onError });
    await kg.initParams();
    kg.ec.generateSeed = () => {
      throw new Error("sin entropia");
    };

    expect(kg.generateKeyPair()).toBe(false);
    expect(onError).toHaveBeenCalledWith(expect.objectContaining({ message: "sin entropia" }));
  });

  it("no descarga un archivo de clave si no se pudo generar el par", async () => {
    const saveKeyFile = vi.fn(() => false);
    const { kg, calls } = makeKeyGenerator(trusteeRoutes(ecParams()), { saveKeyFile, onError: () => {} });
    await kg.initParams();
    kg.ec.generateSeed = () => {
      throw new Error("sin entropia");
    };

    kg.step_0();

    expect(saveKeyFile).not.toHaveBeenCalled();
    expect(calls.setSecretKey).toBeUndefined();
    expect(calls.setDownloadFallbackContent).toBeUndefined();
  });
});

describe("KeyGenerator: paso inicial del custodio", () => {
  // El backend deja a todos los custodios en secret_key_step cuando el admin
  // habilita la generacion de claves, y sin certificado hasta que suben su
  // clave publica.
  it("en secret_key_step ofrece generar la clave, no pide un archivo", async () => {
    const { kg, calls } = makeKeyGenerator(trusteeRoutes(ecParams(), { currentStep: 1 }));

    await kg.initParams();

    expect(calls.setActualPhase).toEqual([1]);
    expect(calls.setProcessFeedback.at(-1)).toBe("Clave Privada aún no generada");
  });

  it("con la sincronizacion en curso espera, sin ofrecer generar", async () => {
    const { kg, calls } = makeKeyGenerator(trusteeRoutes(ecParams(), { currentStep: 2 }));

    await kg.initParams();

    expect(calls.setActualPhase).toEqual([2]);
    expect(calls.setProcessFeedback.at(-1)).toBe("Esperando que se complete el proceso");
  });
});

describe("KeyGenerator.downloadKey (volver a descargar)", () => {
  it("nombra el archivo con el username del custodio", async () => {
    const saveKeyFile = vi.fn(() => false);
    const { kg } = makeKeyGenerator(trusteeRoutes(ecParams()), { saveKeyFile });
    await kg.initParams();
    kg.step_0();

    kg.downloadKey();

    expect(saveKeyFile).toHaveBeenCalledTimes(2);
    expect(saveKeyFile.mock.calls[1][1]).toBe(`trustee_key_c1_${SHORT}.txt`);
  });
});

describe("KeyGenerator.checkSk", () => {
  it("con la clave en memoria sube la clave publica y arranca la sincronizacion", async () => {
    const { kg, backend } = makeKeyGenerator(trusteeRoutes(ecParams()), { saveKeyFile: () => false });
    await kg.initParams();
    kg.step_0();

    await kg.checkSk(kg.getSecretKey());
    await vi.waitFor(() =>
      expect(backend.calls.some((c) => c.path === `/${SHORT}/trustee/upload-pk`)).toBe(true)
    );

    const upload = backend.calls.find((c) => c.path === `/${SHORT}/trustee/upload-pk`);
    expect(JSON.parse(upload.body.public_key_json)).toEqual(kg.certificateCache);
    expect(backend.calls.some((c) => c.path === `/${SHORT}/trustee/get-step`)).toBe(true);
  });

  it("rechaza un archivo distinto de la clave en memoria", async () => {
    const { kg, calls, backend } = makeKeyGenerator(trusteeRoutes(ecParams()), { saveKeyFile: () => false });
    await kg.initParams();
    kg.step_0();

    await kg.checkSk("otra-clave");

    expect(calls.setProcessFeedback.at(-1)).toBe("Archivo incorrecto, inténtelo nuevamente");
    expect(backend.calls.some((c) => c.path.endsWith("/upload-pk"))).toBe(false);
  });

  describe("al recargar la pagina (la clave ya no esta en memoria)", () => {
    it("EC: reconoce la semilla del custodio contra su certificado", async () => {
      const owner = new ECKeyGen(ecParams(), 1);
      const seed = owner.generateSeed();
      const certificate = owner.certificate();
      const { kg, calls, backend } = makeKeyGenerator(
        trusteeRoutes(ecParams(), { currentStep: 2, certificate })
      );
      await kg.initParams();

      await kg.checkSk(seed);

      expect(calls.setProcessFeedback?.at(-1)).not.toBe("Archivo incorrecto, inténtelo nuevamente");
      expect(kg.getSecretKey()).toBe(seed);
      expect(backend.calls.some((c) => c.path === `/${SHORT}/trustee/get-step`)).toBe(true);
    });

    it("EC: rechaza la semilla de otro custodio", async () => {
      const owner = new ECKeyGen(ecParams(), 1);
      owner.generateSeed();
      const certificate = owner.certificate();
      const stranger = new ECKeyGen(ecParams(), 1).generateSeed();
      const { kg, calls } = makeKeyGenerator(trusteeRoutes(ecParams(), { currentStep: 2, certificate }));
      await kg.initParams();

      await kg.checkSk(stranger);

      expect(calls.setProcessFeedback.at(-1)).toBe("Archivo incorrecto, inténtelo nuevamente");
      expect(kg.getSecretKey()).not.toBe(stranger);
    });

    it("Z_p: reconoce la clave del custodio contra su certificado", async () => {
      const params = ElGamal.Params.fromJSONObject(zpParams());
      params.trustee_id = 1;
      const owner = new Heliosc().trustee_create(params);
      const certificate = owner.generate_certificate();
      const key = owner.get_secret_key();
      const { kg, calls } = makeKeyGenerator(trusteeRoutes(zpParams(), { currentStep: 2, certificate }));
      await kg.initParams();

      await kg.checkSk(key);

      expect(calls.setProcessFeedback?.at(-1)).not.toBe("Archivo incorrecto, inténtelo nuevamente");
      expect(kg.getSecretKey()).toBe(key);
    });
  });
});

describe("KeyGenerator: pasos EC del DKG", () => {
  it("el paso 1 envia commitments y shares a /trustee/step-1", async () => {
    const other = new ECKeyGen(ecParams(), 2);
    other.generateSeed();
    let kgRef;
    const { kg, backend, steps } = makeKeyGenerator(
      trusteeRoutes(ecParams(), {
        currentStep: 2,
        extra: {
          [`GET /${SHORT}/trustee/step-1`]: () => ({
            certificates: JSON.stringify([kgRef.certificateCache, other.certificate()]),
          }),
          [`POST /${SHORT}/trustee/step-1`]: () => ({ message: "ok" }),
        },
      }),
      { saveKeyFile: () => false }
    );
    kgRef = kg;
    await kg.initParams();
    kg.step_0();
    kg.trusteeStep = 2;

    kg.step_1();
    await vi.waitFor(() => expect(steps).toContain(": Paso 2.2 completado"));

    const sent = backend.calls.find((c) => c.method === "POST" && c.path === `/${SHORT}/trustee/step-1`);
    expect(Object.keys(sent.body).sort()).toEqual(["coefficients", "points"]);
    expect(JSON.parse(sent.body.points)).toHaveLength(2);
  });

  it("muestra el error del backend y permite reintentar el paso", async () => {
    const { kg, calls } = makeKeyGenerator(
      trusteeRoutes(ecParams(), {
        extra: { [`GET /${SHORT}/trustee/step-1`]: () => ({ error: "Faltan certificados" }) },
      }),
      { saveKeyFile: () => false }
    );
    await kg.initParams();
    kg.step_0();
    kg.execute = true;

    kg.step_1();
    await vi.waitFor(() => expect(calls.setProcessFeedback.at(-1)).toBe("Faltan certificados"));
    expect(kg.execute).toBe(false);
  });
});

describe("CheckSecretKey", () => {
  function makeChecker(params, certificate) {
    const backend = fakeBackend(trusteeRoutes(params, { certificate }));
    const messages = [];
    const checker = new CheckSecretKey(SHORT, "uuid", {
      transport: backend.transport,
      reactFunctions: { setFeedbackMessage: (m) => messages.push(m) },
    });
    return { checker, messages };
  }

  it("exige transport", () => {
    expect(() => new CheckSecretKey(SHORT, "uuid", {})).toThrow(/transport/);
  });

  it("EC: acepta la semilla correcta y rechaza otra", async () => {
    const owner = new ECKeyGen(ecParams(), 1);
    const seed = owner.generateSeed();
    const { checker } = makeChecker(ecParams(), owner.certificate());
    await checker.initParams();

    expect(checker.checkSk(seed)).toBe("Clave verificada exitosamente ✔");
    expect(checker.checkSk(new ECKeyGen(ecParams(), 1).generateSeed())).toBe(
      "Tu clave privada está incorrecta."
    );
  });

  it("Z_p: acepta la clave correcta", async () => {
    const params = ElGamal.Params.fromJSONObject(zpParams());
    params.trustee_id = 1;
    const owner = new Heliosc().trustee_create(params);
    const { checker } = makeChecker(zpParams(), owner.generate_certificate());
    await checker.initParams();

    expect(checker.checkSk(owner.get_secret_key())).toBe("Clave verificada exitosamente ✔");
  });

  it("avisa si el archivo no trae clave", async () => {
    const { checker, messages } = makeChecker(ecParams(), {});
    expect(checker.checkSk("")).toBe("Archivo de formato incorrecto.");
    expect(messages).toEqual(["Archivo de formato incorrecto."]);
  });
});
