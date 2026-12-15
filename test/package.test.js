/**
 * La superficie publica del paquete: lo que importan frontend y council.
 */
import { existsSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { beforeAll, describe, expect, it } from "vitest";

import { installBrowserGlobals } from "./helpers.js";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const pkg = JSON.parse(readFileSync(resolve(root, "package.json"), "utf8"));

beforeAll(() => installBrowserGlobals());

describe("package.json", () => {
  it("cada entrada de exports apunta a un archivo que existe", () => {
    for (const [subpath, target] of Object.entries(pkg.exports)) {
      const targets = typeof target === "string" ? [target] : Object.values(target);
      for (const file of targets) {
        expect(existsSync(resolve(root, file)), `${subpath} -> ${file}`).toBe(true);
      }
    }
  });

  it("declara como efecto lateral solo lo que muta modulos ajenos o arranca un worker", () => {
    // bigint.js agrega toJSONObject/fromJSONObject/fromInt al BigInteger de jsbn,
    // que heliosc-trustee usa directo. Sin esta lista el bundler de cada app
    // arrastra toda la crypto aunque la vista solo use la cabina.
    expect(pkg.sideEffects).toEqual([
      "./src/zp/bigint.js",
      "./src/workers/*.js",
      "./src/ec/benchmark.js",
    ]);
  });

  it("fija exactas las librerias de curvas y hashes", () => {
    expect(pkg.dependencies["@noble/curves"]).toMatch(/^\d+\.\d+\.\d+$/);
    expect(pkg.dependencies["@noble/hashes"]).toMatch(/^\d+\.\d+\.\d+$/);
  });
});

describe("API publica", () => {
  it("la raiz expone la orquestacion y el transporte", async () => {
    const api = await import("../src/index.js");
    for (const name of [
      "KeyGenerator",
      "DecryptAndProve",
      "CheckSecretKey",
      "Booth",
      "createTransport",
      "endpoints",
      "trusteeStep",
      "isEcParams",
      "ECKeyGen",
      "splitTallyForWorkers",
    ]) {
      expect(api[name], name).toBeDefined();
    }
  });

  it("./constants no arrastra la crypto", async () => {
    const source = readFileSync(resolve(root, "src/constants.js"), "utf8");
    expect(source).not.toMatch(/^\s*import\s/m);
    const { trusteeStep } = await import("../src/constants.js");
    expect(trusteeStep.decryptions_sent).toBe(6);
    expect(Object.isFrozen(trusteeStep)).toBe(true);
  });

  it("./zp expone las primitivas de Helios que usan las apps", async () => {
    const zp = await import("../src/zp/index.js");
    for (const name of ["BigInt", "BigInteger", "sjcl", "ElGamal", "HELIOS", "Heliosc", "Tally"]) {
      expect(zp[name], name).toBeDefined();
    }
  });

  it("./ec expone curva, cifrado, custodio y escrutinio", async () => {
    const ec = await import("../src/ec/index.js");
    for (const name of ["getCurve", "ECPublicKey", "encryptClosedAnswer", "createTrustee", "decryptTally"]) {
      expect(ec[name], name).toBeDefined();
    }
  });

  it("los workers se importan sin un navegador", async () => {
    // Vitest de cada app importa el worker como modulo normal (sin ?worker).
    // Una asignacion suelta a `onmessage` revienta ahi con ReferenceError.
    delete globalThis.onmessage;
    await expect(import("../src/workers/decrypt.worker.js")).resolves.toBeDefined();
    expect(typeof globalThis.onmessage).toBe("function");
    delete globalThis.onmessage;
    await expect(import("../src/workers/booth.worker.js")).resolves.toBeDefined();
    expect(typeof globalThis.onmessage).toBe("function");
  });
});
