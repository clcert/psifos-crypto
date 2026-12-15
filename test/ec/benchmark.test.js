/**
 * Comprueba que el harness del Spike B mide algo real antes de pedirle a nadie
 * que lo ejecute en su navegador.
 *
 * Lo que importa aqui no son los tiempos (en Node no significan lo mismo que
 * en el Worker de un movil) sino que las papeletas que produce sean VALIDAS en
 * las dos criptografias. Un benchmark que mide una papeleta rota no mide nada.
 */

import { beforeAll, describe, expect, it } from "vitest";

import { CURVE_REGISTRY } from "../../src/ec/curve.js";

// `jsbn.js` es de 2009 y comprueba `navigator.appName` en tiempo de import
// para detectar Internet Explorer. En el navegador y en el Worker existe; en
// Node 20 no. Se le da un stub y se importa el harness de forma diferida, en
// lugar de anadir jsdom como dependencia solo para esto.
let benchmarkCurve;
let benchmarkZp;

beforeAll(async () => {
  if (typeof globalThis.navigator === "undefined") {
    globalThis.navigator = { appName: "Netscape", userAgent: "node" };
  }
  ({ benchmarkCurve, benchmarkZp } = await import("../../src/ec/benchmark.js"));
});

describe("harness del Spike B", () => {
  it.each(Object.keys(CURVE_REGISTRY))(
    "produce y verifica una papeleta valida en %s",
    (curveName) => {
      const result = benchmarkCurve(curveName);
      expect(result.valid, "la papeleta EC no se verifica").toBe(true);
      expect(result.encryptMs).toBeGreaterThan(0);
      expect(result.verifyMs).toBeGreaterThan(0);
      expect(result.bytes).toBeGreaterThan(1000);
    }
  );

  it("produce y verifica una papeleta valida con el ElGamal Zp actual", () => {
    // El baseline usa el `jscrypto` real del booth, no una estimacion: si esta
    // llamada se rompe, la comparacion contra el sistema actual no vale.
    const result = benchmarkZp();
    expect(result.valid, "la papeleta Zp no se verifica").toBe(true);
    expect(result.bytes).toBeGreaterThan(10000);
  });

  it("la papeleta EC es sensiblemente mas pequena que la Zp", () => {
    const ec = benchmarkCurve("P-256");
    const zp = benchmarkZp();
    expect(ec.bytes).toBeLessThan(zp.bytes / 2);
  });
});
