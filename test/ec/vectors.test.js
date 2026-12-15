/**
 * Tests cruzados contra los vectores generados por el backend.
 *
 * Espejo de `tests/unit/crypto/test_ec_vectors.py`. Si ambos pasan, el codec y
 * el transcript de Fiat-Shamir de Python y JavaScript coinciden byte a byte,
 * que es la unica garantia real contra la divergencia — el fallo que de otro
 * modo no aparece hasta produccion.
 *
 * Los vectores se traen con `npm run sync:vectors` desde psifos-backend-op.
 */

import { readFileSync, existsSync, readdirSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

import { InvalidEncoding, getCurve } from "../../src/ec/curve.js";
import {
  DOMAIN_SEPARATOR,
  challengeDisjunctive,
  challengeSign,
  eciesKdf,
} from "../../src/ec/hashing.js";

const here = dirname(fileURLToPath(import.meta.url));
const VECTORS_ROOT = resolve(here, "..", "vectors", "ecc");

const CURVE_DIRS = existsSync(VECTORS_ROOT)
  ? readdirSync(VECTORS_ROOT, { withFileTypes: true })
      .filter((entry) => entry.isDirectory())
      .map((entry) => entry.name)
      .sort()
  : [];

function load(curveName, filename) {
  return JSON.parse(readFileSync(join(VECTORS_ROOT, curveName, filename), "utf-8"));
}

function toHex(bytes) {
  let out = "";
  for (const byte of bytes) out += byte.toString(16).padStart(2, "0");
  return out;
}

if (CURVE_DIRS.length === 0) {
  describe("vectores EC", () => {
    it.skip("faltan los vectores; corre npm run sync:vectors", () => {});
  });
}

describe.each(CURVE_DIRS)("vectores EC [%s]", (curveName) => {
  // --- 01: codificacion ---------------------------------------------------

  it("codifica y decodifica puntos igual que el backend", () => {
    const data = load(curveName, "01_encoding.json");
    const curve = getCurve(data.curve);

    expect(curve.pointBytes).toBe(data.point_bytes);
    expect(curve.scalarBytes).toBe(data.scalar_bytes);
    expect(curve.cofactor).toBe(data.cofactor);
    expect(curve.encodePoint(curve.G)).toBe(data.generator);
    expect(curve.encodePoint(curve.identity())).toBe(data.identity);

    for (const testCase of data.valid_points) {
      const expected = curve.scalarMulBase(BigInt(testCase.k));
      expect(curve.encodePoint(expected)).toBe(testCase.point);
      expect(curve.decodePoint(testCase.point).equals(expected)).toBe(true);
    }
  });

  it("rechaza los puntos no canonicos que rechaza el backend", () => {
    const data = load(curveName, "01_encoding.json");
    const curve = getCurve(data.curve);

    for (const testCase of data.invalid_points) {
      expect(
        () => curve.decodePoint(testCase.value),
        `deberia rechazar: ${testCase.reason}`
      ).toThrow(InvalidEncoding);
    }
  });

  it("codifica y decodifica escalares igual que el backend", () => {
    const data = load(curveName, "01_encoding.json");
    const curve = getCurve(data.curve);

    for (const testCase of data.valid_scalars) {
      expect(curve.encodeScalar(BigInt(testCase.value))).toBe(testCase.encoded);
      expect(curve.decodeScalar(testCase.encoded)).toBe(BigInt(testCase.value));
    }
    for (const testCase of data.invalid_scalars) {
      expect(() => curve.decodeScalar(testCase.value)).toThrow(InvalidEncoding);
    }
  });

  // --- 02: Fiat-Shamir ----------------------------------------------------

  it("reproduce los retos de Fiat-Shamir del backend", () => {
    const data = load(curveName, "02_hashing.json");
    const curve = getCurve(data.curve);
    expect(new TextDecoder().decode(DOMAIN_SEPARATOR)).toBe(data.domain_separator);

    for (const testCase of data.disjunctive) {
      const commitments = testCase.commitments.map((c) => [
        curve.decodePoint(c.A),
        curve.decodePoint(c.B),
      ]);
      expect(
        curve.encodeScalar(challengeDisjunctive(curve, commitments)),
        testCase.label
      ).toBe(testCase.challenge);
    }

    for (const testCase of data.sign) {
      const commitment = curve.decodePoint(testCase.commitment);
      expect(curve.encodeScalar(challengeSign(curve, commitment, testCase.message))).toBe(
        testCase.challenge
      );
    }

    for (const testCase of data.ecies_kdf) {
      const key = eciesKdf(
        curve,
        curve.decodePoint(testCase.ephemeral),
        curve.decodePoint(testCase.shared)
      );
      expect(toHex(key)).toBe(testCase.key);
    }
  });

  it("reduce mod N igual que el backend", () => {
    // El fallo mas facil de cometer: en P-256 un SHA-256 desborda N con
    // probabilidad ~2^-32 (invisible), en ed25519 el 93.8 % de las veces.
    const data = load(curveName, "02_hashing.json");
    const curve = getCurve(data.curve);

    expect(data.reduction.length).toBeGreaterThan(0);
    for (const testCase of data.reduction) {
      const raw = BigInt("0x" + testCase.digest);
      expect(curve.encodeScalar(curve.modN(raw)), testCase.label).toBe(testCase.reduced);
    }
  });

  it("resta modulo N sin producir negativos", () => {
    // `(-5n) % 3n === -2n` en JavaScript. Es exactamente el caso de
    // c_real = c_global - suma(retos simulados).
    const data = load(curveName, "02_hashing.json");
    const curve = getCurve(data.curve);

    for (const testCase of data.modular_subtraction) {
      const minuend = curve.decodeScalar(testCase.minuend);
      const subtrahend = curve.decodeScalar(testCase.subtrahend);
      const difference = curve.modN(minuend - subtrahend);
      expect(difference >= 0n).toBe(true);
      expect(curve.encodeScalar(difference)).toBe(testCase.difference);
    }
  });
});

// --- cofactor --------------------------------------------------------------

describe("cofactor de ed25519", () => {
  const SMALL_ORDER = [
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "0000000000000000000000000000000000000000000000000000000000000080",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
  ];

  it.each(SMALL_ORDER)("rechaza el punto de orden pequeno %s", (encoded) => {
    // Point.fromBytes de noble los ACEPTA: el chequeo de subgrupo tiene que
    // estar en decodePoint, no en el codigo que consume puntos.
    const curve = getCurve("ed25519");
    expect(() => curve.decodePoint(encoded)).toThrow(InvalidEncoding);
  });

  it("acepta la identidad, que si esta en el subgrupo primo", () => {
    const curve = getCurve("ed25519");
    const identity = curve.decodePoint("01" + "00".repeat(31));
    expect(curve.isIdentity(identity)).toBe(true);
  });
});
