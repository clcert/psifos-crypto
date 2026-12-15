/**
 * Reparto del escrutinio entre workers.
 *
 * La propiedad que importa es que los trozos, concatenados y en orden,
 * reproduzcan el escrutinio original: sin huecos, sin solapes y sin repetirlo.
 * `DecryptAndProve` concatena los resultados de los workers dando eso por
 * hecho, y cuando no se cumplia enviaba al servidor varias copias del
 * escrutinio completo.
 */

import { describe, expect, it } from "vitest";

import { splitTallyForWorkers } from "../../src/split-tally.js";

function makeTally(size) {
  return {
    tally_type: "homomorphic",
    computed: true,
    num_tallied: 500,
    encrypted_tally: Array.from({ length: size }, (_, i) => ({
      alpha: `a${i}`,
      beta: `b${i}`,
    })),
  };
}

/** Recompone el escrutinio a partir de los trozos, como hace DecryptAndProve. */
function concat(chunks) {
  return chunks.flatMap((chunk) => chunk.tally.encrypted_tally);
}

describe("splitTallyForWorkers", () => {
  it("no reparte cuando el escrutinio es pequeño", () => {
    const tally = makeTally(20);
    const chunks = splitTallyForWorkers(tally, 8);
    expect(chunks).toHaveLength(1);
    expect(chunks[0].tally).toBe(tally);
    expect(chunks[0].voteOffset).toBe(0);
  });

  it("reparte cuando hay bastantes opciones por worker", () => {
    const chunks = splitTallyForWorkers(makeTally(80), 8);
    expect(chunks).toHaveLength(8);
    expect(chunks.every((c) => c.tally.encrypted_tally.length === 10)).toBe(true);
  });

  it("pone el trozo en encrypted_tally, no en tally", () => {
    // Es el bug exacto: `Tally.fromJSONObject` lee `encrypted_tally`, asi que
    // ponerlo en `tally` dejaba el escrutinio completo en cada worker.
    const chunks = splitTallyForWorkers(makeTally(80), 8);
    for (const chunk of chunks) {
      expect(chunk.tally.encrypted_tally).toHaveLength(10);
      // El trozo NO va bajo una clave `tally` dentro del objeto del escrutinio.
      expect(chunk.tally.tally).toBeUndefined();
    }
  });

  it("ningun worker recibe el escrutinio completo", () => {
    const tally = makeTally(160);
    const chunks = splitTallyForWorkers(tally, 8);
    for (const chunk of chunks) {
      expect(chunk.tally.encrypted_tally.length).toBeLessThan(
        tally.encrypted_tally.length
      );
    }
  });

  it.each([80, 81, 100, 145, 160, 233, 1000])(
    "los trozos recomponen el escrutinio de %i opciones",
    (size) => {
      const tally = makeTally(size);
      const chunks = splitTallyForWorkers(tally, 8);
      expect(concat(chunks)).toEqual(tally.encrypted_tally);
    }
  );

  it.each([4, 8, 12, 16, 32])(
    "los trozos recomponen el escrutinio con %i workers",
    (workers) => {
      const tally = makeTally(500);
      const chunks = splitTallyForWorkers(tally, workers);
      expect(concat(chunks)).toEqual(tally.encrypted_tally);
    }
  );

  it("nunca devuelve trozos vacios", () => {
    // Con muchos nucleos los ultimos trozos pueden quedar vacios; lanzar un
    // worker para nada desordena el contador de resultados.
    for (const size of [145, 146, 147, 150, 155]) {
      for (const workers of [8, 16, 32]) {
        const chunks = splitTallyForWorkers(makeTally(size), workers);
        expect(
          chunks.every((c) => c.tally.encrypted_tally.length > 0),
          `size=${size} workers=${workers}`
        ).toBe(true);
      }
    }
  });

  it("conserva los demas campos del escrutinio en cada trozo", () => {
    const tally = makeTally(80);
    for (const { tally: chunk } of splitTallyForWorkers(tally, 8)) {
      expect(chunk.tally_type).toBe("homomorphic");
      expect(chunk.num_tallied).toBe(500);
      expect(chunk.computed).toBe(true);
    }
  });

  it("los voteOffset situan cada trozo dentro del escrutinio", () => {
    // La subida por chunks los usa para decirle al servidor a que rango de
    // votos corresponde cada desencriptacion parcial.
    const tally = makeTally(160);
    const chunks = splitTallyForWorkers(tally, 8);
    for (const { tally: chunk, voteOffset } of chunks) {
      expect(chunk.encrypted_tally[0]).toEqual(tally.encrypted_tally[voteOffset]);
    }
  });

  it("no muta el escrutinio original", () => {
    const tally = makeTally(80);
    const before = tally.encrypted_tally.length;
    splitTallyForWorkers(tally, 8);
    expect(tally.encrypted_tally).toHaveLength(before);
    expect(tally.tally).toBeUndefined();
  });
});
