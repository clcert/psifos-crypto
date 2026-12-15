/**
 * Transcripts de Fiat-Shamir — espejo exacto de
 * `app/psifos/crypto/ec/hashing.py` en el backend.
 *
 * Es el modulo mas fragil de la migracion: si el transcript diverge un solo
 * byte respecto de Python, las pruebas generadas aqui no verifican en el
 * servidor, y el fallo es silencioso hasta produccion. Por eso los puntos
 * entran al hash como bytes crudos de ancho fijo, sin separadores, y la
 * reduccion `mod N` ocurre AQUI, en un unico sitio.
 *
 * Sobre la reduccion: con SHA-256 y curvas de 256 bits el digest puede
 * desbordar N. En P-256 eso pasa con probabilidad ~2^-32 (casi nunca, asi que
 * el bug seria invisible y explotaria al azar en produccion); en ed25519 pasa
 * el 93.8 % de las veces. Los vectores de prueba cubren ambos casos.
 */

import { sha256 } from "@noble/hashes/sha2.js";

import { bytesToHex, hexToBytes } from "./curve.js";

export const DOMAIN_SEPARATOR = new TextEncoder().encode("psifos/ecc/v1/");

function concatBytes(chunks) {
  let total = 0;
  for (const chunk of chunks) total += chunk.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.length;
  }
  return out;
}

function digest(label, payload) {
  return sha256(concatBytes([DOMAIN_SEPARATOR, label, payload]));
}

function reduce(curve, bytes) {
  return curve.modN(BigInt("0x" + bytesToHex(bytes)));
}

function pointBytes(curve, point) {
  return hexToBytes(curve.encodePoint(point));
}

const LABEL_DISJ = new TextEncoder().encode("disj|");
const LABEL_SIGN = new TextEncoder().encode("sign|");
const LABEL_ECIES = new TextEncoder().encode("ecies|");
const PIPE = new TextEncoder().encode("|");

/**
 * Reto global de una prueba disyuntiva.
 *
 * `commitments` es un array de pares [A, B] de puntos, en el mismo orden que
 * las sub-pruebas. El orden es parte del transcript: permutarlo cambia el reto.
 */
export function challengeDisjunctive(curve, commitments) {
  const chunks = [];
  for (const [a, b] of commitments) {
    chunks.push(pointBytes(curve, a));
    chunks.push(pointBytes(curve, b));
  }
  return reduce(curve, digest(LABEL_DISJ, concatBytes(chunks)));
}

/** Reto de una prueba de Chaum-Pedersen suelta. */
export function challengeFiatshamir(curve, commitment) {
  return challengeDisjunctive(curve, [commitment]);
}

/** Reto de una firma Schnorr sobre `message`. */
export function challengeSign(curve, commitmentPoint, message) {
  const payload = concatBytes([
    pointBytes(curve, commitmentPoint),
    PIPE,
    new TextEncoder().encode(message),
  ]);
  return reduce(curve, digest(LABEL_SIGN, payload));
}

/** Deriva la clave simetrica del ECIES usado para los shares del DKG. */
export function eciesKdf(curve, ephemeralPoint, sharedPoint) {
  const payload = concatBytes([
    pointBytes(curve, ephemeralPoint),
    pointBytes(curve, sharedPoint),
  ]);
  return digest(LABEL_ECIES, payload);
}
