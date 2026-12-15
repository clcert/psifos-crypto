/**
 * Spike B — perfilado del cifrado de papeletas DENTRO DE UN WEB WORKER REAL.
 *
 * Mide lo mismo que hace el booth: cifrar una papeleta completa (choices +
 * pruebas individuales + prueba global) y verificarla. Se corre en el worker y
 * no en el hilo principal porque es donde ocurre de verdad, y porque el coste
 * de arranque del modulo y del JIT es distinto ahi.
 *
 * Compara cada curva del registro EC contra el ElGamal Zp de 2048 bits que usa
 * Psifos hoy, importando el `jscrypto` real y no una estimacion.
 */

import { BigInt as JsbnBigInt } from "../zp/bigint.js";
import { ElGamal } from "../zp/elgamal.js";
import { Random } from "../zp/random.js";

import { CURVE_REGISTRY, getCurve } from "./curve.js";
import { challengeDisjunctive } from "./hashing.js";
import {
  ECPublicKey,
  encrypt,
  generateDisjunctiveProof,
  generatePlaintexts,
} from "./ecelgamal.js";

// Parametros homomorficos actuales del backend (models.py:107-113).
export const ZP_P =
  "16328632084933010002384055033805457329601614771185955389739167309086214800406465799038583634953752941675645562182498120750264980492381375579367675648771293800310370964745767014243638518442553823973482995267304044326777047662957480269391322789378384619428596446446984694306187644767462460965622580087564339212631775817895958409016676398975671266179637898557687317076177218843233150695157881061257053019133078545928983562221396313169622475509818442661047018436264806901023966236718367204710755935899013750306107738002364137917426595737403871114187750804346564731250609196846638183903982387884578266136503697493474682071";
export const ZP_Q =
  "61329566248342901292543872769978950870633559608669337131139375508370458778917";
export const ZP_G =
  "14887492224963187634282421537186040801304008017743492304481737382571933937568724473847106029915040150784031882206090286938661464458896494215273989547889201144857352611058572236578734319505128042602372864570426550855201448111746579871811249114781674309062693442442368697449970648232621880001709535143047913661432883287150003429802392229361583608686643243349727791976247247948618930423866180410558458272606627111270040091203073580238905303994472202930783207472394578498507764703191288249547659899997131166130259700604433891232298182348403175947450284433411265966789131024573629546048637848902243503970966798589660808533";

const NUM_OPTIONS = 20;
const MIN_ANSWERS = 0;
const MAX_ANSWERS = 2;
const SELECTED = [3, 11];

function now() {
  return performance.now();
}

// --- EC --------------------------------------------------------------------

export function benchmarkCurve(curveName) {
  const curve = getCurve(curveName);
  const secret = curve.randomScalar();
  const pk = ECPublicKey.fromPoint(curve, curve.scalarMulBase(secret));
  const binary = generatePlaintexts(curve, 0, 1);
  const rng = (c) => c.randomScalar();

  const startEncrypt = now();
  const choices = [];
  const randomness = [];
  const individualProofs = [];
  for (let i = 0; i < NUM_OPTIONS; i++) {
    const value = SELECTED.includes(i) ? 1 : 0;
    const r = curve.randomScalar();
    const ciphertext = encrypt(pk, binary[value], r);
    choices.push(ciphertext);
    randomness.push(r);
    individualProofs.push(
      generateDisjunctiveProof(pk, ciphertext, binary, value, r, rng)
    );
  }
  const total = choices.reduce((acc, c) => (acc === null ? c : acc.add(c)), null);
  const totalRandomness = curve.modN(randomness.reduce((a, b) => a + b, 0n));
  const overallPlaintexts = generatePlaintexts(curve, MIN_ANSWERS, MAX_ANSWERS);
  const overallProof = generateDisjunctiveProof(
    pk,
    total,
    overallPlaintexts,
    SELECTED.length - MIN_ANSWERS,
    totalRandomness,
    rng
  );
  const encryptMs = now() - startEncrypt;

  const payload = JSON.stringify({
    choices: choices.map((c) => c.toJSON()),
    individual_proofs: individualProofs.map((g) => g.map((p) => p.toJSON())),
    overall_proof: overallProof.map((p) => p.toJSON()),
  });

  const startVerify = now();
  let allValid = true;
  for (let i = 0; i < NUM_OPTIONS; i++) {
    if (!choices[i].isValid()) allValid = false;
    if (
      !choices[i].verifyDisjunctiveEncryptionProof(
        binary,
        individualProofs[i],
        challengeDisjunctive
      )
    ) {
      allValid = false;
    }
  }
  if (
    !total.verifyDisjunctiveEncryptionProof(
      overallPlaintexts,
      overallProof,
      challengeDisjunctive
    )
  ) {
    allValid = false;
  }
  const verifyMs = now() - startVerify;

  return {
    label: curveName,
    kind: "EC",
    encryptMs,
    verifyMs,
    bytes: payload.length,
    valid: allValid,
  };
}

// --- Baseline: el ElGamal Zp que Psifos usa hoy ----------------------------

export function benchmarkZp() {
  const pk = new ElGamal.PublicKey(
    new JsbnBigInt(ZP_P, 10),
    new JsbnBigInt(ZP_Q, 10),
    new JsbnBigInt(ZP_G, 10),
    new JsbnBigInt(ZP_G, 10).modPow(new JsbnBigInt("12345", 10), new JsbnBigInt(ZP_P, 10))
  );

  const plaintextsFor = (min, max) => {
    const out = [];
    let running = JsbnBigInt.ONE;
    for (let i = 0; i <= max; i++) {
      if (i >= min) out.push(new ElGamal.Plaintext(running, pk, false));
      running = running.multiply(pk.g).mod(pk.p);
    }
    return out;
  };

  const binary = plaintextsFor(0, 1);
  const overallPlaintexts = plaintextsFor(MIN_ANSWERS, MAX_ANSWERS);

  const startEncrypt = now();
  const choices = [];
  const randomness = [];
  const individualProofs = [];
  for (let i = 0; i < NUM_OPTIONS; i++) {
    const index = SELECTED.includes(i) ? 1 : 0;
    const r = Random.getRandomInteger(pk.q);
    const ciphertext = ElGamal.encrypt(pk, binary[index], r);
    choices.push(ciphertext);
    randomness.push(r);
    individualProofs.push(
      ciphertext.generateDisjunctiveProof(
        binary,
        index,
        r,
        ElGamal.disjunctive_challenge_generator
      )
    );
  }
  let homSum = choices[0];
  let randSum = randomness[0];
  for (let i = 1; i < NUM_OPTIONS; i++) {
    homSum = homSum.multiply(choices[i]);
    randSum = randSum.add(randomness[i]).mod(pk.q);
  }
  const overallProof = homSum.generateDisjunctiveProof(
    overallPlaintexts,
    SELECTED.length - MIN_ANSWERS,
    randSum,
    ElGamal.disjunctive_challenge_generator
  );
  const encryptMs = now() - startEncrypt;

  const payload = JSON.stringify({
    choices: choices.map((c) => c.toJSONObject()),
    individual_proofs: individualProofs.map((p) => p.toJSONObject()),
    overall_proof: overallProof.toJSONObject(),
  });

  const startVerify = now();
  let allValid = true;
  for (let i = 0; i < NUM_OPTIONS; i++) {
    if (
      !choices[i].verifyDisjunctiveProof(
        binary,
        individualProofs[i],
        ElGamal.disjunctive_challenge_generator
      )
    ) {
      allValid = false;
    }
  }
  if (
    !homSum.verifyDisjunctiveProof(
      overallPlaintexts,
      overallProof,
      ElGamal.disjunctive_challenge_generator
    )
  ) {
    allValid = false;
  }
  const verifyMs = now() - startVerify;

  return {
    label: "ElGamal Zp 2048 (actual)",
    kind: "Zp",
    encryptMs,
    verifyMs,
    bytes: payload.length,
    valid: allValid,
  };
}

// --- Comprobacion empirica de WebCrypto ------------------------------------

export async function probeWebCrypto() {
  const results = [];
  const subtle = globalThis.crypto?.subtle;

  results.push({
    capability: "crypto.subtle disponible",
    available: Boolean(subtle),
    note: subtle ? "" : "sin SubtleCrypto en este contexto",
  });

  if (subtle) {
    for (const [name, algorithm] of [
      ["ECDH P-256", { name: "ECDH", namedCurve: "P-256" }],
      ["ECDSA P-256", { name: "ECDSA", namedCurve: "P-256" }],
      ["Ed25519", { name: "Ed25519" }],
      ["X25519", { name: "X25519" }],
    ]) {
      let available = false;
      let note = "";
      try {
        await subtle.generateKey(algorithm, true,
          algorithm.name === "ECDSA" || algorithm.name === "Ed25519"
            ? ["sign", "verify"]
            : ["deriveBits"]);
        available = true;
      } catch (error) {
        note = error.name;
      }
      results.push({ capability: name, available, note });
    }
  }

  // Lo que EC-ElGamal homomorfico necesita y SubtleCrypto no expone en
  // ninguna version del estandar: aritmetica de puntos.
  for (const capability of [
    "suma de puntos (alpha1 + alpha2)",
    "multiplicacion escalar arbitraria (r*G, r*Y)",
    "importar un escalar y operarlo libremente",
  ]) {
    results.push({
      capability,
      available: false,
      note: "no existe en la API de SubtleCrypto",
    });
  }

  return results;
}

// --- Orquestacion ----------------------------------------------------------

// El worker solo orquesta; las suites se exportan para poder testearlas fuera
// del navegador. El guard permite importar este modulo desde vitest (en Node
// no existe `self`).
const inWorker = typeof self !== "undefined" && typeof self.postMessage === "function";

if (inWorker) self.onmessage = async (event) => {
  const { rounds = 3 } = event.data || {};
  const send = (type, payload) => self.postMessage({ type, ...payload });

  send("log", { message: "calentando el JIT..." });
  benchmarkCurve("P-256");
  benchmarkZp();

  const suites = [
    ...Object.keys(CURVE_REGISTRY).map((name) => () => benchmarkCurve(name)),
    () => benchmarkZp(),
  ];

  const results = [];
  for (const suite of suites) {
    const samples = [];
    let last = null;
    for (let round = 0; round < rounds; round++) {
      last = suite();
      samples.push(last);
      send("log", {
        message: `${last.label}: ronda ${round + 1}/${rounds} — cifrar ${last.encryptMs.toFixed(0)} ms`,
      });
    }
    const median = (key) => {
      const values = samples.map((s) => s[key]).sort((a, b) => a - b);
      return values[Math.floor(values.length / 2)];
    };
    results.push({
      label: last.label,
      kind: last.kind,
      encryptMs: median("encryptMs"),
      verifyMs: median("verifyMs"),
      bytes: last.bytes,
      valid: samples.every((s) => s.valid),
    });
  }

  send("done", {
    results,
    webcrypto: await probeWebCrypto(),
    environment: {
      userAgent: navigator.userAgent,
      hardwareConcurrency: navigator.hardwareConcurrency ?? null,
      deviceMemory: navigator.deviceMemory ?? null,
      numOptions: NUM_OPTIONS,
      rounds,
    },
  });
};
