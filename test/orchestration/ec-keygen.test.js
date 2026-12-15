/**
 * Los cuatro pasos del DKG desde el navegador del custodio.
 *
 * Se simula la ronda completa entre tres custodios pasándose los payloads tal
 * como los devuelven y reciben los endpoints. Es el punto del sistema donde un
 * error no aparece hasta el día del escrutinio, con la elección ya cerrada, así
 * que además del camino feliz se cubren los intentos de corromperlo.
 */

import { beforeAll, describe, expect, it } from "vitest";

import { CURVE_REGISTRY, getCurve } from "../../src/ec/curve.js";
import { combineElectionPublicKey } from "../../src/ec/ec-trustee.js";

let ECKeyGen;
let isEcParams;

beforeAll(async () => {
  // `sjcl` y `jsbn` leen `navigator` al importarse (código de 2009).
  if (typeof globalThis.navigator === "undefined") {
    globalThis.navigator = { appName: "Netscape", userAgent: "node" };
  }
  ({ ECKeyGen, isEcParams } = await import("../../src/ec/keygen.js"));
});

const CURVE_NAMES = Object.keys(CURVE_REGISTRY);
const COUNT = 3;

function serverParams(curve) {
  return {
    crypto_system: "EC",
    curve: curve.name,
    g: curve.encodePoint(curve.G),
    n: curve.encodeScalar(curve.N - 1n),
    l: COUNT,
    t: Math.floor(COUNT / 2),
  };
}

/**
 * Ronda completa entre `COUNT` custodios.
 *
 * Devuelve el estado de cada uno más lo que el servidor habría acumulado, para
 * poder inspeccionar cualquier paso intermedio.
 */
function runRound(curve) {
  const params = serverParams(curve);

  const keygens = [];
  for (let id = 1; id <= COUNT; id++) {
    const keygen = new ECKeyGen(params, id);
    keygen.loadSeed(String(id).repeat(64).slice(0, 64));
    keygens.push(keygen);
  }

  // Paso 0 — cada uno sube su certificado.
  const certificates = keygens.map((k) => k.certificate());

  // Paso 1 — commitments y shares cifrados.
  const step1 = keygens.map((k) => k.buildStep1(certificates));
  const coefficientsByTrustee = step1.map((s) => JSON.parse(s.coefficients));
  const pointsByTrustee = step1.map((s) => JSON.parse(s.points));

  // El servidor entrega a cada receptor los shares dirigidos a él.
  const inbox = keygens.map((_, receiver) =>
    pointsByTrustee.map((sent) => sent[receiver])
  );

  // Paso 2 — cada receptor valida y acusa.
  const step2 = keygens.map((k, receiver) =>
    k.buildStep2(certificates, coefficientsByTrustee, inbox[receiver])
  );
  const acksByReceiver = step2.map((s) => JSON.parse(s.acknowledgements));

  // Paso 3 — cada emisor comprueba los acuses de sus destinatarios.
  const step3 = keygens.map((k, sender) => {
    const pointsSent = pointsByTrustee[sender];
    const acks = acksByReceiver.map((received) => received[sender]);
    return k.buildStep3(certificates, inbox[sender], pointsSent, acks);
  });

  const electionPk = combineElectionPublicKey(
    curve,
    coefficientsByTrustee.map((c) => c[0].coefficient)
  );

  return {
    params,
    keygens,
    certificates,
    coefficientsByTrustee,
    pointsByTrustee,
    inbox,
    acksByReceiver,
    step3,
    electionPk,
  };
}

describe("isEcParams", () => {
  it("distingue una elección EC de una Zp", () => {
    expect(isEcParams({ crypto_system: "EC" })).toBe(true);
    expect(isEcParams({ p: "23", g: "5", q: "11" })).toBe(false);
    expect(isEcParams(null)).toBe(false);
  });
});

describe.each(CURVE_NAMES)("DKG del custodio [%s]", (curveName) => {
  const curve = getCurve(curveName);

  it("una semilla nueva permite generar el certificado", () => {
    const keygen = new ECKeyGen(serverParams(curve), 1);
    const seed = keygen.generateSeed();

    expect(seed).toHaveLength(64);
    const certificate = keygen.certificate();
    expect(certificate.crypto_system).toBe("EC");
    expect(certificate.signature_key).toHaveLength(curve.pointBytes * 2);
    expect(keygen.matchesCertificate(certificate)).toBe(true);
  });

  it("detecta que se cargó la clave privada de otra elección", () => {
    const mine = new ECKeyGen(serverParams(curve), 1);
    mine.loadSeed("11".repeat(32));
    const theirs = new ECKeyGen(serverParams(curve), 1);
    theirs.loadSeed("22".repeat(32));

    expect(mine.matchesCertificate(theirs.certificate())).toBe(false);
  });

  it("la semilla determina las claves y los coeficientes del custodio", () => {
    // Es lo que permite reconstruir la clave meses después con solo el archivo.
    //
    // Lo determinista son las CLAVES, no la firma: el nonce de Schnorr sale del
    // CSPRNG en cada llamada, igual que en el camino Zp. Dos certificados del
    // mismo custodio llevan firmas distintas y ambas son válidas.
    const first = new ECKeyGen(serverParams(curve), 2);
    first.loadSeed("ab".repeat(32));
    const second = new ECKeyGen(serverParams(curve), 2);
    second.loadSeed("ab".repeat(32));

    const a = first.certificate();
    const b = second.certificate();

    expect(b.signature_key).toBe(a.signature_key);
    expect(b.encryption_key).toBe(a.encryption_key);
    expect(b.signature).not.toEqual(a.signature);

    // Y los coeficientes del polinomio también se re-derivan iguales.
    expect(second.trustee.scalars).toEqual(first.trustee.scalars);
    expect(first.matchesCertificate(b)).toBe(true);
  });

  it("rechaza operar sin clave cargada", () => {
    const keygen = new ECKeyGen(serverParams(curve), 1);
    expect(() => keygen.certificate()).toThrow(/clave privada/i);
  });

  it("rechaza parámetros con el generador cambiado", () => {
    const params = serverParams(curve);
    params.g = curve.encodePoint(curve.scalarMulBase(9n));
    expect(() => new ECKeyGen(params, 1)).toThrow();
  });

  // --- ronda completa ---------------------------------------------------

  it("una ronda completa produce una llave de elección consistente", () => {
    const { keygens, step3, electionPk } = runRound(curve);

    // Cada vk es x_i*G, y todas juntas reconstruyen la llave de la elección.
    step3.forEach((result, index) => {
      const vk = JSON.parse(result.verification_key);
      expect(vk.crypto_system).toBe("EC");
      expect(vk.curve).toBe(curve.name);
      expect(vk.y).toBe(
        curve.encodePoint(curve.scalarMulBase(result.secret))
      );
      expect(keygens[index].trusteeId).toBe(index + 1);
    });

    // El secreto de la elección es la suma de los términos independientes.
    const expected = curve.modN(
      keygens.reduce((acc, k) => acc + k.trustee.scalars[0], 0n)
    );
    expect(curve.pointsEqual(electionPk, curve.scalarMulBase(expected))).toBe(true);
  });

  it("el paso 1 manda un share a cada custodio", () => {
    const { pointsByTrustee, coefficientsByTrustee } = runRound(curve);
    for (const points of pointsByTrustee) {
      expect(points).toHaveLength(COUNT);
      for (const point of points) {
        expect(point.alpha).toHaveLength(curve.pointBytes * 2);
        expect(point.signature).toBeDefined();
      }
    }
    // t+1 commitments: uno por coeficiente del polinomio.
    for (const coefficients of coefficientsByTrustee) {
      expect(coefficients).toHaveLength(Math.floor(COUNT / 2) + 1);
    }
  });

  // --- intentos de corromper el DKG -------------------------------------

  it("el paso 2 detecta un share que no cuadra con los commitments", () => {
    // Un emisor que manda un share incoherente rompería la clave de la
    // elección sin que se note hasta el escrutinio.
    const { keygens, certificates, coefficientsByTrustee, inbox } = runRound(curve);

    const tampered = coefficientsByTrustee.map((c) => [...c]);
    tampered[1][0] = {
      ...tampered[1][0],
      coefficient: curve.encodePoint(curve.scalarMulBase(4242n)),
    };

    expect(() => keygens[0].buildStep2(certificates, tampered, inbox[0])).toThrow(
      /custodio 2/
    );
  });

  it("el paso 2 detecta un share cifrado para otro custodio", () => {
    const { keygens, certificates, coefficientsByTrustee, inbox } = runRound(curve);

    // El custodio 1 recibe el share que iba dirigido al 2.
    const misdirected = [...inbox[0]];
    misdirected[1] = inbox[1][1];

    expect(() =>
      keygens[0].buildStep2(certificates, coefficientsByTrustee, misdirected)
    ).toThrow(/custodio 2/);
  });

  it("el paso 3 detecta un acuse falsificado", () => {
    const { keygens, certificates, inbox, pointsByTrustee, acksByReceiver } =
      runRound(curve);

    const acks = acksByReceiver.map((received) => received[0]);
    // El custodio 2 dice haber acusado algo que no firmó.
    acks[1] = { ...acks[1], response: curve.encodeScalar(1n) };

    expect(() =>
      keygens[0].buildStep3(certificates, inbox[0], pointsByTrustee[0], acks)
    ).toThrow(/custodio 2/);
  });

  it("rechaza un número de certificados distinto del esperado", () => {
    const { keygens, certificates } = runRound(curve);
    expect(() => keygens[0].buildStep1(certificates.slice(0, 2))).toThrow(
      /certificados/
    );
  });
});
