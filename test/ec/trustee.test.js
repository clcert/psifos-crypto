/**
 * DKG en el cliente: espejo de `tests/unit/crypto/test_ec_dkg.py`.
 *
 * El test que cierra el gate de la Fase 3 es el del vector 06: reproduce byte
 * a byte los certificados, coeficientes, shares y llaves de verificacion que
 * genero el backend a partir de las mismas semillas. Si eso cuadra, un
 * custodio que corra el navegador y un servidor que verifique en Python estan
 * de acuerdo sobre cada firma del protocolo.
 */

import { readFileSync, existsSync, readdirSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

import { CURVE_REGISTRY, getCurve } from "../../src/ec/curve.js";
import {
  certificateMessage,
  coefficientMessage,
  combineElectionPublicKey,
  createTrustee,
  deriveExponent,
  eciesDecrypt,
  eciesEncrypt,
  evaluatePolynomial,
  schnorrSign,
  schnorrVerify,
  verifyShare,
} from "../../src/ec/ec-trustee.js";

const here = dirname(fileURLToPath(import.meta.url));
const VECTORS_ROOT = resolve(here, "..", "vectors", "ecc");
const CURVE_DIRS = existsSync(VECTORS_ROOT)
  ? readdirSync(VECTORS_ROOT, { withFileTypes: true })
      .filter((e) => e.isDirectory())
      .map((e) => e.name)
      .sort()
  : [];

const CURVE_NAMES = Object.keys(CURVE_REGISTRY);

// --- gate de la Fase 3: vector 06 -----------------------------------------

describe.each(CURVE_DIRS)("DKG contra el vector 06 [%s]", (curveName) => {
  const path = join(VECTORS_ROOT, curveName, "06_dkg.json");
  if (!existsSync(path)) return;

  const data = JSON.parse(readFileSync(path, "utf-8"));
  const curve = getCurve(data.curve);

  it("deriva las mismas claves desde la semilla", () => {
    for (const t of data.trustees) {
      expect(curve.encodePoint(curve.scalarMulBase(deriveExponent(curve, t.seed, 0)))).toBe(
        t.signature_key
      );
      expect(curve.encodePoint(curve.scalarMulBase(deriveExponent(curve, t.seed, 1)))).toBe(
        t.encryption_key
      );
      t.scalars.forEach((scalar, k) => {
        expect(curve.encodeScalar(deriveExponent(curve, t.seed, 2 + k))).toBe(scalar);
      });
    }
  });

  it("genera los mismos certificados, byte a byte", () => {
    for (const t of data.trustees) {
      const trustee = createTrustee({
        curve,
        trusteeId: t.trustee_id,
        seedHex: t.seed,
        threshold: data.threshold,
      });
      const nonce = curve.decodeScalar(t.certificate_nonce);
      expect(trustee.generateCertificate(nonce)).toEqual(t.certificate);
    }
  });

  it("genera los mismos coeficientes firmados, byte a byte", () => {
    for (const t of data.trustees) {
      const trustee = createTrustee({
        curve,
        trusteeId: t.trustee_id,
        seedHex: t.seed,
        threshold: data.threshold,
      });
      const nonces = t.coefficient_nonces.map((n) => curve.decodeScalar(n));
      expect(trustee.generateCoefficients(nonces)).toEqual(t.coefficients);
    }
  });

  it("calcula las mismas shares", () => {
    for (const t of data.trustees) {
      const trustee = createTrustee({
        curve,
        trusteeId: t.trustee_id,
        seedHex: t.seed,
        threshold: data.threshold,
      });
      for (const [recipient, expected] of Object.entries(t.shares_sent)) {
        expect(curve.encodeScalar(trustee.shareFor(Number(recipient)))).toBe(expected);
      }
    }
  });

  it("verifica las firmas del backend", () => {
    for (const t of data.trustees) {
      const signatureKey = curve.decodePoint(t.signature_key);
      expect(
        schnorrVerify(
          curve,
          signatureKey,
          certificateMessage(t.trustee_id, t.signature_key, t.encryption_key),
          t.certificate.signature
        )
      ).toBe(true);

      t.coefficients.forEach((coefficient, index) => {
        expect(
          schnorrVerify(
            curve,
            signatureKey,
            coefficientMessage(t.trustee_id, index, coefficient.coefficient),
            coefficient.signature
          )
        ).toBe(true);
      });
    }
  });

  it("reconstruye las mismas llaves de verificacion y la de la eleccion", () => {
    for (const receiver of data.trustees) {
      const received = data.trustees.map((sender) =>
        curve.decodeScalar(sender.shares_sent[String(receiver.trustee_id)])
      );
      const secret = curve.modN(received.reduce((a, b) => a + b, 0n));
      expect(curve.encodeScalar(secret)).toBe(receiver.secret);
      expect(curve.encodePoint(curve.scalarMulBase(secret))).toBe(
        receiver.verification_key
      );
    }

    const electionPk = combineElectionPublicKey(
      curve,
      data.trustees.map((t) => t.coefficients[0].coefficient)
    );
    expect(curve.encodePoint(electionPk)).toBe(data.election_public_key);
  });

  it("cada share cuadra con los commitments de su emisor", () => {
    for (const sender of data.trustees) {
      const commitments = sender.coefficients.map((c) => curve.decodePoint(c.coefficient));
      for (const [recipient, share] of Object.entries(sender.shares_sent)) {
        expect(
          verifyShare(curve, Number(recipient), curve.decodeScalar(share), commitments)
        ).toBe(true);
      }
    }
  });

  it("los parametros del servidor coinciden con las constantes compiladas", () => {
    expect(data.params.g).toBe(curve.encodePoint(curve.G));
    expect(data.params.n).toBe(curve.encodeScalar(curve.N - 1n));
  });
});

// --- comportamiento -------------------------------------------------------

describe.each(CURVE_NAMES)("DKG [%s]", (curveName) => {
  const curve = getCurve(curveName);

  it("firma y verifica", () => {
    const secret = curve.randomScalar();
    const publicPoint = curve.scalarMulBase(secret);
    const signature = schnorrSign(curve, secret, "hola");
    expect(schnorrVerify(curve, publicPoint, "hola", signature)).toBe(true);
    expect(schnorrVerify(curve, publicPoint, "adios", signature)).toBe(false);
  });

  it("rechaza una firma malformada sin lanzar", () => {
    const publicPoint = curve.scalarMulBase(curve.randomScalar());
    for (const bad of [{}, { challenge: "00" }, { challenge: "zz", response: "zz" }]) {
      expect(schnorrVerify(curve, publicPoint, "hola", bad)).toBe(false);
    }
  });

  it("ECIES hace round-trip", () => {
    const secret = curve.randomScalar();
    const publicKey = curve.scalarMulBase(secret);
    const message = curve.encodeScalar(curve.randomScalar());

    const payload = eciesEncrypt(curve, publicKey, message);
    expect(eciesDecrypt(curve, secret, payload)).toBe(message);
  });

  it("ECIES rechaza un criptograma alterado", () => {
    const secret = curve.randomScalar();
    const publicKey = curve.scalarMulBase(secret);
    const payload = eciesEncrypt(curve, publicKey, "0".repeat(curve.scalarBytes * 2));

    // El tag de CCM cubre el texto cifrado; alterarlo debe hacer fallar el
    // descifrado en vez de devolver basura.
    const tampered = { ...payload, beta: payload.beta.replace(/^../, "ff") };
    expect(() => eciesDecrypt(curve, secret, tampered)).toThrow();
  });

  it("ECIES liga el criptograma a su clave efimera", () => {
    // alpha entra en el KDF y como datos autenticados, asi que sustituirlo
    // rompe el descifrado: es lo que el ElGamal hibrido de Zp no garantizaba.
    const secret = curve.randomScalar();
    const publicKey = curve.scalarMulBase(secret);
    const payload = eciesEncrypt(curve, publicKey, "abc");
    const other = eciesEncrypt(curve, publicKey, "abc");

    expect(() =>
      eciesDecrypt(curve, secret, { alpha: other.alpha, beta: payload.beta })
    ).toThrow();
  });

  it("el polinomio se reduce mod N", () => {
    const scalars = [curve.randomScalar(), curve.randomScalar()];
    for (const index of [1, 7, 99]) {
      const share = evaluatePolynomial(curve, scalars, index);
      expect(share >= 0n && share < curve.N).toBe(true);
    }
  });

  it("un DKG de 3 custodios reconstruye la llave de la eleccion", () => {
    const threshold = 1;
    const trustees = [1, 2, 3].map((id) =>
      createTrustee({
        curve,
        trusteeId: id,
        seedHex: String(id).repeat(64).slice(0, 64),
        threshold,
      })
    );

    for (const receiver of trustees) {
      const shares = [];
      for (const sender of trustees) {
        const point = sender.generatePoint(receiver.trusteeId, receiver.encryptionKey);
        const ack = receiver.checkPoint(
          sender.trusteeId,
          sender.signatureKey,
          point,
          sender.commitments
        );
        expect(ack, `share de ${sender.trusteeId} a ${receiver.trusteeId}`).toBeTruthy();
        shares.push(receiver.decryptPoint(point));
      }
      receiver.secret = receiver.combineShares(shares);
    }

    const electionPk = combineElectionPublicKey(
      curve,
      trustees.map((t) => curve.encodePoint(t.commitments[0]))
    );
    const expectedSecret = curve.modN(
      trustees.reduce((acc, t) => acc + t.scalars[0], 0n)
    );
    expect(curve.pointsEqual(electionPk, curve.scalarMulBase(expectedSecret))).toBe(true);
  });

  it("checkPoint detecta un share que no cuadra con los commitments", () => {
    const threshold = 1;
    const sender = createTrustee({ curve, trusteeId: 1, seedHex: "11".repeat(32), threshold });
    const receiver = createTrustee({ curve, trusteeId: 2, seedHex: "22".repeat(32), threshold });
    const other = createTrustee({ curve, trusteeId: 3, seedHex: "33".repeat(32), threshold });

    const point = sender.generatePoint(receiver.trusteeId, receiver.encryptionKey);
    // El share es valido para los commitments de `sender`, no para los de `other`.
    expect(
      receiver.checkPoint(
        sender.trusteeId,
        sender.signatureKey,
        point,
        other.commitments
      )
    ).toBe(false);
  });

  it("checkPoint detecta un share redirigido a otro destinatario", () => {
    const threshold = 1;
    const sender = createTrustee({ curve, trusteeId: 1, seedHex: "11".repeat(32), threshold });
    const receiver = createTrustee({ curve, trusteeId: 2, seedHex: "22".repeat(32), threshold });

    // Firmado para el custodio 3, presentado al 2.
    const point = sender.generatePoint(3, receiver.encryptionKey);
    expect(
      receiver.checkPoint(sender.trusteeId, sender.signatureKey, point, sender.commitments)
    ).toBe(false);
  });

  it("checkCertificate detecta que se cargo la clave privada equivocada", () => {
    const threshold = 1;
    const mine = createTrustee({ curve, trusteeId: 1, seedHex: "11".repeat(32), threshold });
    const theirs = createTrustee({ curve, trusteeId: 2, seedHex: "22".repeat(32), threshold });

    expect(mine.checkCertificate(mine.generateCertificate())).toBe(true);
    expect(mine.checkCertificate(theirs.generateCertificate())).toBe(false);
  });
});
