/**
 * Los cuatro pasos del DKG del custodio, sobre curva elíptica.
 *
 * `KeyGenerator` delega aquí cuando la elección es EC. Se separa en su propio
 * módulo por dos razones: `KeyGenerator` está muy acoplado a `helios_c` y a una
 * recursión con `setTimeout` que no se puede probar, y esta parte —donde un
 * error deja una elección imposible de descifrar— sí se puede probar entera.
 *
 * Cada método devuelve exactamente el string JSON que espera el endpoint
 * correspondiente, así que `KeyGenerator` solo tiene que enviarlo.
 */

import { sjcl } from "../zp/sjcl.js";

import { assertParamsMatch } from "./curve.js";
import {
  acknowledgementMessage,
  createTrustee,
  pointMessage,
  schnorrVerify,
} from "./ec-trustee.js";

export class ECKeyGen {
  /**
   * @param {object} params  lo que devuelve GET /{short_name}/get-eg-params
   * @param {number} trusteeId  el `trustee_election_id` de este custodio
   */
  constructor(params, trusteeId) {
    // Contrasta `g` y `n` con las constantes compiladas: sin esto, un servidor
    // comprometido podría hacer que el custodio operara sobre parámetros que
    // él eligió.
    this.curve = assertParamsMatch(params);
    this.trusteeId = trusteeId;
    this.threshold = Number(params.t);
    this.totalTrustees = Number(params.l);
    this.trustee = null;
    this.seedHex = null;
  }

  /**
   * Semilla nueva de 256 bits.
   *
   * Es lo único que el custodio guarda: todo su estado se re-deriva de aquí,
   * también meses después, al desencriptar el escrutinio.
   */
  generateSeed() {
    const seed = sjcl.codec.hex.fromBits(sjcl.random.randomWords(8));
    this.loadSeed(seed);
    return seed;
  }

  /** Reconstruye el custodio a partir de la semilla de su archivo de clave. */
  loadSeed(seedHex) {
    this.seedHex = seedHex;
    this.trustee = createTrustee({
      curve: this.curve,
      trusteeId: this.trusteeId,
      seedHex,
      threshold: this.threshold,
    });
    return this.trustee;
  }

  /** Paso 0: el certificado que se sube con la clave pública. */
  certificate() {
    this.requireTrustee();
    return this.trustee.generateCertificate();
  }

  /**
   * Comprueba que la clave cargada es la de este custodio.
   *
   * Es lo que distingue "cargaste el archivo de otra elección" de un fallo
   * criptográfico más adelante.
   */
  matchesCertificate(certificate) {
    this.requireTrustee();
    return this.trustee.checkCertificate(certificate);
  }

  /**
   * Paso 1: commitments de los coeficientes y un share cifrado por custodio.
   *
   * @param {object[]} certificates  los de todos los custodios, en orden
   * @returns {{coefficients: string, points: string}} listo para enviar
   */
  buildStep1(certificates) {
    this.requireTrustee();
    this.assertCertificateCount(certificates);

    const coefficients = this.trustee.generateCoefficients();
    const points = certificates.map((certificate, index) =>
      this.trustee.generatePoint(
        index + 1,
        this.curve.decodePoint(certificate.encryption_key)
      )
    );

    return {
      coefficients: JSON.stringify(coefficients),
      points: JSON.stringify(points),
    };
  }

  /**
   * Paso 2: valida cada share recibido y firma su acuse.
   *
   * Devuelve `{acknowledgements}` o lanza indicando qué custodio falló: un
   * share que no cuadra con los commitments de su emisor es un intento de
   * corromper la clave de la elección, y hay que saber de quién vino.
   */
  buildStep2(certificates, coefficients, points) {
    this.requireTrustee();
    this.assertCertificateCount(certificates);

    const acknowledgements = certificates.map((certificate, index) => {
      const senderId = index + 1;
      const ack = this.trustee.checkPoint(
        senderId,
        this.curve.decodePoint(certificate.signature_key),
        points[index],
        coefficients[index].map((c) => this.curve.decodePoint(c.coefficient))
      );
      if (!ack) {
        throw new Error(
          `El share del custodio ${senderId} no es válido: no cuadra con sus ` +
            "coeficientes publicados o la firma no corresponde."
        );
      }
      return ack;
    });

    return { acknowledgements: JSON.stringify(acknowledgements) };
  }

  /**
   * Paso 3: comprueba los acuses de los demás y publica la llave de
   * verificación.
   *
   * El secreto del custodio es la suma de los shares recibidos, y su llave de
   * verificación `x*G` es lo que el servidor usa para comprobar, al abrir la
   * elección, que todas las piezas encajan.
   */
  buildStep3(certificates, points, pointsSent, acks) {
    this.requireTrustee();
    this.assertCertificateCount(certificates);

    // Cada custodio debe haber acusado el share que le mandamos.
    acks.forEach((ack, index) => {
      const recipientId = index + 1;
      const sent = pointsSent[index];
      const message = acknowledgementMessage(
        this.trusteeId,
        recipientId,
        sent.alpha,
        sent.beta
      );
      const signatureKey = this.curve.decodePoint(
        certificates[index].signature_key
      );
      if (!schnorrVerify(this.curve, signatureKey, message, ack)) {
        throw new Error(
          `El custodio ${recipientId} no acusó correctamente el share que se le envió.`
        );
      }
    });

    const shares = points.map((point) => this.trustee.decryptPoint(point));
    const secret = this.trustee.combineShares(shares);

    return {
      secret,
      verification_key: JSON.stringify({
        crypto_system: "EC",
        curve: this.curve.name,
        y: this.trustee.verificationKey(secret),
      }),
    };
  }

  // --- guardas ----------------------------------------------------------

  requireTrustee() {
    if (this.trustee === null) {
      throw new Error("No hay clave privada cargada.");
    }
  }

  assertCertificateCount(certificates) {
    if (certificates.length !== this.totalTrustees) {
      throw new Error(
        `Se esperaban ${this.totalTrustees} certificados y llegaron ${certificates.length}.`
      );
    }
  }
}

/** ¿Esta elección va por el camino EC? */
export function isEcParams(params) {
  return Boolean(params && params.crypto_system === "EC");
}

export { pointMessage };
