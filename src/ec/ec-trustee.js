/**
 * DKG del custodio sobre EC — espejo de `app/psifos/crypto/ec/dkg.py`.
 *
 * Es el port de `jscrypto/heliosc-trustee.js` con el grupo cambiado: donde
 * habia `g^x` ahora hay `x*G`, y el ElGamal hibrido de Z_p pasa a ECIES. Se
 * conserva a proposito lo que sostiene todo el flujo de custodios: que TODO el
 * estado se re-deriva de una semilla de 256 bits, de modo que el archivo
 * `{"trustee":..,"private_key":"<64 hex>"}` sigue siendo lo unico que el
 * custodio necesita guardar, y meses despues reconstruye su clave.
 *
 * Por eso NO se adopta el diseno con RSA del prototipo en Dart: no existe
 * generacion RSA determinista desde semilla, y generarla en JS puro tarda
 * segundos o minutos en el navegador.
 */

import { sjcl } from "../zp/sjcl.js";

import { InvalidEncoding } from "./curve.js";
import { challengeSign, eciesKdf } from "./hashing.js";

// --- firma Schnorr ---------------------------------------------------------

/**
 * Firma `message` con `secret`.
 *
 * `nonce` solo se inyecta desde los tests con vectores. En produccion sale del
 * CSPRNG: reutilizar un nonce con dos mensajes distintos revela la clave.
 */
export function schnorrSign(curve, secret, message, nonce = null) {
  const w = nonce === null ? curve.randomScalar() : nonce;
  const commitment = curve.scalarMulBase(w);
  const challenge = challengeSign(curve, commitment, message);
  const response = curve.modN(w + challenge * secret);
  return {
    challenge: curve.encodeScalar(challenge),
    response: curve.encodeScalar(response),
  };
}

export function schnorrVerify(curve, publicPoint, message, signature) {
  let challenge;
  let response;
  try {
    challenge = curve.decodeScalar(signature.challenge);
    response = curve.decodeScalar(signature.response);
  } catch (error) {
    if (error instanceof InvalidEncoding || error instanceof TypeError) return false;
    throw error;
  }

  // A = s*G - c*Y, en forma negation-free.
  const commitment = curve
    .scalarMulBase(response)
    .add(curve.scalarMul(publicPoint, curve.negScalar(challenge)));
  return challengeSign(curve, commitment, message) === challenge;
}

// --- derivacion determinista desde la semilla ------------------------------

/**
 * AES(seed) sobre el bloque [0, 0, 0, index], igual que `trustee_create` de
 * heliosc-trustee.js. Se conserva el esquema exacto para no cambiar el
 * significado del archivo de clave privada que los custodios ya tienen.
 */
function deriveBlock(seedBits, index) {
  const aes = new sjcl.cipher.aes(seedBits);
  return sjcl.codec.hex.fromBits(aes.encrypt([0, 0, 0, index]));
}

/** Escalar reproducible a partir de la semilla, reducido mod N. */
export function deriveExponent(curve, seedHex, index) {
  const seedBits = sjcl.codec.hex.toBits(seedHex);
  const raw = deriveBlock(seedBits, 2 * index) + deriveBlock(seedBits, 2 * index + 1);
  return curve.modN(BigInt("0x" + raw));
}

// --- mensajes firmados -----------------------------------------------------

export function certificateMessage(trusteeId, signatureKey, encryptionKey) {
  return `certificate|${trusteeId}|${signatureKey}|${encryptionKey}`;
}

export function coefficientMessage(trusteeId, index, coefficient) {
  return `coef|${trusteeId}|${index}|${coefficient}`;
}

export function pointMessage(senderId, recipientId, alpha, beta) {
  return `point|${senderId}|${recipientId}|${alpha}|${beta}`;
}

export function acknowledgementMessage(senderId, recipientId, alpha, beta) {
  return `${pointMessage(senderId, recipientId, alpha, beta)}|ack`;
}

// --- ECIES ------------------------------------------------------------------
//
// Cifra el share del custodio emisor al receptor. El servidor NO lo descifra:
// solo almacena y reenvia, asi que esto vive unicamente en el cliente.
//
// Sustituye al ElGamal hibrido de Z_p de `heliosc-trustee.js`, que hashea solo
// `y^r`; aqui la clave efimera entra tambien en el KDF, de modo que el
// criptograma no es maleable respecto de alpha.

const CCM_TAG_BITS = 64;

export function eciesEncrypt(curve, recipientKey, plaintext, ephemeral = null) {
  const r = ephemeral === null ? curve.randomScalar() : ephemeral;
  const alpha = curve.scalarMulBase(r);
  const shared = curve.scalarMul(recipientKey, r);
  const key = sjcl.codec.hex.toBits(bytesToHexLocal(eciesKdf(curve, alpha, shared)));

  const alphaHex = curve.encodePoint(alpha);
  const cipher = new sjcl.cipher.aes(key);
  // El IV se fija a cero porque la clave es de un solo uso: la deriva una
  // clave efimera distinta en cada cifrado. Reutilizar IV con clave repetida
  // si seria un fallo, y por eso `ephemeral` nunca debe reutilizarse.
  const iv = [0, 0, 0, 0];
  const beta = sjcl.codec.hex.fromBits(
    sjcl.mode.ccm.encrypt(
      cipher,
      sjcl.codec.utf8String.toBits(plaintext),
      iv,
      sjcl.codec.utf8String.toBits(alphaHex),
      CCM_TAG_BITS
    )
  );

  return { alpha: alphaHex, beta };
}

export function eciesDecrypt(curve, recipientSecret, payload) {
  const alpha = curve.decodePoint(payload.alpha);
  const shared = curve.scalarMul(alpha, recipientSecret);
  const key = sjcl.codec.hex.toBits(bytesToHexLocal(eciesKdf(curve, alpha, shared)));

  const cipher = new sjcl.cipher.aes(key);
  const iv = [0, 0, 0, 0];
  return sjcl.codec.utf8String.fromBits(
    sjcl.mode.ccm.decrypt(
      cipher,
      sjcl.codec.hex.toBits(payload.beta),
      iv,
      sjcl.codec.utf8String.toBits(payload.alpha),
      CCM_TAG_BITS
    )
  );
}

function bytesToHexLocal(bytes) {
  let out = "";
  for (const byte of bytes) out += byte.toString(16).padStart(2, "0");
  return out;
}

// --- polinomio --------------------------------------------------------------

/**
 * f(index) = sum(c_k * index^k) mod N.
 *
 * `heliosc-trustee.js` evalua esto `.mod(PARAMS.p)` cuando deberia ser mod q, y
 * funciona por accidente porque el resultado solo se usa como exponente de un
 * generador de orden q. En EC el share ES un escalar: sin reducir mod N falla
 * la comprobacion de Feldman.
 */
export function evaluatePolynomial(curve, scalars, index) {
  let result = 0n;
  const bigIndex = BigInt(index);
  let power = 1n;
  for (const scalar of scalars) {
    result = curve.modN(result + scalar * power);
    power = curve.modN(power * bigIndex);
  }
  return result;
}

/** Comprueba `share*G == sum(index^k * C_k)` (la parte de Feldman). */
export function verifyShare(curve, index, share, commitments) {
  const expected = curve.scalarMulBase(share);
  const bigIndex = BigInt(index);
  let power = 1n;
  let accumulated = curve.identity();
  for (const commitment of commitments) {
    accumulated = accumulated.add(curve.scalarMul(commitment, power));
    power = curve.modN(power * bigIndex);
  }
  return curve.pointsEqual(expected, accumulated);
}

// --- el custodio ------------------------------------------------------------

/**
 * Reconstruye el estado completo del custodio a partir de su semilla.
 *
 * Equivalente de `trustee_create(PARAMS, seed)`. La semilla es el contenido de
 * `private_key` en el archivo que el custodio descargo.
 */
export function createTrustee({ curve, trusteeId, seedHex, threshold }) {
  const signatureSecret = deriveExponent(curve, seedHex, 0);
  const encryptionSecret = deriveExponent(curve, seedHex, 1);
  const signatureKey = curve.scalarMulBase(signatureSecret);
  const encryptionKey = curve.scalarMulBase(encryptionSecret);

  const scalars = [];
  for (let k = 0; k <= threshold; k++) {
    scalars.push(deriveExponent(curve, seedHex, 2 + k));
  }
  const commitments = scalars.map((s) => curve.scalarMulBase(s));

  return {
    trusteeId,
    seedHex,
    signatureSecret,
    encryptionSecret,
    signatureKey,
    encryptionKey,
    scalars,
    commitments,

    generateCertificate(nonce = null) {
      const sig = curve.encodePoint(signatureKey);
      const enc = curve.encodePoint(encryptionKey);
      return {
        crypto_system: "EC",
        signature_key: sig,
        encryption_key: enc,
        signature: schnorrSign(
          curve,
          signatureSecret,
          certificateMessage(trusteeId, sig, enc),
          nonce
        ),
      };
    },

    checkCertificate(certificate) {
      // Comprueba que el certificado que el servidor devuelve es el propio: es
      // lo que detecta que se ha cargado la clave privada equivocada.
      return certificate.signature_key === curve.encodePoint(signatureKey);
    },

    generateCoefficients(nonces = null) {
      return commitments.map((commitment, index) => {
        const encoded = curve.encodePoint(commitment);
        return {
          coefficient: encoded,
          signature: schnorrSign(
            curve,
            signatureSecret,
            coefficientMessage(trusteeId, index, encoded),
            nonces ? nonces[index] : null
          ),
        };
      });
    },

    shareFor(recipientId) {
      return evaluatePolynomial(curve, scalars, recipientId);
    },

    /** Cifra el share hacia `recipientId` y lo firma. */
    generatePoint(recipientId, recipientEncryptionKey, ephemeral = null, nonce = null) {
      const share = evaluatePolynomial(curve, scalars, recipientId);
      const payload = eciesEncrypt(
        curve,
        recipientEncryptionKey,
        curve.encodeScalar(share),
        ephemeral
      );
      return {
        ...payload,
        signature: schnorrSign(
          curve,
          signatureSecret,
          pointMessage(trusteeId, recipientId, payload.alpha, payload.beta),
          nonce
        ),
      };
    },

    /**
     * Verifica un share recibido y devuelve el acknowledgement firmado, o
     * `false` si algo no cuadra.
     */
    checkPoint(senderId, senderSignatureKey, point, senderCommitments, nonce = null) {
      const message = pointMessage(senderId, trusteeId, point.alpha, point.beta);
      if (!schnorrVerify(curve, senderSignatureKey, message, point.signature)) {
        return false;
      }
      const share = curve.decodeScalar(eciesDecrypt(curve, encryptionSecret, point));
      if (!verifyShare(curve, trusteeId, share, senderCommitments)) return false;

      return schnorrSign(curve, signatureSecret, `${message}|ack`, nonce);
    },

    /** Descifra un share sin verificarlo contra los commitments. */
    decryptPoint(point) {
      return curve.decodeScalar(eciesDecrypt(curve, encryptionSecret, point));
    },

    /**
     * Secreto del custodio: la suma de las shares recibidas. Es lo que se
     * reconstruye al desencriptar el escrutinio meses despues.
     */
    combineShares(shares) {
      return curve.modN(shares.reduce((acc, s) => acc + s, 0n));
    },

    verificationKey(secret) {
      return curve.encodePoint(curve.scalarMulBase(secret));
    },
  };
}

/** Llave publica de la eleccion: la SUMA de los primeros commitments. */
export function combineElectionPublicKey(curve, firstCoefficients) {
  if (firstCoefficients.length === 0) {
    throw new InvalidEncoding("no hay coeficientes con los que componer la llave");
  }
  let combined = curve.identity();
  for (const encoded of firstCoefficients) {
    combined = combined.add(curve.decodePoint(encoded));
  }
  return combined;
}
