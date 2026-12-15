/**
 * Registro de curvas elipticas — espejo exacto de
 * `app/psifos/crypto/ec/curve.py` en el backend.
 *
 * Este archivo es el UNICO del frontend que importa `@noble/curves`. Encapsular
 * la libreria aqui tiene dos motivos:
 *
 *   1. Cambiar de curva es un cambio de configuracion, no una refactorizacion.
 *   2. La API de noble cambio entre v1 (`ProjectivePoint`, `toRawBytes`) y v2
 *      (`Point`, `toBytes`). Con todo encapsulado, una futura migracion de
 *      version toca un solo archivo. La version esta pinneada exacta en
 *      package.json, sin `^`.
 *
 * Reglas del formato de cable (ver docs/ecc-wire-format.md del backend):
 *
 *   - Puntos en hex minuscula de ANCHO FIJO segun la curva. El ancho fijo es
 *     lo que permite concatenar sin separadores en el transcript Fiat-Shamir.
 *   - Escalares en hex minuscula big-endian de ancho fijo, en [0, N).
 *   - Cualquier entrada no canonica lanza `InvalidEncoding`. Nunca se coerciona.
 *
 * La validacion de subgrupo primo vive dentro de `decodePoint`, no en el codigo
 * que consume puntos, para que sea imposible saltarsela: `Point.fromBytes` de
 * noble ACEPTA puntos de orden pequeno en ed25519.
 */

import { p256 } from "@noble/curves/nist.js";
import { ed25519, ristretto255 } from "@noble/curves/ed25519.js";
import { mod } from "@noble/curves/abstract/modular.js";

const HEX_RE = /^[0-9a-f]*$/;

export class InvalidEncoding extends Error {
  constructor(message) {
    super(message);
    this.name = "InvalidEncoding";
  }
}

function checkHex(value, expectedChars, what) {
  if (typeof value !== "string") {
    throw new InvalidEncoding(`${what}: se esperaba string, llego ${typeof value}`);
  }
  if (value.length !== expectedChars) {
    throw new InvalidEncoding(
      `${what}: se esperaban ${expectedChars} caracteres hex, llegaron ${value.length}`
    );
  }
  if (!HEX_RE.test(value)) {
    throw new InvalidEncoding(`${what}: solo se admite hex minuscula [0-9a-f]`);
  }
}

function bytesToHex(bytes) {
  let out = "";
  for (const byte of bytes) out += byte.toString(16).padStart(2, "0");
  return out;
}

function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/**
 * Interfaz comun a todas las curvas. Lo unico que cambia entre familias es el
 * codec de puntos, que las subclases implementan.
 */
class Curve {
  constructor(name, lib, cofactor, pointBytes) {
    this.name = name;
    this.lib = lib;
    this.cofactor = cofactor;
    this.pointBytes = pointBytes;

    this.Point = lib.Point;
    this.G = lib.Point.BASE;
    this.N = lib.Point.Fn.ORDER;

    this.scalarBytes = Math.ceil((this.N.toString(2).length) / 8);
    this.scalarChars = this.scalarBytes * 2;
    this.pointChars = this.pointBytes * 2;
  }

  // --- escalares ---------------------------------------------------------

  /**
   * Reduccion modulo N.
   *
   * Se usa `mod()` de noble y NUNCA el operador `%`: en JavaScript `%` sobre
   * BigInt conserva el signo — `(-5n) % 3n === -2n` — y eso rompe el calculo
   * del reto real de la prueba disyuntiva, donde el minuendo puede ser menor
   * que el sustraendo.
   */
  modN(value) {
    return mod(value, this.N);
  }

  negScalar(value) {
    return mod(-value, this.N);
  }

  encodeScalar(value) {
    if (typeof value !== "bigint") {
      throw new InvalidEncoding(`escalar: se esperaba bigint, llego ${typeof value}`);
    }
    if (value < 0n || value >= this.N) {
      throw new InvalidEncoding("escalar fuera de rango [0, N)");
    }
    return value.toString(16).padStart(this.scalarChars, "0");
  }

  decodeScalar(value) {
    checkHex(value, this.scalarChars, "escalar");
    const result = BigInt("0x" + value);
    if (result >= this.N) {
      throw new InvalidEncoding("escalar fuera de rango [0, N)");
    }
    return result;
  }

  /** Escalar uniforme en [minimum, N) por muestreo de rechazo. */
  randomScalar(minimum = 1n) {
    for (;;) {
      const bytes = new Uint8Array(this.scalarBytes);
      crypto.getRandomValues(bytes);
      const candidate = BigInt("0x" + bytesToHex(bytes));
      if (candidate >= minimum && candidate < this.N) return candidate;
    }
  }

  // --- puntos ------------------------------------------------------------

  identity() {
    return this.Point.ZERO;
  }

  isIdentity(point) {
    return point.is0();
  }

  inPrimeSubgroup(point) {
    if (this.cofactor === 1) return true;
    return point.isTorsionFree();
  }

  /**
   * Igualdad de ELEMENTOS DEL GRUPO, que no siempre es igualdad de puntos de
   * la curva: en un grupo cociente como ristretto255 dos representantes
   * distintos son el mismo elemento. Todo el codigo criptografico compara con
   * esto y nunca con `.equals()` directo.
   */
  pointsEqual(first, second) {
    return first.equals(second);
  }

  scalarMulBase(scalar) {
    const value = this.modN(scalar);
    return value === 0n ? this.identity() : this.G.multiply(value);
  }

  /** Multiplicacion escalar que admite 0 (noble lanza en ese caso). */
  scalarMul(point, scalar) {
    const value = this.modN(scalar);
    if (value === 0n || point.is0()) return this.identity();
    return point.multiply(value);
  }

  encodePoint() {
    throw new Error("no implementado");
  }

  decodePoint() {
    throw new Error("no implementado");
  }
}

/**
 * Weierstrass con SEC1 comprimido.
 *
 * Divergencia deliberada de SEC1: la identidad se codifica como `pointBytes`
 * bytes cero en vez del unico byte 0x00, para conservar el ancho fijo.
 * Ademas noble LANZA al serializar `Point.ZERO` ("bad point: ZERO"), asi que
 * la identidad necesita caso especial en ambos sentidos.
 */
class WeierstrassSEC1 extends Curve {
  constructor(name, lib, cofactor) {
    super(name, lib, cofactor, 33);
    this.identityHex = "00".repeat(this.pointBytes);
  }

  encodePoint(point) {
    if (point.is0()) return this.identityHex;
    return bytesToHex(point.toBytes(true));
  }

  decodePoint(value) {
    checkHex(value, this.pointChars, "punto");
    if (value === this.identityHex) return this.identity();

    const prefix = value.slice(0, 2);
    if (prefix !== "02" && prefix !== "03") {
      throw new InvalidEncoding(`punto: prefijo invalido '${prefix}', se esperaba 02 o 03`);
    }

    let point;
    try {
      point = this.Point.fromBytes(hexToBytes(value));
      // `fromBytes` ya valida la pertenencia a la curva. `assertValidity`
      // solo anade el rechazo de la identidad ("bad point: ZERO"), y aqui la
      // identidad SI es un valor legitimo: cifrar el voto 0 produce
      // beta = r*Y + O, y el propio grupo la contiene.
      if (!point.is0()) point.assertValidity();
    } catch (error) {
      throw new InvalidEncoding(`punto: no pertenece a la curva (${error.message})`);
    }
    return point;
  }
}

/**
 * Edwards retorcida con la codificacion de RFC 8032: `y` en little-endian con
 * el bit de signo de `x` en el bit alto del ultimo byte.
 *
 * Estas curvas tienen cofactor > 1 y `Point.fromBytes` de noble ACEPTA puntos
 * de orden pequeno, asi que el chequeo de subgrupo es obligatorio aqui: sin el,
 * un votante puede sumar un punto de orden pequeno a un ciphertext sin
 * invalidar la prueba ZK, corrompiendo el descifrado de forma dependiente del
 * custodio.
 */
class EdwardsRFC8032 extends Curve {
  constructor(name, lib, cofactor) {
    super(name, lib, cofactor, 32);
  }

  encodePoint(point) {
    // La identidad de Edwards es (0, 1): un punto ordinario con encoding
    // canonico propio, asi que no necesita caso especial.
    return bytesToHex(point.toBytes());
  }

  decodePoint(value) {
    checkHex(value, this.pointChars, "punto");

    let point;
    try {
      point = this.Point.fromBytes(hexToBytes(value));
      // `fromBytes` ya valida la pertenencia a la curva. `assertValidity`
      // solo anade el rechazo de la identidad ("bad point: ZERO"), y aqui la
      // identidad SI es un valor legitimo: cifrar el voto 0 produce
      // beta = r*Y + O, y el propio grupo la contiene.
      if (!point.is0()) point.assertValidity();
    } catch (error) {
      throw new InvalidEncoding(`punto: no pertenece a la curva (${error.message})`);
    }
    if (!this.inPrimeSubgroup(point)) {
      throw new InvalidEncoding("punto: fuera del subgrupo de orden primo");
    }
    return point;
  }
}

/**
 * ristretto255 (RFC 9496): grupo de orden PRIMO sobre edwards25519.
 *
 * Es la curva tecnicamente correcta para votacion homomorfica: al ser de orden
 * primo por construccion desaparece la clase entera de ataques de subgrupo
 * pequeno, y no hay chequeo de torsion que recordar. `@noble/curves` lo
 * implementa de primera clase; en el backend es una implementacion propia del
 * RFC sobre pycryptodome, validada de forma cruzada contra esta.
 */
class Ristretto255 extends Curve {
  constructor(name, lib) {
    // cofactor 1: ristretto255 ES de orden primo, aunque edwards25519 no.
    super(name, lib, 1, 32);
    this.identityHex = "00".repeat(this.pointBytes);
  }

  encodePoint(point) {
    return bytesToHex(point.toBytes());
  }

  decodePoint(value) {
    checkHex(value, this.pointChars, "punto");
    try {
      return this.Point.fromBytes(hexToBytes(value));
    } catch (error) {
      throw new InvalidEncoding(`punto: codificacion ristretto invalida (${error.message})`);
    }
  }

  /** En un grupo cociente, la igualdad canonica es la de las codificaciones. */
  pointsEqual(first, second) {
    return this.encodePoint(first) === this.encodePoint(second);
  }

  /**
   * La identidad de ristretto no es el punto al infinito de edwards25519.
   * Delegar en `is0()` haria que el rechazo de `alpha = identidad` (una
   * papeleta con r = 0, que revela el voto en claro) fallara en silencio.
   */
  isIdentity(point) {
    return this.encodePoint(point) === this.identityHex;
  }
}

export const CURVE_REGISTRY = {
  "P-256": new WeierstrassSEC1("P-256", p256, 1),
  ed25519: new EdwardsRFC8032("ed25519", ed25519, 8),
  ristretto255: new Ristretto255("ristretto255", ristretto255),
};

export const DEFAULT_CURVE = "P-256";

export function getCurve(name) {
  const curve = CURVE_REGISTRY[name];
  if (!curve) {
    const known = Object.keys(CURVE_REGISTRY).sort().join(", ");
    throw new InvalidEncoding(`curva desconocida '${name}'; registradas: ${known}`);
  }
  return curve;
}

/**
 * Comprueba los parametros que envia el servidor contra las constantes
 * compiladas. Sin esto, un servidor comprometido podria inyectar parametros o
 * degradar la curva.
 */
export function assertParamsMatch(params) {
  const curve = getCurve(params.curve);
  if (params.crypto_system !== "EC") {
    throw new InvalidEncoding(`crypto_system inesperado: ${params.crypto_system}`);
  }
  if (params.g !== curve.encodePoint(curve.G)) {
    throw new InvalidEncoding(`el generador no coincide con el de ${curve.name}`);
  }
  if (params.n !== curve.encodeScalar(curve.N - 1n)) {
    throw new InvalidEncoding(`el orden no coincide con el de ${curve.name}`);
  }
  return curve;
}

export { bytesToHex, hexToBytes };
