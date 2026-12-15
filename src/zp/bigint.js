/*
 * This software incorporates components derived from the
 * Secure Remote Password JavaScript demo developed by
 * Tom Wu (tjw@CS.Stanford.EDU).
 *
 * This library is almost entirely re-written by Ben Adida (ben@adida.net)
 * with a BigInt wrapper.
 */

// El BigInt de Helios es el BigInteger de jsbn (SJCL) con los ayudantes de
// JSON que espera el resto del codigo. La variante con el applet de Java ya no
// existe.

import { BigInteger } from "./jsbn.js";

export const BigInt = BigInteger;

BigInt.TWO = new BigInt("2", 10);

// Helios esperaba a que cargara el applet antes de seguir. Con jsbn no hay que
// esperar: el callback corre de inmediato. Se conserva porque el DKG lo llama.
BigInt.setup = function (callback) {
  callback();
};

BigInt.prototype.toJSONObject = function () {
  return this.toString();
};

BigInt.fromJSONObject = function (s) {
  return new BigInt(s, 10);
};

BigInt.fromInt = function (i) {
  return BigInt.fromJSONObject("" + i);
};
