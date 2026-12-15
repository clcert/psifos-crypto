
/*
 * Numeros aleatorios de Helios, tomados del generador de SJCL.
 */
import { sjcl } from "./sjcl.js";
import { BigInt } from "./bigint.js";

export var Random = {};

Random.getRandomInteger = function(max) {
  var bit_length = max.bitLength();
  var random;
  random = sjcl.random.randomWords(Math.ceil(bit_length / 32) + 2, 6);
  // we get a bit array instead of a BigInteger in this case
  var rand_bi = new BigInt(sjcl.codec.hex.fromBits(random), 16);
  return rand_bi.mod(max);
};

