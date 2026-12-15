/**
 * Criptografia de curva eliptica (EC-ElGamal), espejo de
 * `psifos-backend-op/app/psifos/crypto/ec`. Los vectores de `test/vectors/ecc`
 * fijan que ambos lados producen los mismos bytes.
 */
export {
  CURVE_REGISTRY,
  DEFAULT_CURVE,
  InvalidEncoding,
  assertParamsMatch,
  bytesToHex,
  getCurve,
  hexToBytes,
} from "./curve.js";
export {
  ECCiphertext,
  ECPlaintext,
  ECPublicKey,
  ECZKProof,
  decrypt,
  ecLagrange,
  encrypt,
  generateDisjunctiveProof,
  generatePlaintexts,
  generateProof,
  simulateProof,
} from "./ecelgamal.js";
export {
  DOMAIN_SEPARATOR,
  challengeDisjunctive,
  challengeFiatshamir,
  challengeSign,
  eciesKdf,
} from "./hashing.js";
export {
  encryptClosedAnswer,
  groupExcludedOptions,
  verifyClosedAnswer,
} from "./ec-encrypted-answer.js";
export { ECEncryptedVote } from "./ec-encrypted-vote.js";
export {
  combineDecryptions,
  decryptTally,
  decryptionFactorAndProof,
  resolveCounts,
  verifyDecryptionFactors,
} from "./ec-tally.js";
export {
  acknowledgementMessage,
  certificateMessage,
  coefficientMessage,
  combineElectionPublicKey,
  createTrustee,
  deriveExponent,
  eciesDecrypt,
  eciesEncrypt,
  evaluatePolynomial,
  pointMessage,
  schnorrSign,
  schnorrVerify,
  verifyShare,
} from "./ec-trustee.js";
export { ECKeyGen, isEcParams } from "./keygen.js";
