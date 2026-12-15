/** Criptografia EC, espejo de psifos-backend-op/app/psifos/crypto/ec. */
export const CURVE_REGISTRY: Record<string, any>;
export const DEFAULT_CURVE: string;
export class InvalidEncoding extends Error {}
export function getCurve(name: string): any;
export function assertParamsMatch(params: Record<string, unknown>): any;
export function bytesToHex(bytes: Uint8Array): string;
export function hexToBytes(hex: string): Uint8Array;

export const ECCiphertext: any;
export const ECPlaintext: any;
export const ECPublicKey: any;
export const ECZKProof: any;
export function encrypt(...args: any[]): any;
export function decrypt(...args: any[]): any;
export function ecLagrange(...args: any[]): any;
export function generateDisjunctiveProof(...args: any[]): any;
export function generatePlaintexts(...args: any[]): any;
export function generateProof(...args: any[]): any;
export function simulateProof(...args: any[]): any;

export const DOMAIN_SEPARATOR: Uint8Array;
export function challengeDisjunctive(...args: any[]): any;
export function challengeFiatshamir(...args: any[]): any;
export function challengeSign(...args: any[]): any;
export function eciesKdf(...args: any[]): any;

export function encryptClosedAnswer(options: Record<string, unknown>): any;
export function verifyClosedAnswer(options: Record<string, unknown>): boolean;
export function groupExcludedOptions(formalOptions: string[]): any;
export class ECEncryptedVote {
  constructor(shortName: string, answers: unknown[]);
  toJSON(): { answers: unknown[]; short_name: string };
  toJSONObject(): { answers: unknown[]; short_name: string };
}

export function combineDecryptions(options: Record<string, unknown>): any;
export function decryptTally(options: Record<string, unknown>): any;
export function decryptionFactorAndProof(...args: any[]): any;
export function resolveCounts(options: Record<string, unknown>): any;
export function verifyDecryptionFactors(options: Record<string, unknown>): boolean;

export function acknowledgementMessage(...args: any[]): any;
export function certificateMessage(...args: any[]): any;
export function coefficientMessage(...args: any[]): any;
export function combineElectionPublicKey(...args: any[]): any;
export function createTrustee(options: Record<string, unknown>): any;
export function deriveExponent(...args: any[]): any;
export function eciesDecrypt(...args: any[]): any;
export function eciesEncrypt(...args: any[]): any;
export function evaluatePolynomial(...args: any[]): any;
export function pointMessage(...args: any[]): any;
export function schnorrSign(...args: any[]): any;
export function schnorrVerify(...args: any[]): boolean;
export function verifyShare(...args: any[]): boolean;

export { ECKeyGen, isEcParams } from "./index.js";
