/**
 * Tipos de la API publica de @clcert/psifos-crypto.
 *
 * El codigo es JS heredado de Helios: los tipos describen lo que las apps
 * llaman, no cada campo interno. `reactFunctions` es un mapa de callbacks por
 * nombre (setActualStep, setProcessFeedback, setFeedbackMessage, ...); el
 * nombre viene de las vistas React pero no depende de React.
 */

export type ReactFunctions = Record<string, (value?: any) => void>;

export interface TransportOptions {
  /** URL de psifos-backend-op, sin barra final. */
  baseUrl: string;
  /** Implementacion de fetch. Por defecto la global. */
  fetch?: typeof fetch;
  /** Por defecto "include": la cookie de sesion. */
  credentials?: RequestCredentials;
  /** Cabeceras extra en cada peticion. */
  getHeaders?: () => Record<string, string>;
}

export interface Transport {
  readonly baseUrl: string;
  request(path: string, init?: RequestInit): Promise<Response>;
  get(path: string, init?: RequestInit): Promise<Response>;
  postJson(path: string, body: unknown, init?: RequestInit): Promise<Response>;
}

export function createTransport(options: TransportOptions): Transport;

export const endpoints: {
  egParams(shortName: string): string;
  randomness(shortName: string): string;
  trusteeCrypto(shortName: string): string;
  checkSk(shortName: string): string;
  getStep(shortName: string): string;
  stepData(shortName: string, step: string): string;
  sendStep(shortName: string, step: number): string;
  uploadPk(shortName: string): string;
  decryptAndProve(shortName: string): string;
  mixnetChunk(shortName: string): string;
  mixnetStatus(shortName: string): string;
  mixnetFinalize(shortName: string): string;
};

export const trusteeStep: Readonly<{
  config_step: 0;
  secret_key_step: 1;
  certificates_step: 2;
  coefficients_step: 3;
  points_step: 4;
  waiting_decryptions: 5;
  decryptions_sent: 6;
}>;

export class Crypto {
  constructor(options?: { reactFunctions?: ReactFunctions });
  reactFunctions: ReactFunctions;
  reactFunction(functionName: string, params?: unknown): void;
}

export interface KeyGeneratorOptions {
  reactFunctions?: ReactFunctions;
  transport: Transport;
  /**
   * Guarda el archivo de clave privada. Devuelve true si no se pudo descargar
   * y hay que mostrar el texto (llega por `setDownloadFallbackContent`).
   */
  saveKeyFile?: (text: string, filename: string, content: { trustee: string; private_key: string }) => boolean;
  /** Fallo al generar el par de claves. Por defecto `alert`. */
  onError?: (error: unknown) => void;
}

export class KeyGenerator extends Crypto {
  constructor(
    shortName: string,
    index: number,
    setSteps: (index: number, text: string) => void,
    options: KeyGeneratorOptions
  );
  shortName: string;
  trustee: any;
  trusteeCrypto: any;
  certificate: any;
  certificateCache: any;
  trusteeStep: number;
  /** Estrategia EC; null en elecciones Z_p. */
  ec: ECKeyGen | null;
  initParams(): Promise<void>;
  /** Genera el par de claves y entrega el archivo con `saveKeyFile`. */
  step_0(): void;
  generateKeyPair(): boolean;
  getSecretKey(): string;
  downloadKey(): void;
  /** Comprueba la clave del archivo y, si es correcta, continua el DKG. */
  checkSk(key: string): Promise<void>;
  initProcess(): void;
  /** Detiene el sondeo de pasos. Llamar al desmontar la vista. */
  stopProcess(): void;
  sendPublicKey(): Promise<void>;
}

export interface DecryptProgress {
  phase: "preparing" | "decrypting" | "sending" | "verifying" | "done" | "failed" | "invalid_key";
  percentage: number;
  [extra: string]: unknown;
}

export interface DecryptAndProveOptions {
  reactFunctions?: ReactFunctions;
  transport: Transport;
  /** Devuelve un Worker de `@clcert/psifos-crypto/workers/decrypt`. */
  workerFactory: () => Worker;
  /** Se espera tras aceptar el backend la desencriptacion y antes de darla por completada. */
  afterSend?: () => Promise<unknown> | unknown;
}

export class DecryptAndProve extends Crypto {
  constructor(
    shortName: string,
    index: number,
    setFeedbacks: ((index: number, text: string) => void) | null,
    setProgress: ((index: number, progress: DecryptProgress | null) => void) | null,
    options: DecryptAndProveOptions
  );
  /** Desencripta con la clave privada del custodio (el campo private_key de su archivo). */
  handlerDecrypt(sk: string): Promise<void>;
  /** Estado de una subida mixnet en curso (al recargar). null si no hay nada. */
  checkExistingStatus(): Promise<any | null>;
  terminateWorkers(): void;
}

export class CheckSecretKey extends Crypto {
  constructor(
    shortName: string,
    uuidTrustee: string,
    options: { reactFunctions?: ReactFunctions; transport: Transport }
  );
  initParams(): Promise<void>;
  /** Devuelve el mensaje que tambien envia por `setFeedbackMessage`. */
  checkSk(sk: string): string;
}

export class Booth {
  constructor(options: { workerFactory: () => Worker });
  election: any;
  ballot: { answers: number[][]; open_answers?: unknown[] };
  ec_mode: boolean;
  synchronous: boolean;
  started_p: boolean;
  /** JSON de la papeleta cifrada, listo para /cast-vote. */
  encrypted_vote_json?: string;
  encrypted_ballot_hash?: string;
  answers_without_encryption?: unknown;
  /** Prepara la cabina con el JSON crudo de la eleccion. */
  init(electionData: string, electionMetadata?: Record<string, unknown>): void;
  setup_election(rawJson: string, electionMetadata?: Record<string, unknown>): void;
  validate_question(questionNum: number): boolean;
  seal_ballot(): void;
  cast_ballot(): void;
  /** Para `window.onbeforeunload`. */
  onBeforeUnload(evt?: { returnValue?: unknown }): string | undefined;
}

export class ECKeyGen {
  constructor(params: Record<string, unknown>, trusteeId: number);
  trusteeId: number;
  generateSeed(): string;
  loadSeed(seedHex: string): unknown;
  certificate(): Record<string, unknown>;
  matchesCertificate(certificate: Record<string, unknown>): boolean;
}

export function isEcParams(params: unknown): boolean;

export const MIN_OPTIONS_PER_WORKER: number;
export function splitTallyForWorkers(
  tally: { encrypted_tally: unknown[]; [key: string]: unknown },
  totalWorkers: number
): Array<{ tally: any; voteOffset: number }>;
