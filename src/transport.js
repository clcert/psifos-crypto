/**
 * Transporte HTTP hacia psifos-backend-op.
 *
 * La crypto no sabe en que URL vive el backend ni como se autentica cada app:
 * el frontend usa la cookie de sesion del custodio y el council la del admin,
 * con su propia redireccion al login. Cada app arma un transporte con su URL y,
 * si quiere, su propio `fetch`, y se lo pasa a KeyGenerator, DecryptAndProve y
 * CheckSecretKey.
 *
 * Las respuestas son `Response` de fetch, sin interpretar: el codigo que las
 * consume decide segun el status, igual que antes de extraerlo.
 */

const trimTrailingSlash = (url) => String(url).replace(/\/+$/, "");

/**
 * @param {object} options
 * @param {string} options.baseUrl URL de psifos-backend-op, sin barra final.
 * @param {typeof fetch} [options.fetch] Implementacion de fetch. Por defecto la global.
 * @param {RequestCredentials} [options.credentials] Por defecto "include" (cookie de sesion).
 * @param {() => Record<string, string>} [options.getHeaders] Cabeceras extra por peticion.
 */
export function createTransport({
  baseUrl,
  fetch: fetchImpl,
  credentials = "include",
  getHeaders,
} = {}) {
  if (!baseUrl) {
    throw new Error("createTransport: falta baseUrl");
  }
  const base = trimTrailingSlash(baseUrl);
  const doFetch = fetchImpl || ((...args) => globalThis.fetch(...args));

  const request = (path, { headers, ...init } = {}) =>
    doFetch(base + path, {
      credentials,
      ...init,
      headers: { ...(getHeaders ? getHeaders() : {}), ...headers },
    });

  return {
    baseUrl: base,
    request,
    get: (path, init = {}) => request(path, { ...init, method: "GET" }),
    postJson: (path, body, init = {}) =>
      request(path, {
        ...init,
        method: "POST",
        headers: { "Content-Type": "application/json", ...init.headers },
        body: typeof body === "string" ? body : JSON.stringify(body),
      }),
  };
}

/** Comprueba que se recibio un transporte y lo devuelve. */
export function requireTransport(transport, who) {
  if (!transport || typeof transport.request !== "function") {
    throw new Error(`${who}: falta la opcion transport (usa createTransport)`);
  }
  return transport;
}

/**
 * Endpoints del backend que usa la crypto. Viven aqui para que las dos apps
 * llamen exactamente a las mismas rutas.
 */
export const endpoints = {
  egParams: (shortName) => `/${shortName}/get-eg-params`,
  randomness: (shortName) => `/${shortName}/get-randomness`,
  trusteeCrypto: (shortName) => `/${shortName}/trustee/crypto`,
  checkSk: (shortName) => `/${shortName}/trustee/check-sk`,
  getStep: (shortName) => `/${shortName}/trustee/get-step`,
  stepData: (shortName, step) => `/${shortName}/trustee/${step}`,
  sendStep: (shortName, step) => `/${shortName}/trustee/step-${step}`,
  uploadPk: (shortName) => `/${shortName}/trustee/upload-pk`,
  decryptAndProve: (shortName) => `/${shortName}/trustee/decrypt-and-prove`,
  mixnetChunk: (shortName) => `/${shortName}/trustee/mixnet/decrypt-chunk`,
  mixnetStatus: (shortName) => `/${shortName}/trustee/mixnet/decrypt-status`,
  mixnetFinalize: (shortName) => `/${shortName}/trustee/mixnet/finalize`,
};

/** `params` de get-eg-params: un string JSON con los parametros de la eleccion. */
export async function fetchEgParams(transport, shortName) {
  const resp = await transport.get(endpoints.egParams(shortName));
  const jsonResponse = await resp.json();
  return jsonResponse["params"];
}

/** Certificado que el custodio subio, para comprobar que trae la clave correcta. */
export async function fetchCheckSk(transport, shortName) {
  const resp = await transport.get(endpoints.checkSk(shortName), {
    headers: { "Content-Type": "application/json" },
  });
  return resp.json();
}

/** `{ trustee, trustee_crypto }` del custodio autenticado. */
export async function fetchTrusteeCrypto(transport, shortName) {
  const resp = await transport.get(endpoints.trusteeCrypto(shortName));
  return resp.json();
}
