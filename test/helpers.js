/**
 * Utilidades compartidas por los tests de la orquestacion.
 */
import { vi } from "vitest";

import { createTransport } from "../src/transport.js";

/** jsbn y sjcl leen `navigator` y `window` al importarse o al iniciar colectores. */
export function installBrowserGlobals() {
  if (typeof globalThis.navigator === "undefined") {
    globalThis.navigator = { appName: "Netscape", userAgent: "node", hardwareConcurrency: 1 };
  }
  if (typeof globalThis.window === "undefined") {
    globalThis.window = {
      addEventListener() {},
      removeEventListener() {},
      // BigInt.setup de Helios espera con window.setInterval.
      setInterval: (...args) => globalThis.setInterval(...args),
      clearInterval: (...args) => globalThis.clearInterval(...args),
    };
  }
}

/** Respuesta minima con la interfaz que usa la crypto. */
export function jsonResponse(body, status = 200) {
  return { status, ok: status >= 200 && status < 300, json: async () => body };
}

/**
 * Transporte real (`createTransport`) sobre un fetch falso que despacha por
 * ruta. `routes` mapea "METODO /ruta" (sin la base) a una funcion que recibe
 * el body parseado y devuelve el body de la respuesta, o una respuesta completa
 * con `status`.
 */
export function fakeBackend(routes, { baseUrl = "http://op.test" } = {}) {
  const calls = [];
  const fetch = vi.fn(async (url, init = {}) => {
    const method = init.method || "GET";
    const path = url.slice(baseUrl.length);
    const body = typeof init.body === "string" ? JSON.parse(init.body) : init.body;
    calls.push({ method, path, body, init });
    const handler = routes[`${method} ${path}`];
    if (!handler) return jsonResponse({ detail: `sin ruta ${method} ${path}` }, 404);
    const result = await handler(body, init);
    if (result && result.__response) return result.__response;
    return jsonResponse(result);
  });
  const transport = createTransport({ baseUrl, fetch });
  return { transport, fetch, calls };
}

/** Para devolver un status distinto de 200 desde una ruta de `fakeBackend`. */
export const withStatus = (status, body = {}) => ({ __response: jsonResponse(body, status) });

/**
 * Worker falso: cada instancia responde con `respond(mensaje)` o con el
 * siguiente mensaje de `replies`; si no hay respuesta, no contesta.
 * Imita lo justo de la API de Worker que usan DecryptAndProve y Booth.
 */
export function fakeWorkers({ respond } = {}) {
  const state = { replies: [], created: [], posted: [] };
  class FakeWorker {
    constructor() {
      this.terminated = false;
      this.onmessage = null;
      this.onerror = null;
      state.created.push(this);
    }
    postMessage(message) {
      state.posted.push(message);
      let data;
      if (respond) data = respond(message);
      else if (state.replies.length > 0) data = state.replies.shift();
      if (data === undefined) return;
      queueMicrotask(() => this.onmessage && this.onmessage({ data }));
    }
    terminate() {
      this.terminated = true;
    }
  }
  return { state, workerFactory: () => new FakeWorker() };
}
