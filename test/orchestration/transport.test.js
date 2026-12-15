import { describe, expect, it, vi } from "vitest";

import { createTransport, endpoints } from "../../src/transport.js";
import { jsonResponse } from "../helpers.js";

describe("createTransport", () => {
  it("exige la URL del backend", () => {
    expect(() => createTransport({})).toThrow(/baseUrl/);
  });

  it("une la base con la ruta y quita la barra final de la base", async () => {
    const fetch = vi.fn(async () => jsonResponse({}));
    const transport = createTransport({ baseUrl: "https://op.example///", fetch });

    await transport.get(endpoints.egParams("eleccion-1"));

    expect(fetch).toHaveBeenCalledWith(
      "https://op.example/eleccion-1/get-eg-params",
      expect.objectContaining({ method: "GET", credentials: "include" })
    );
  });

  it("manda la cookie de sesion por defecto y permite cambiarlo", async () => {
    const fetch = vi.fn(async () => jsonResponse({}));
    await createTransport({ baseUrl: "https://op", fetch }).get("/x");
    await createTransport({ baseUrl: "https://op", fetch, credentials: "omit" }).get("/x");

    expect(fetch.mock.calls[0][1].credentials).toBe("include");
    expect(fetch.mock.calls[1][1].credentials).toBe("omit");
  });

  it("serializa el body y combina las cabeceras de la app con las de la llamada", async () => {
    const fetch = vi.fn(async () => jsonResponse({}));
    const transport = createTransport({
      baseUrl: "https://op",
      fetch,
      getHeaders: () => ({ Authorization: "Bearer t" }),
    });

    await transport.postJson("/e/trustee/step-1", { coefficients: "[]" });

    const [, init] = fetch.mock.calls[0];
    expect(init.method).toBe("POST");
    expect(init.body).toBe('{"coefficients":"[]"}');
    expect(init.headers).toEqual({
      Authorization: "Bearer t",
      "Content-Type": "application/json",
    });
  });

  it("no vuelve a serializar un body que ya es texto", async () => {
    const fetch = vi.fn(async () => jsonResponse({}));
    await createTransport({ baseUrl: "https://op", fetch }).postJson("/x", '{"a":1}');
    expect(fetch.mock.calls[0][1].body).toBe('{"a":1}');
  });

  it("usa el fetch global si la app no pasa uno", async () => {
    const original = globalThis.fetch;
    globalThis.fetch = vi.fn(async () => jsonResponse({ ok: true }));
    try {
      await createTransport({ baseUrl: "https://op" }).get("/x");
      expect(globalThis.fetch).toHaveBeenCalledOnce();
    } finally {
      globalThis.fetch = original;
    }
  });
});

describe("endpoints", () => {
  it("son las rutas que expone psifos-backend-op", () => {
    expect(endpoints.sendStep("e", 3)).toBe("/e/trustee/step-3");
    expect(endpoints.stepData("e", "step-2")).toBe("/e/trustee/step-2");
    expect(endpoints.uploadPk("e")).toBe("/e/trustee/upload-pk");
    expect(endpoints.mixnetChunk("e")).toBe("/e/trustee/mixnet/decrypt-chunk");
  });
});
