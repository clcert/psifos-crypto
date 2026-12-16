# Changelog

Formato basado en [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/). Versionado semántico: una versión mayor marca un cambio de protocolo (bytes de papeletas, pruebas o mensajes firmados).

## [1.0.0] - sin publicar

Primera versión como paquete. Reúne la crypto JS que estaba copiada en psifos-frontend y psifos-council, que ya había divergido.

### Origen

- Primitivas Z_p (Helios) y EC, workers, `Booth`, `DecryptAndProve` y `CheckSecretKey`, tomados de la rama `feature/ecc-migration` de psifos-frontend.
- Las primitivas no cambian: solo se ajustaron las rutas de importación.
- Los 254 tests del frontend y los vectores EC del backend vinieron con ellas.

### Cambios respecto del código de las apps

- La orquestación ya no conoce la URL del backend: recibe un `transport` de `createTransport`.
- Los workers se crean con un `workerFactory` que pasa la app.
- La descarga de la clave (`saveKeyFile`), el aviso de error (`onError`), el título de la página y el aviso al salir de la cabina (`Booth.onBeforeUnload`) quedan en la app. El paquete no toca el DOM.
- `Booth` es una clase y la app crea la instancia. `Booth.init()` reemplaza la preparación que los dos envoltorios `BoothPsifos` hacían igual.
- Del council se incorporó:
  - `afterSend` en `DecryptAndProve`;
  - cerrar los workers del intento anterior al reintentar;
  - el mensaje de error de conexión al enviar la desencriptación;
  - avisar por `setFeedbackMessage` cuando falla la desencriptación.
- Se quitó de `Booth` el cifrado en el servidor (`$.post` a `/encrypt-ballot`, un endpoint que no existe) y la auditoría con plantillas jQuery que no se cargaban. Con eso el paquete deja de depender de jQuery.
- Se quitó el código de Helios que ninguna app usaba:
  - el `BigInt` sobre el applet de Java y el `BigIntDummy` (con `setBigInt` y `USE_SJCL`);
  - `jsbn2.js` y `class.js`, que nadie importaba;
  - los ayudantes de DOM (`UTILS.select_element_content`, `UTILS.open_window_with_content`, `UTILS.array_remove_value`, `BALLOT.pretty_choices` y `Heliosc.ui_logger`);
  - el generador `java.security.SecureRandom` de `Random`, que estaba comentado.
- `trusteeStep` también se publica en `@clcert/psifos-crypto/constants`, para que una vista lo use sin cargar la crypto.

### Correcciones

- `KeyGenerator.checkSk` rechazaba la clave correcta de un custodio EC al recargar la página, porque la verificaba por el camino Z_p.
- Los workers asignan `globalThis.onmessage` en vez de `onmessage` a secas. Así se pueden importar fuera de un Worker: el Vitest del council importa `?worker` como un módulo normal y fallaba con `ReferenceError`.
- `KeyGenerator.step_0` descargaba un archivo con la clave vacía cuando fallaba la generación del par. Ahora avisa por `onError` y se detiene.
- En `secret_key_step`, `KeyGenerator` le decía al custodio que su clave ya estaba generada y le pedía el archivo, sin ofrecer generarla. Ese es el paso en que el backend deja a todos los custodios al habilitar la generación, y todavía no tiene certificado contra el cual validar un archivo, así que el custodio quedaba sin salida. Ahora ofrece generar la clave, como antes de julio de 2026. Se quitó la señal `setKeyAlreadyGenerated`.
- `KeyGenerator.downloadKey` nombraba el archivo con `trustee_login_id`, que el backend ya no envía (`trustee_key_undefined_…`). Ahora usa `username`.
- Para el council: el worker de la cabina leía `closed_options` y `excluding_groups`, que el backend ya no envía. Además, registraba en consola las respuestas del votante en claro.
