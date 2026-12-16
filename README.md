# @clcert/psifos-crypto

La criptografía de cliente de Psifos, en un solo lugar. La instalan [psifos-frontend](https://github.com/clcert/psifos-frontend) y [psifos-council](https://github.com/clcert/psifos-council). Así, un cambio en la crypto se hace una vez y llega a las dos apps cuando cada una sube la versión.

Contiene:

- **Primitivas Z_p** (`/zp`): el ElGamal de Helios sobre enteros módulo p (jsbn, sjcl, pruebas de conocimiento cero, DKG de custodios y escrutinio).
- **Primitivas EC** (`/ec`): EC-ElGamal sobre P-256 y ristretto255. Es espejo de `psifos-backend-op/app/psifos/crypto/ec`, y los vectores de `test/vectors/ecc` garantizan que los dos lados producen los mismos bytes.
- **Orquestación**, que sirve para Z_p y EC según los parámetros de la elección:
  - `KeyGenerator`: generación distribuida de la clave del custodio.
  - `DecryptAndProve`: desencriptación parcial, homomórfica o mixnet por paquetes.
  - `CheckSecretKey`: comprueba que el archivo de clave corresponde al custodio.
  - `Booth`: cabina, que cifra el voto y arma la papeleta.
- **Workers** (`/workers/decrypt`, `/workers/booth`): el trabajo pesado corre fuera del hilo de la UI.
- **Constantes** (`/constants`): `trusteeStep`, los pasos del custodio según el backend. Es un subpath aparte para que una vista pueda usarlas sin cargar la crypto.

El backend en Python y la app móvil tienen su propia implementación. Su compatibilidad se fija con los vectores, que se generan en el backend.

## Instalación

```sh
npm install --save-exact @clcert/psifos-crypto
```

El paquete es público en npm, así que no hace falta `.npmrc` ni token. Se publica como fuente ESM sin compilar y está pensado para apps con Vite.

## Uso

La crypto no sabe en qué URL vive el backend ni cómo se autentica cada app. Por eso cada app crea un transporte y una fábrica de workers, y se los pasa a cada clase:

```js
import { createTransport, KeyGenerator, DecryptAndProve, CheckSecretKey, Booth } from "@clcert/psifos-crypto";
import DecryptWorker from "@clcert/psifos-crypto/workers/decrypt?worker";
import BoothWorker from "@clcert/psifos-crypto/workers/booth?worker";

// Cookie de sesión por defecto. El council pasa su propio fetch con la redirección al login.
const transport = createTransport({ baseUrl: "https://op.example.cl" });

const keygen = new KeyGenerator(shortName, 0, setSteps, {
  transport,
  reactFunctions: { setActualStep, setProcessFeedback /* ... */ },
  // Devuelve true si no pudo descargar; el texto llega por setDownloadFallbackContent.
  saveKeyFile: (text, filename) => downloadTextFile(text, filename),
});

const decrypt = new DecryptAndProve(shortName, 0, setFeedbacks, setProgress, {
  transport,
  workerFactory: () => new DecryptWorker(),
  afterSend: async () => {}, // opcional: se espera antes de dar la desencriptación por completada
});

const checker = new CheckSecretKey(shortName, trusteeUuid, { transport });

const booth = new Booth({ workerFactory: () => new BoothWorker() });
booth.init(electionJson, electionMetadata);
window.onbeforeunload = (evt) => booth.onBeforeUnload(evt);
```

`reactFunctions` es un mapa de callbacks por nombre (`setActualStep`, `setProcessFeedback`, `setFeedbackMessage`, `setSecretKey`, ...). El nombre viene de las vistas React, pero el paquete no depende de React ni toca el DOM.

### Vite

No hace falta configurar nada. En desarrollo Vite pre-empaqueta la entrada principal y resuelve `?worker` sobre los archivos del paquete; en el build salen dos chunks de worker. Está probado con Vite 8 (frontend) y Vite 7 (council).

## Desarrollo

La rama de desarrollo es `dev`: cada cambio va en una rama propia con un PR a `dev`. `main` solo recibe lo que se publica.

```sh
npm install
npm test             # vitest
npm run typecheck    # tipos de la API pública (types/)
npm run check        # tests + tipos + contenido del tarball
```

Para probar un cambio en una app sin publicar:

```sh
npm pack                                                    # genera clcert-psifos-crypto-X.Y.Z.tgz
cd ../psifos-frontend && npm install ../psifos-crypto/clcert-psifos-crypto-X.Y.Z.tgz
```

Si cambia el código EC en el backend, se regeneran los vectores allí y se traen aquí:

```sh
npm run sync:vectors -- ../psifos-backend-op
```

## Publicar una versión

1. En `dev`, sube `version` en `package.json` y anota el cambio en `CHANGELOG.md`.
2. Abre un PR de `dev` a `main`. Tras el merge, crea el tag `vX.Y.Z` sobre `main`.
3. El workflow `publish` corre los tests y publica en npm con *trusted publishing* y procedencia firmada. No hay token guardado, y nadie publica a mano.
4. En cada app, un PR sube la versión exacta (`npm install --save-exact @clcert/psifos-crypto@X.Y.Z`), con su `npm test` y el E2E.

Un cambio que altere bytes de una papeleta, de una prueba o de un mensaje firmado se trata como un cambio de protocolo: necesita versión mayor, y el backend debe aceptar el formato nuevo antes de que las apps suban la versión.

## Historia

Hasta 2023, este repo alojó scripts offline: tally y combinación de descifrados en Python, y una cabina Helios suelta. Ese estado se conserva en el tag `legacy-2023`.

## Licencia

Apache-2.0. Incluye código derivado de [Helios](https://github.com/benadida/helios-server) (Apache-2.0), de jsbn (BSD) y de SJCL (BSD/GPL).
