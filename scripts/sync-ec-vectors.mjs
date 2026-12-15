/**
 * Sincroniza los vectores de prueba EC desde el backend.
 *
 *     npm run sync:vectors                         # backend en ../psifos-backend-op
 *     npm run sync:vectors -- /ruta/al/backend     # o en otra ruta
 *     PSIFOS_BACKEND_DIR=/ruta npm run sync:vectors
 *
 * La copia canonica vive en el backend (`psifos-backend-op/tests/vectors/ecc/`)
 * y se regenera alli con `python scripts/generate_ec_vectors.py`. Aqui solo se
 * copia: no se editan a mano ni se genera una segunda version, porque dos
 * fuentes de verdad para los vectores anularian su proposito.
 */

import { cpSync, existsSync, mkdirSync, rmSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const backendDir = resolve(
  process.argv[2] || process.env.PSIFOS_BACKEND_DIR || join(root, "..", "psifos-backend-op")
);
const source = join(backendDir, "tests", "vectors", "ecc");
const target = join(root, "test", "vectors", "ecc");

if (!existsSync(source)) {
  console.error(`No encuentro los vectores en ${source}`);
  console.error("Pasa la ruta del backend o generalos: cd psifos-backend-op && python scripts/generate_ec_vectors.py");
  process.exit(1);
}

rmSync(target, { recursive: true, force: true });
mkdirSync(dirname(target), { recursive: true });
cpSync(source, target, { recursive: true });

console.log(`Vectores sincronizados desde ${source}`);
console.log(`  -> ${target}`);
