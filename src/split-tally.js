/**
 * Reparto del escrutinio entre varios workers.
 *
 * Vive en su propio modulo, y no dentro de `DecryptAndProve`, para poder
 * probarlo sin arrastrar los servicios HTTP de esa clase. Ese aislamiento es
 * lo que permite fijar el bug que tenia:
 *
 *   Antes:  { ...tally, tally: encrypted_tally.slice(...) }
 *   Ahora:  { ...tally, encrypted_tally: encrypted_tally.slice(...) }
 *
 * `Tally.fromJSONObject` lee `encrypted_tally`, asi que poner el trozo en
 * `tally` hacia que CADA worker desencriptara el escrutinio COMPLETO en vez de
 * su parte. `DecryptAndProve` luego concatenaba los resultados, enviando al
 * servidor tantas copias del escrutinio entero como workers hubiera.
 *
 * Solo se disparaba cuando habia reparto — unas 80 opciones o mas en una
 * pregunta con 8 nucleos — que es justo el caso en que a nadie le apetece
 * repetir el recuento.
 */

/**
 * Por debajo de esta cantidad de opciones por worker, repartir cuesta mas de
 * lo que ahorra: arrancar un Worker y clonar el escrutinio no sale gratis.
 */
const MIN_OPTIONS_PER_WORKER = 10;

/**
 * Parte un escrutinio en tantos trozos como workers vayan a procesarlo.
 *
 * Devuelve tambien el `voteOffset` de cada trozo, que la subida por chunks
 * necesita para decirle al servidor a que rango de votos corresponde cada
 * desencriptacion parcial.
 *
 * @param {object} tally  con `encrypted_tally` ya parseado a array
 * @param {number} totalWorkers
 * @returns {{tally: object, voteOffset: number}[]} uno por worker. Nunca
 *          devuelve trozos vacios.
 */
export function splitTallyForWorkers(tally, totalWorkers) {
  const options = tally.encrypted_tally;
  const size = Math.ceil(options.length / totalWorkers);

  if (size < MIN_OPTIONS_PER_WORKER) return [{ tally, voteOffset: 0 }];

  const chunks = [];
  for (let i = 0; i < totalWorkers; i++) {
    const voteOffset = size * i;
    const slice = options.slice(voteOffset, voteOffset + size);
    // Con muchos nucleos los ultimos trozos pueden quedar vacios: lanzar un
    // worker para nada solo desordena el contador de resultados.
    if (slice.length === 0) continue;
    chunks.push({ tally: { ...tally, encrypted_tally: slice }, voteOffset });
  }
  return chunks;
}

export { MIN_OPTIONS_PER_WORKER };
