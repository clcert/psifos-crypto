/**
 * Papeleta cifrada completa — espejo de
 * `app/psifos/crypto/tally/common/encrypted_vote.py`.
 *
 * Es deliberadamente delgada: en el camino EC el worker ya devuelve el JSON
 * canonico de cada respuesta, asi que aqui solo se ensamblan y se calcula el
 * hash. No hay round-trip por `fromJSONObject` como en el camino Zp, que era
 * una fuente de divergencia entre lo que se firma y lo que se envia.
 */

import { b64_sha256 } from "../zp/sha2.js";

export class ECEncryptedVote {
  /**
   * @param {string} shortName  el short_name de la eleccion
   * @param {object[]} answers  JSON canonico de cada EncryptedAnswer, en orden
   *                            de pregunta
   */
  constructor(shortName, answers) {
    this.shortName = shortName;
    this.answers = answers;
  }

  toJSON() {
    // El orden de las claves no forma parte del contrato (el backend
    // serializa con sort_keys), pero el de `answers` SI: es el de las
    // preguntas.
    return {
      answers: this.answers,
      short_name: this.shortName,
    };
  }

  /**
   * Alias de `toJSON` con el nombre que usa el camino Zp.
   *
   * `booth.js` llama a `encrypted_ballot.toJSONObject()` sin saber cual de las
   * dos papeletas tiene delante; manteniendo el mismo nombre, no necesita
   * saberlo.
   */
  toJSONObject() {
    return this.toJSON();
  }

  /** Lo que viaja en el campo `encrypted_vote` de POST /{uuid}/cast-vote. */
  toEncryptedVoteString() {
    return JSON.stringify(this.toJSON());
  }

  /**
   * No-op: en EC la papeleta nunca contiene plaintexts.
   *
   * `booth.js` la llama en `cast_ballot()` para borrar los textos en claro que
   * el camino Zp guarda junto al cifrado. Aqui no hay nada que borrar porque
   * `encryptClosedAnswer` no los incluye, y ese es justamente el punto: lo que
   * no existe no se puede filtrar.
   */
  clearPlaintexts() {
    return this;
  }

  /**
   * Rastro de auditoria de la papeleta.
   *
   * LIMITACION CONOCIDA: devuelve la papeleta cifrada sin la aleatoriedad.
   * El "spoil ballot" de Helios necesita los `r` de cada opcion para que el
   * votante demuestre que su voto cifra lo que eligio, y el camino EC no los
   * expone —se eliminaron del payload a proposito—. Recuperar esa funcion
   * exige que `encryptClosedAnswer` devuelva la aleatoriedad por separado,
   * fuera de lo que se envia al servidor.
   */
  get_audit_trail() {
    return this.toJSON();
  }

  /**
   * Hash local de la papeleta.
   *
   * El tracker que se muestra al votante viene de la respuesta del servidor
   * (`encrypted_ballot_hash`); este permite comprobar que coinciden.
   */
  getHash() {
    return b64_sha256(this.toEncryptedVoteString());
  }
}
