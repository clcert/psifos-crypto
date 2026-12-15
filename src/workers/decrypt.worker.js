import { BigInt } from "../zp/bigint.js";
import { ElGamal } from "../zp/elgamal.js";
import { helios_c } from "../zp/heliosc-trustee.js";
import Tally from "../zp/tally.js";

import { assertParamsMatch } from "../ec/curve.js";
import { ECPublicKey } from "../ec/ecelgamal.js";
import { createTrustee } from "../ec/ec-trustee.js";
import { decryptTally } from "../ec/ec-tally.js";

/**
 * Create a ElGamal secretKey object with sk and params
 *
 * @param {*} sk election secret key
 * @param {*} params election params
 * @param {*} certificates election certificates
 * @param {*} points election points
 * @returns ElGamal Secret Key
 */
function getSecretKey(sk, params, certificates, points) {
  helios_c.trustee = helios_c.trustee_create(params, sk);
  helios_c.params = params;
  helios_c.certificates = certificates;
  helios_c.points = points;
  // TODO: check key
  var helios_c_sk = helios_c.ui_share_get_direct();
  return new ElGamal.SecretKey(helios_c_sk.x, helios_c_sk.public_key);
}

/**
 * Decrypt Tally
 *
 * @param {*} sk election secret key
 * @param {*} tally tally
 * @param {*} electionPk election public key
 * @param {*} params election params
 * @param {*} certificates election certificates
 * @param {*} points election points
 */
function decrypt(sk, tally, electionPk, params, certificates, points) {
  try {
    var secret_key = getSecretKey(sk, params, certificates, points);
  } catch {
    postMessage({
      type: "error",
      message: "Clave incorrecta",
    });
    return
  }

  // ENCRYPTED TALLY :
  try {
    let tally_factors_and_proof = tally.doDecrypt(electionPk, secret_key);
    postMessage({
      type: "result",
      tally_factors_and_proof: tally_factors_and_proof,
    });
  } catch (err) {
    // Don't die silently: surface the real error so the UI can react instead of
    // hanging forever waiting for a "result" message that never arrives.
    postMessage({
      type: "error",
      message: "Error al desencriptar: " + (err && err.message ? err.message : String(err)),
    });
  }
}

/**
 * Desencriptacion parcial sobre EC.
 *
 * Devuelve exactamente la misma forma que el camino Zp
 * (`{tally_type, decryption_factors, decryption_proofs}`), asi que
 * `DecryptAndProve` ensambla y envia sin enterarse de cual de los dos corrio.
 */
function decryptEC(data) {
  const { params, trustee_crypto, election, secretKey, points, tally } = data;

  let curve;
  try {
    // Contrasta g y n con las constantes compiladas: un servidor comprometido
    // no puede inyectar parametros ni degradar la curva.
    curve = assertParamsMatch(params);
  } catch (error) {
    postMessage({
      type: "error",
      message: `Parametros de la eleccion invalidos: ${error.message}`,
    });
    return;
  }

  let secret;
  try {
    const trustee = createTrustee({
      curve,
      trusteeId: trustee_crypto.trustee_election_id,
      seedHex: secretKey,
      threshold: params.t,
    });

    // El secreto del custodio es la suma de las shares que recibio. Si la
    // clave privada no es la suya, el tag de AES-CCM no valida y esto lanza:
    // ese es el mismo criterio de "clave incorrecta" que usa el camino Zp.
    const shares = points.map((point) => trustee.decryptPoint(point));
    secret = trustee.combineShares(shares);
  } catch {
    postMessage({ type: "error", message: "Clave incorrecta" });
    return;
  }

  try {
    const pk = ECPublicKey.fromJSON(curve, election.public_key);

    // Llegue entero o repartido entre workers, el escrutinio viene siempre en
    // `encrypted_tally` (ver `splitTallyForWorkers`).
    const encryptedTally = tally.encrypted_tally;

    postMessage({
      type: "result",
      tally_factors_and_proof: decryptTally({
        curve,
        secret,
        encryptedTally,
        pk,
      }),
    });
  } catch (error) {
    postMessage({
      type: "error",
      message: `Error al desencriptar: ${error.message}`,
    });
  }
}

/**
 * Init worker setting data
 */
globalThis.onmessage = function (event) {
  const params = event.data.params;
  const trustee = event.data.trustee;
  const trustee_crypto = event.data.trustee_crypto;
  const election = event.data.election;
  const secretKey = event.data.secretKey;
  const certificates = event.data.certificates;
  const points = event.data.points;
  const tally = event.data.tally;

  // La rama se decide ANTES de tocar nada de `jscrypto`: `ElGamal.Params` y
  // `PublicKey.fromJSONObject` parsean con `BigInt.fromJSONObject`, que
  // reventaria con los puntos en hex del camino EC.
  if (params && params.crypto_system === "EC") {
    decryptEC(event.data);
    return;
  }

  BigInt.setup(function () {
    let PARAMS = ElGamal.Params.fromJSONObject(params);
    PARAMS.trustee_id = trustee_crypto.trustee_election_id;

    let ELECTION_JSON = election;
    let ELECTION_PK = ElGamal.PublicKey.fromJSONObject(
      ELECTION_JSON["public_key"]
    );
    let TALLY = Tally.createAllTally(tally, ELECTION_PK);
    decrypt(secretKey, TALLY, ELECTION_PK, PARAMS, certificates, points);
  });
};
