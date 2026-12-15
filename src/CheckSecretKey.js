import { ElGamal } from "./zp/elgamal.js";
import { helios_c } from "./zp/heliosc-trustee.js";
import { fetchCheckSk, fetchEgParams, requireTransport } from "./transport.js";

import Crypto from "./Crypto.js";
import { ECKeyGen, isEcParams } from "./ec/keygen.js";

export default class CheckSecretKey extends Crypto {
  constructor(shortName, uuidTrustee, { reactFunctions, transport } = {}) {
    super({ reactFunctions });
    this.transport = requireTransport(transport, "CheckSecretKey");
    this.shortName = shortName;
    this.uuidTrustee = uuidTrustee;
    this.certificates = [];
    this.elGamalParams = {};
  }

  /**
   * Carga el certificado y los parametros. Devuelve una promesa para quien
   * necesite esperar; las vistas actuales la ignoran, como antes.
   */
  initParams() {
    return Promise.all([
      fetchCheckSk(this.transport, this.shortName).then((data) => {
        this.certificates = data;
      }),
      fetchEgParams(this.transport, this.shortName).then((data) => {
        this.elGamalParams = JSON.parse(data);
      }),
    ]);
  }

  checkSk(sk) {
    if (!sk) {
      this.reactFunction('setFeedbackMessage', "Archivo de formato incorrecto.");
      return "Archivo de formato incorrecto."
    }

    if (isEcParams(this.elGamalParams)) {
      return this.checkSkEC(sk);
    }

    let params = ElGamal.Params.fromJSONObject(this.elGamalParams);
    let trustee_aux = helios_c.trustee_create(params, sk);
    let key_ok_p = false;
    if (!trustee_aux.check_certificate(this.certificates)) {
      console.log("Not the right key!");
    } else {
      console.log("The right key!");
      key_ok_p = true;
    }
    if (key_ok_p) {
      this.reactFunction('setFeedbackMessage', "Clave verificada exitosamente ✔");
      return "Clave verificada exitosamente ✔"
    } else {
      this.reactFunction('setFeedbackMessage', "Tu clave privada está incorrecta.");
      return "Tu clave privada está incorrecta."
    }
  }

  /**
   * Comprueba la clave contra el certificado que el custodio subio.
   *
   * Cargar el archivo de otra eleccion es el error mas facil de cometer, y sin
   * esta comprobacion no se descubriria hasta el escrutinio.
   */
  checkSkEC(sk) {
    const ok = "Clave verificada exitosamente ✔";
    const bad = "Tu clave privada está incorrecta.";
    try {
      const keygen = new ECKeyGen(this.elGamalParams, this.certificates.trustee_id ?? 1);
      keygen.loadSeed(sk);
      const message = keygen.matchesCertificate(this.certificates) ? ok : bad;
      this.reactFunction('setFeedbackMessage', message);
      return message;
    } catch {
      this.reactFunction('setFeedbackMessage', bad);
      return bad;
    }
  }
}
