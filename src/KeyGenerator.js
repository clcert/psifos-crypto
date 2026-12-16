import { BigInt } from "./zp/bigint.js";
import { sjcl } from "./zp/sjcl.js";
import { ElGamal } from "./zp/elgamal.js";
import Heliosc from "./zp/heliosc-trustee.js";

import Crypto from "./Crypto.js";
import { ECKeyGen, isEcParams } from "./ec/keygen.js";
import { trusteeStep } from "./constants.js";
import {
  endpoints,
  fetchCheckSk,
  fetchEgParams,
  fetchTrusteeCrypto,
  requireTransport,
} from "./transport.js";

/**
 * Generacion distribuida de claves (DKG) del custodio, en Z_p o en EC segun lo
 * que entregue get-eg-params.
 *
 * Opciones, ademas de `reactFunctions`:
 *   - transport: de `createTransport`, obligatorio.
 *   - saveKeyFile(text, filename, content): guarda el archivo de clave privada.
 *     Devuelve true si la descarga no se pudo hacer y hay que mostrar el texto
 *     para copiarlo (se avisa por `setDownloadFallbackContent`).
 *   - onError(error): fallo al generar el par de claves. Por defecto `alert`.
 */
export default class KeyGenerator extends Crypto {
  constructor(shortName, index, setSteps, { reactFunctions, transport, saveKeyFile, onError } = {}) {
    super({ reactFunctions });

    this.transport = requireTransport(transport, "KeyGenerator");
    this.saveKeyFile = saveKeyFile || null;
    this.onError = onError || null;
    this.shortName = shortName;
    this.trustee = {};
    this.trusteeCrypto = {};
    this.elGamalParams = {};
    this.secretKey = "";
    this.certificateCache = {};
    this.certificate = {};
    this.trusteeStep = 0;
    this.execute = false;
    this.coefficents = [];
    this.sent = [];
    this.acks = [];
    this.ack2 = [];
    this.interval = null;
    this.helios_c = new Heliosc();
    this.index = index;
    this.setSteps = setSteps;
    this.feedback = "";

    this.derivatorPk = {};

    this.acknowledgerPk = {};

    this.checkAcksPk = {};

    // Estrategia EC. Queda a null en las elecciones MIXNET/STVNC, que siguen
    // en Zp; `this.ec !== null` es lo que decide la rama en cada paso.
    this.ec = null;
  }

  async initParams() {
    sjcl.random.startCollectors();
    try {
      const trusteeData = await fetchTrusteeCrypto(this.transport, this.shortName);
      const trustee = trusteeData.trustee;
      const trustee_crypto = trusteeData.trustee_crypto;
      this.trustee = trustee;
      this.trusteeCrypto = trustee_crypto;
      this.reactFunction("setActualStep", trustee_crypto.current_step);
      const egParamsData = await fetchEgParams(this.transport, this.shortName);
      const eg_params_json = JSON.parse(egParamsData);

      const randomnessData = await this.getRandomness();
      sjcl.random.addEntropy(randomnessData);
      // La rama se decide ANTES de construir nada: `ElGamal.Params` parsea con
      // `BigInt.fromJSONObject`, que reventaria con los puntos en hex del
      // camino EC.
      if (isEcParams(eg_params_json)) {
        this.ecParams = eg_params_json;
        this.ec = new ECKeyGen(eg_params_json, trustee_crypto.trustee_election_id);
      } else {
        let elgamal_params = ElGamal.Params.fromJSONObject(eg_params_json);
        elgamal_params.trustee_id = trustee_crypto.trustee_election_id;
        this.helios_c.trustee = this.helios_c.trustee_create(elgamal_params);
        this.elGamalParams = elgamal_params;
        const self = this;
        BigInt.setup(function () {
          elgamal_params = ElGamal.Params.fromJSONObject(eg_params_json);
          elgamal_params.trustee_id = trustee_crypto.trustee_election_id;
          self.helios_c.trustee = self.helios_c.trustee_create(elgamal_params);
        });
      }

      this.reactFunction("setEnabledButtonInit", true);
      this.setStepInit(trustee_crypto.current_step);
    } catch (error) {
      console.error("Error initializing parameters:", error);
    }
  }

  derivatorCoeff(i) {
    if (i <= this.helios_c.params.t) {
      this.coefficents[i] = this.helios_c.trustee.generate_coefficient(i);
      this.derivatorCoeff(i + 1);
    } else {
      this.derivatorPoint(0);
    }
  }

  derivatorPoint(i) {
    if (i < parseInt(this.helios_c.params.l)) {
      var id = i + 1;
      this.derivatorPk.y = new BigInt(this.helios_c.certificates[i].encryption_key);
      this.helios_c.points[i] = this.helios_c.trustee.generate_point(
        id,
        this.derivatorPk
      );
      this.derivatorPoint(i + 1);
    } else {
      const coefficients = JSON.stringify(this.coefficents);
      const points = JSON.stringify(this.helios_c.points);
      this.sendStep(
        1,
        JSON.stringify({ coefficients: coefficients, points: points })
      );
    }
  }

  derivatorStart() {
    this.derivatorPk = {
      g: this.helios_c.params.g,
      p: this.helios_c.params.p,
      q: this.helios_c.params.q,
    };
    this.derivatorCoeff(0);
  }

  acknowledgerTrustee(i) {
    if (i < parseInt(this.helios_c.params.l)) {
      var id = i + 1;
      var pk = this.acknowledgerPk;
      pk.y = new BigInt(this.helios_c.certificates[i].signature_key);
      var ack = this.helios_c.trustee.check_point(
        id,
        pk,
        this.helios_c.points[i],
        this.coefficents[i]
      );
      if (ack) {
        this.acks[i] = ack;
        this.acknowledgerTrustee(i + 1);
      } else {
        console.log("Points from trustee #" + id + " failed validation!");
      }
    } else {
      this.acknowledgements = JSON.stringify(this.acks);
      const ack = this.acknowledgements;
      this.sendStep(2, JSON.stringify({ acknowledgements: ack }));
    }
  }

  acknowledgerStart() {
    this.acknowledgerPk = {
      g: this.helios_c.params.g,
      p: this.helios_c.params.p,
      q: this.helios_c.params.q,
    };
    this.acknowledgerTrustee(0);
  }

  checkAcksTrustee(i) {
    if (i < parseInt(this.helios_c.params.l)) {
      var id = i + 1;
      const checkAcksPkAux = this.checkAcksPk;
      const self = this;
      setTimeout(function () {
        var pk = checkAcksPkAux;
        pk.y = new BigInt(self.helios_c.certificates[i].signature_key);
        if (self.helios_c.trustee.check_ack(id, pk, self.sent[i], self.ack2[i])) {
          setTimeout(function () {
            self.checkAcksTrustee(i + 1);
          }, 500);
        } else {
          console.log("Trustee #" + id + " did not acknowledge!");
        }
      }, 500);
    } else {
      console.log("SUCCESS!");
    }
  }

  checkAcksStart() {
    this.checkAcksPk = {
      g: this.helios_c.params.g,
      p: this.helios_c.params.p,
      q: this.helios_c.params.q,
    };
    this.checkAcksTrustee(0);
  }

  async getRandomness() {
    /**
     * async function to get the randomness
     * @returns {int} randomness
     */

    const resp = await this.transport.get(endpoints.randomness(this.shortName));
    if (resp.status === 200) {
      const jsonResponse = await resp.json();
      return jsonResponse.randomness;
    }
  }

  async sendStep(step, data) {
    /**
     * async function to send the step
     * @param {int} step to send
     * @param {object} data to send with info about step
     * @returns {object} data response
     */

    const resp = await this.transport.postJson(endpoints.sendStep(this.shortName, step), data);

    if (resp.status === 200) {
      this.trusteeStep = this.trusteeStep + 1;
      this.execute = false;
      this.setSteps(this.index, ": Paso 2." + (step + 1) + " completado");
      this.reactFunction('setProcessFeedback', ": Paso 2." + (step + 1) + " completado");
      this.setStepInit(this.trusteeStep);
    } else {
      this.reactFunction('setProcessFeedback', "Error al enviar la etapa " + step);
      this.setSteps(this.index, "Error al enviar la etapa " + step);
    }
  }

  async getDataStep(step) {
    /**
     * async function to get the data of the step
     * @param {int} step to get
     * @returns {object} data response
     */

    const resp = await this.transport.get(endpoints.stepData(this.shortName, step));

    const jsonResponse = await resp.json();
    return jsonResponse;
  }

  async getStep() {
    /**
     * async function to get the actual step for trustee
     * @returns {object} data response
     */
    const resp = await this.transport.get(endpoints.getStep(this.shortName));

    const jsonResponse = await resp.json();
    return jsonResponse;
  }

  initProcess() {
    this.trusteeStep = this.trusteeCrypto.current_step;
    this.reactFunction("setEnabledButtonInit", false);
    this.totalProcess();
    this.stopProcess();
    this.interval = globalThis.setInterval(() => {
      this.totalProcess();
    }, 5000);
  }

  /** Detiene el sondeo de pasos. La app lo llama al desmontar la vista. */
  stopProcess() {
    if (this.interval !== null) {
      globalThis.clearInterval(this.interval);
      this.interval = null;
    }
  }

  totalProcess() {
    this.getStep().then((data) => {
      if (this.trusteeStep === data.status) {

        if (this.trusteeStep === trusteeStep.certificates_step && !this.execute) {
          this.reactFunction('setProcessFeedback', `: Ejecutando el Paso 2.${this.trusteeStep}`);
          this.setSteps(this.index, `: Ejecutando el Paso 2.${this.trusteeStep}`);
          this.execute = true;
          this.step_1();
        } else if (this.trusteeStep === trusteeStep.coefficients_step && !this.execute) {
          this.reactFunction('setProcessFeedback', ": Ejecutando el Paso 2." + this.trusteeStep);
          this.setSteps(this.index, ": Ejecutando el Paso 2." + this.trusteeStep);
          this.execute = true;
          this.step_2();
        } else if (this.trusteeStep === trusteeStep.points_step && !this.execute) {
          this.reactFunction('setProcessFeedback', ": Ejecutando el Paso 2." + this.trusteeStep);
          this.setSteps(this.index, ": Ejecutando el Paso 2." + this.trusteeStep);
          this.execute = true;
          this.step_3();
        } else if (this.trusteeStep === trusteeStep.waiting_decryptions) {
          this.reactFunction('setProcessFeedback', ": Generación de Claves completada con éxito ✅");
          this.setSteps(this.index, ": Generación de Claves completada con éxito ✅");
          this.stopProcess();
        }
      } else {
        this.reactFunction('setProcessFeedback', ": Los otros Custodios de Clave aún no completan la etapa ⏳");
        this.setSteps(this.index, ": Los otros Custodios de Clave aún no completan la etapa ⏳");
      }
    });
  }

  step_0() {
    /**
     * Step 0: generate the secret key
     *
     */

    this.reactFunction("onKeyGenerationStart");
    // Sin par de claves no hay nada que descargar: se avisa por onError y se
    // corta aqui, en vez de entregar un archivo con la clave vacia.
    if (!this.generateKeyPair()) return;
    this.downloadSkToFile(
      "trustee_key_" +
        this.trustee.username +
        "_" +
        this.shortName +
        ".txt"
    );
    this.reactFunction("setSecretKey", this.helios_c.secret_key);
    this.setSteps(this.index, "Para continuar, debe subir el archivo recién descargado. Recuerde guardar adecuadamente el archivo en su computador y respaldarlo.");
    this.reactFunction(
      "setProcessFeedback",
      "Para continuar, debe subir el archivo recién descargado. Recuerde guardar adecuadamente el archivo en su computador y respaldarlo."
    );
  }

  /**
   * Los tres pasos del DKG sobre EC.
   *
   * Delegan en `ec-keygen.js`, que construye el payload exacto de cada
   * endpoint. Aqui solo queda pedir los datos, enviarlos y traducir un fallo a
   * un mensaje que el custodio entienda.
   */
  ecStep(step, build) {
    this.getDataStep(`step-${step}`).then((data_step) => {
      if ("error" in data_step) {
        this.execute = false;
        this.reactFunction("setProcessFeedback", data_step["error"]);
        return;
      }
      try {
        this.ec.loadSeed(this.helios_c.secret_key);
        this.sendStep(step, JSON.stringify(build(data_step)));
      } catch (error) {
        this.execute = false;
        this.reactFunction("setProcessFeedback", error.message);
      }
    });
  }

  ecStep1() {
    this.ecStep(1, (data_step) =>
      this.ec.buildStep1(JSON.parse(data_step.certificates))
    );
  }

  ecStep2() {
    this.ecStep(2, (data_step) =>
      this.ec.buildStep2(
        JSON.parse(data_step.certificates),
        JSON.parse(data_step.coefficients),
        JSON.parse(data_step.points)
      )
    );
  }

  ecStep3() {
    this.ecStep(3, (data_step) => {
      const { verification_key } = this.ec.buildStep3(
        JSON.parse(data_step.certificates),
        JSON.parse(data_step.points),
        JSON.parse(data_step.points_sent),
        JSON.parse(data_step.acks)
      );
      return { verification_key };
    });
  }

  step_1() {
    /**
     * Step 1: generate the certificate
     */
    if (this.ec !== null) return this.ecStep1();

    fetchEgParams(this.transport, this.shortName).then((params) => {
      this.getDataStep("step-1").then((data_step) => {
        if ("error" in data_step) {
          this.execute = false;
          this.reactFunction('setProcessFeedback', data_step["error"]);
          return;
        }

        this.getRandomness().then((data_randomnes) => {
          const randomness = data_randomnes;
          sjcl.random.addEntropy(randomness);
          const trusteeCryptoAux = this.trusteeCrypto;
          const self = this;
          BigInt.setup(function () {
            self.helios_c.params = ElGamal.Params.fromJSONObject(JSON.parse(params));
            self.helios_c.params.trustee_id = trusteeCryptoAux.trustee_election_id;
            self.helios_c.certificates = JSON.parse(data_step.certificates);
          });

          this.helios_c.ui_validator_start();
          const loadKey = this.helios_c.ui_load_secret_key(this.helios_c.secret_key);
          this.helios_c.trustee = loadKey.trustee;
          this.helios_c.secret_key = loadKey.key;
          this.derivatorStart();
        });
      });
    });
  }

  step_2() {
    /**
     * Step 2: generate the coefficients
     */
    if (this.ec !== null) return this.ecStep2();

    fetchEgParams(this.transport, this.shortName).then((params) => {
      this.getDataStep("step-2").then((data_step) => {
        if ("error" in data_step) {
          this.execute = false;
          this.reactFunction('setProcessFeedback', data_step["error"]);
          return;
        }
        // get some more server-side randomness for keygen
        this.getRandomness().then((data_randomnes) => {
          const randomness = data_randomnes;
          sjcl.random.addEntropy(randomness);
          let trusteeCryptoAux = this.trusteeCrypto;
          let coefficentsAux = this.coefficents;
          const self = this;
          BigInt.setup(function () {
            self.helios_c.params = ElGamal.Params.fromJSONObject(JSON.parse(params));
            self.helios_c.params.trustee_id = trusteeCryptoAux.trustee_election_id;
            self.helios_c.certificates = JSON.parse(data_step.certificates);
            coefficentsAux = JSON.parse(data_step.coefficients);
            self.helios_c.points = JSON.parse(data_step.points);
          });
          this.coefficents = coefficentsAux;
          this.helios_c.ui_validator_start();
          const loadKey = this.helios_c.ui_load_secret_key(this.helios_c.secret_key);
          this.helios_c.trustee = loadKey.trustee;
          this.helios_c.secret_key = loadKey.key;
          this.acknowledgerStart();
        });
      });
    });
  }

  step_3() {
    /**
     * Step 3: generate the points
     */
    if (this.ec !== null) return this.ecStep3();

    fetchEgParams(this.transport, this.shortName).then((params) => {
      this.getDataStep("step-3").then((data_step) => {
        if ("error" in data_step) {
          this.execute = false;
          this.reactFunction('setProcessFeedback', data_step["error"]);
          return;
        }
        // get some more server-side randomness for keygen
        this.getRandomness().then((data_randomnes) => {
          const randomness = data_randomnes;
          sjcl.random.addEntropy(randomness);
          let coefficentsAux = this.coefficents;
          let sentAux = this.sent;
          let ack2Aux = this.ack2;
          let trusteeCryptoAux = this.trusteeCrypto;
          const self = this;
          BigInt.setup(function () {
            self.helios_c.params = ElGamal.Params.fromJSONObject(JSON.parse(params));
            self.helios_c.params.trustee_id = trusteeCryptoAux.trustee_election_id;
            self.helios_c.certificates = JSON.parse(data_step.certificates);
            coefficentsAux = JSON.parse(data_step.coefficents);
            self.helios_c.points = JSON.parse(data_step.points);
            sentAux = JSON.parse(data_step.points_sent);
            ack2Aux = JSON.parse(data_step.acks);
          });
          this.coefficents = coefficentsAux;
          this.sent = sentAux;
          this.ack2 = ack2Aux;
          this.helios_c.ui_validator_start();

          const loadKey = this.helios_c.ui_load_secret_key(this.helios_c.secret_key);

          this.helios_c.trustee = loadKey.trustee;
          this.helios_c.secret_key = loadKey.key;
          this.checkAcksStart();

          this.helios_c.ui_share_start(this);
        });
      });
    });
  }

  getSecretKey() {
    return this.helios_c.secret_key;
  }

  generateKeyPair() {
    try {
      if (this.ec !== null) {
        // La semilla es lo unico que el custodio guarda: todo su estado se
        // re-deriva de ella, tambien al desencriptar meses despues.
        this.helios_c.secret_key = this.ec.generateSeed();
        this.certificate = this.ec.certificate();
        this.certificateCache = this.certificate;
        return true;
      }
      this.helios_c.trustee = this.helios_c.trustee_create(this.elGamalParams);
      this.setupPublicKeyAndProf();
      return true;
    } catch (e) {
      if (this.onError) this.onError(e);
      else if (typeof globalThis.alert === "function") globalThis.alert(e);
      else console.error(e);
      return false;
    }
  }

  setupPublicKeyAndProf() {
    this.certificate = this.helios_c.trustee.generate_certificate();
    this.certificateCache = this.certificate;
    this.helios_c.secret_key = this.helios_c.trustee.get_secret_key();
    //this.storage.setItem('key', SECRET_KEY);
  }

  downloadSkToFile(filename) {
    const fileContent = {
      trustee: this.trustee.name,
      private_key: this.helios_c.secret_key,
    };
    const fileText = JSON.stringify(fileContent);
    // Sin saveKeyFile la app no tiene como descargar: se le entrega el texto
    // por el mismo camino que cuando la descarga falla.
    const needsFallback = this.saveKeyFile
      ? this.saveKeyFile(fileText, filename, fileContent)
      : true;
    if (needsFallback) {
      this.reactFunction("setDownloadFallbackContent", fileText);
    }
  }

  async sendPublicKey() {
    const resp = await this.transport.postJson(endpoints.uploadPk(this.shortName), {
      public_key_json: JSON.stringify(this.certificateCache),
    });

    if (resp.status === 200) {
      this.trusteeStep = trusteeStep.certificates_step;
      this.trusteeCrypto.current_step = trusteeStep.certificates_step;
      this.reactFunction("setActualStep", 1);
      this.reactFunction("setActualPhase", 2);
      this.execute = false;
      this.setStepInit(this.trusteeStep);
    }
  }

  setStepInit(step) {
    this.reactFunction("setActualStep", step);
    if (step === trusteeStep.waiting_decryptions) {
      this.reactFunction("setActualPhase", 3);
      this.reactFunction("setEnabledButtonInit", false);
      this.setSteps(this.index, ": Esperando finalizar la sincronización...");
      this.reactFunction("setProcessFeedback", ": Esperando finalizar la sincronización...");
    } else if (step < 4) {
      if (step === 0) {
        this.reactFunction("setProcessFeedback", "Proceso de generación de claves aun no iniciado");
      }
      if (step !== 0 && step !== 1) {
        this.reactFunction("setActualPhase", 2);
        this.reactFunction(
          "setProcessFeedback",
          "Esperando que se complete el proceso"
        );
        //setTextButtonInit("Continuar proceso");
      } else {
        // En secret_key_step el backend todavia no tiene certificado: lo guarda
        // al subir la clave publica, y ese mismo paso avanza a certificates_step.
        // Una clave descargada antes sin subir su clave publica no sirve, asi
        // que siempre se ofrece generar una. Pedir el archivo aqui dejaba al
        // custodio sin salida: checkSk no tiene certificado contra el cual
        // validarlo y responde "Archivo incorrecto".
        this.reactFunction("setActualPhase", 1);
        this.reactFunction(
          "setProcessFeedback",
          "Clave Privada aún no generada"
        );
      }
    }
  }

  prepareUpload() {
    var pk = {
      g: this.helios_c.params.g.toString(),
      p: this.helios_c.params.p.toString(),
      q: this.helios_c.params.q.toString(),
      y: this.helios_c.params.g.modPow(this.helios_c.sum, this.helios_c.params.p).toString(),
    };
    const verification_key = JSON.stringify(pk);
    this.sendStep(
      3,
      JSON.stringify({
        verification_key: verification_key,
      })
    );
  }

  downloadKey() {
    this.downloadSkToFile(
      "trustee_key_" +
        this.trustee.username +
        "_" +
        this.shortName +
        ".txt"
    );
  }

  async checkSk(key) {
    if (this.helios_c.secret_key !== undefined && this.helios_c.secret_key !== "") {
      if (key !== this.helios_c.secret_key) {
        this.reactFunction('setProcessFeedback', "Archivo incorrecto, inténtelo nuevamente");
        return;
      }
      if (this.trusteeCrypto.current_step === trusteeStep.secret_key_step) this.sendPublicKey();
      this.initProcess();
      return;
    }

    let certificate;
    try {
      certificate = await fetchCheckSk(this.transport, this.shortName);
    } catch (error) {
      this.reactFunction('setProcessFeedback', "Error al verificar la clave, inténtelo nuevamente");
      return;
    }

    if (!this.keyMatchesCertificate(key, certificate)) {
      this.reactFunction('setProcessFeedback', "Archivo incorrecto, inténtelo nuevamente");
      return;
    }

    this.helios_c.secret_key = key;
    if (this.trusteeCrypto.current_step === trusteeStep.secret_key_step) this.sendPublicKey();
    this.initProcess();
  }

  /**
   * ¿La clave del archivo corresponde al certificado que el custodio subio?
   *
   * Es lo que se usa al recargar la pagina, cuando la clave ya no esta en
   * memoria. En EC la clave es la semilla de `ECKeyGen`; pasarla por el camino
   * Z_p (`trustee_create` con `elGamalParams` vacio) la rechazaba siempre.
   */
  keyMatchesCertificate(key, certificate) {
    if (!certificate || !certificate.signature_key) return false;
    if (this.ec !== null) {
      try {
        this.ec.loadSeed(key);
        return this.ec.matchesCertificate(certificate);
      } catch {
        return false;
      }
    }
    const candidate = this.helios_c.trustee_create(this.elGamalParams, key);
    if (!candidate.check_certificate(certificate)) return false;
    this.helios_c.trustee = candidate;
    return true;
  }
}
