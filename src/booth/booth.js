import { HELIOS, UTILS } from "../zp/helios.js";
import _ from "lodash";
import { BigInt, setBigInt, USE_SJCL } from "../zp/bigint.js";
import { b64_sha256 } from "../zp/sha2.js";
import EncryptedAnswerFactory from "../zp/encypted-answers.js";
import EncryptedVote from "../zp/encrypted-vote.js";
import { ECEncryptedVote } from "../ec/ec-encrypted-vote.js";
import { BigIntDummy } from "../zp/bigintDummy.js";
import { sjcl } from "../zp/sjcl.js";

const LEAVE_MESSAGE =
  "If you leave this page with an in-progress ballot, your ballot will be lost.";

/**
 * Cabina de votacion: cifra cada respuesta en un Web Worker y arma la papeleta,
 * en Z_p o en EC segun la llave publica de la eleccion.
 *
 * La app crea una sola instancia y le pasa `workerFactory`, que devuelve un
 * Worker con `@clcert/psifos-crypto/workers/booth`. Con Vite:
 *   import BoothWorker from "@clcert/psifos-crypto/workers/booth?worker";
 *   const booth = new Booth({ workerFactory: () => new BoothWorker() });
 *
 * La cabina no toca el DOM: el titulo de la pagina y el aviso al salir
 * (`onBeforeUnload`) los pone la app.
 */
export class Booth {
  constructor({ workerFactory } = {}) {
    if (typeof workerFactory !== "function") {
      throw new Error("Booth: falta la opcion workerFactory");
    }
    this.workerFactory = workerFactory;
    this.started_p = false;
    this.templates_setup_p = true;
    this.election = {};
    this.encrypted_answers = [];
    this.encrypted_open_answers = [];
  }

  setup_ballot(election) {
    this.ballot = {};

    // dirty markers for encryption (mostly for async)
    this.dirty = [];

    // each question starts out with an empty array answer
    // and a dirty bit to make sure we encrypt
    this.ballot.answers = [];
    this.election.questions.forEach(
      function (x, i) {
        this.ballot.answers[i] = [];
        this.dirty[i] = true;
      }.bind(this)
    );
  }

  // all ciphertexts to null
  reset_ciphertexts() {
    _(this.encrypted_answers).each(function (enc_answer, ea_num) {
      this.launch_async_encryption_answer(ea_num);
    });
  }

  log(msg) {
    if (typeof console != "undefined") console.log(msg);
  }

  setup_workers(election_raw_json) {
    // async?
    if (!this.synchronous) {
      // prepare spots for encrypted answers
      // and one worker per question
      this.encrypted_answers = [];
      this.answer_timestamps = [];
      this.worker = this.workerFactory();
      this.worker.postMessage({
        type: "setup",
        election: election_raw_json,
      });

      this.worker.onmessage = function (event) {
        // logging
        if (event.data.type === "log") return this.log(event.data.msg);

        // result of encryption
        if (event.data.type === "result") {
          // this check ensures that race conditions
          // don't screw up votes.
          if (event.data.id === this.answer_timestamps[event.data.q_num]) {
            // En EC el worker ya devuelve el JSON canonico del contrato, asi
            // que se guarda tal cual. El round-trip por `fromJSONObject` del
            // camino Zp reserializa la respuesta, y es donde lo que se firmo
            // puede dejar de coincidir con lo que se acaba enviando.
            this.encrypted_answers[event.data.q_num] =
              event.data.crypto_system === "EC"
                ? event.data.encrypted_answer
                : EncryptedAnswerFactory.fromJSONObject(event.data, this.election);
            // this.log("got encrypted answer " + event.data.q_num);
          } else {
            // this.log("no way jose");
          }
        }
      }.bind(this);

      this.election.questions.forEach((question, q_num) => {
        this.encrypted_answers[q_num] = null;
      });
    }
  }

  setup_election(raw_json, election_metadata) {
    // IMPORTANT: we use the raw JSON for safer hash computation
    // so that we are using the JSON serialization of the SERVER
    // to compute the hash, not the JSON serialization in JavaScript.
    // the main reason for this is unicode representation: the Python approach
    // appears to be safer.
    // El criptosistema se lee del JSON CRUDO: `HELIOS.Election` parsea la
    // llave publica con `BigInt.fromJSONObject`, que con un punto EC en hex no
    // lanza pero deja una llave sin sentido. Lo que vale es el original.
    try {
      const parsed = JSON.parse(raw_json);
      this.ec_mode = Boolean(
        parsed && parsed.public_key && parsed.public_key.crypto_system === "EC"
      );
      this.ec_public_key_json = this.ec_mode ? parsed.public_key : null;
    } catch (e) {
      this.ec_mode = false;
    }

    this.election = HELIOS.Election.fromJSONString(raw_json);

    // FIXME: we shouldn't need to set both, but right now we are doing so
    // because different code uses each one. Bah. Need fixing.
    this.election.hash = b64_sha256(raw_json);
    this.election.election_hash = this.election.hash;

    // async?
    this.setup_workers(raw_json);

    // escape election fields
    // let escaped_array = ["description", "name"]
    // escaped_array.forEach(function (i, field) {
    //   this.election[field] = this.escape_html(this.election[field]);
    // });

    // TODO: escape question and answers

    // whether the election wants candidate order randomization or not
    // we set up an ordering array so that the rest of the code is
    // less error-prone.
    this.election.question_answer_orderings = [];
    this.election.questions.forEach(
      function (question, i) {
        var ordering = new Array(question.formal_options.length);

        // initialize array so it is the identity permutation
        ordering.forEach(function (answer, j) {
          ordering[j] = j;
        });

        // if we want reordering, then we shuffle the array
        if (election_metadata && election_metadata.randomize_answer_order) {
          this.shuffleArray(ordering);
        }

        this.election.question_answer_orderings[i] = ordering;
      }.bind(this)
    );
    this.setup_ballot();
  }

  launch_async_encryption_answer = function (question_num) {
    this.answer_timestamps[question_num] = new Date().getTime();
    this.encrypted_answers[question_num] = null;
    this.encrypted_open_answers[question_num] = null;
    this.dirty[question_num] = false;
    this.worker.postMessage({
      type: "encrypt",
      q_num: question_num,
      q_type: this.election.questions[question_num].type,
      answer: this.ballot.answers[question_num],
      open_answer: this.ballot.open_answers[question_num],
      id: this.answer_timestamps[question_num],
    });
  };

  // check if the current question is ok
  validate_question = function (question_num) {
    // if we need to launch the worker, let's do it
    if (!this.synchronous) {
      // we need a unique ID for this to ensure that old results
      // don't mess things up. Using timestamp.
      // check if dirty
      if (this.dirty[question_num]) {
        this.launch_async_encryption_answer(question_num);
      }
    }
    return true;
  };

  // http://stackoverflow.com/questions/2450954/how-to-randomize-shuffle-a-javascript-array
  shuffleArray(array) {
    var currentIndex = array.length,
      temporaryValue,
      randomIndex;

    // While there remain elements to shuffle...
    while (0 !== currentIndex) {
      // Pick a remaining element...
      randomIndex = Math.floor(Math.random() * currentIndex);
      currentIndex -= 1;

      // And swap it with the current element.
      temporaryValue = array[currentIndex];
      array[currentIndex] = array[randomIndex];
      array[randomIndex] = temporaryValue;
    }

    return array;
  }

  show_encryption_message_before = function (func_to_execute) {
    func_to_execute();
  };

  so_lets_go = function () {
    this.hide_progress();

    //this.setup_templates();

    // election URL
    //var election_url = $.query.get("election_url");
    let election_url = null;
    this.load_and_setup_election(election_url);
  };

  ready_p = false;

  /**
   * Ensambla la papeleta a partir de las respuestas ya cifradas.
   *
   * Existe para que el booth y la UI no dupliquen la decision: en EC las
   * respuestas ya son el JSON canonico del contrato y solo hay que envolverlas;
   * en Zp hay que reconstruir los objetos.
   */
  build_encrypted_ballot() {
    this.encrypted_ballot = this.ec_mode
      ? new ECEncryptedVote(this.election.short_name, this.encrypted_answers)
      : EncryptedVote.fromEncryptedAnswers(this.election, this.encrypted_answers);
    this._after_ballot_encryption();
    return this.encrypted_ballot;
  }

  _after_ballot_encryption() {
    // if already serialized, use that, otherwise serialize
    this.encrypted_vote_json =
      this.encrypted_ballot_serialized ||
      JSON.stringify(this.encrypted_ballot.toJSONObject());

    var do_hash = function () {
      this.encrypted_ballot_hash = b64_sha256(this.encrypted_vote_json); // this.encrypted_ballot.get_hash();
      //window.setTimeout(show_cast, 0);
    }.bind(this);
    globalThis.setTimeout(do_hash, 0);
  }
  percentageDone = 0;
  total_cycles_waited = 0;

  // wait for all workers to be done
  wait_for_ciphertexts = function () {
    this.total_cycles_waited += 1;
    var answers_done = _.reject(this.encrypted_answers, _.isNull);
    var percentage_done = Math.round(
      (100 * answers_done.length) / this.encrypted_answers.length
    );
    if (percentage_done < 100) {
      setTimeout(this.wait_for_ciphertexts, 500);
      return;
    }
    this.build_encrypted_ballot();
  }.bind(this);

  seal_ballot_raw = function () {
    if (this.synchronous) {
      this.progress = new UTILS.PROGRESS();
      var progress_interval = setInterval(this.check_encryption_status, 500);
      this.encrypted_ballot = EncryptedVote(
        this.election,
        this.ballot.answers,
        this.progress
      );
      clearInterval(progress_interval);
      this._after_ballot_encryption();
    } else {
      this.total_cycles_waited = 0;
      this.wait_for_ciphertexts();
    }
  }.bind(this);

  seal_ballot = function () {
    // Antes, sin Web Workers se pedia el cifrado al servidor (`$.post` a
    // /encrypt-ballot). Ese endpoint no existe en psifos-backend-op: el voto se
    // cifra siempre en el navegador.
    if (!BigInt.in_browser) {
      throw new Error("Este navegador no puede cifrar el voto (faltan Web Workers)");
    }
    this.show_encryption_message_before(this.seal_ballot_raw, true);
  };

  cast_ballot = function () {
    // show progress spinner

    // at this point, we delete the plaintexts by resetting the ballot
    this.setup_ballot(this.election);

    // clear the plaintext from the encrypted
    if (this.encrypted_ballot) this.encrypted_ballot.clearPlaintexts();

    this.encrypted_ballot_serialized = null;
    this.encrypted_ballot_with_plaintexts_serialized = null;

    // remove audit trail
    this.audit_trail = null;

    // we're ready to leave the site
    this.started_p = false;
  };

  /**
   * Prepara la cabina para una eleccion. Es lo que hacian igual los envoltorios
   * BoothPsifos del frontend y del council.
   *
   * @param {string} electionData JSON crudo de la eleccion, tal como lo entrega el backend
   * @param {object} [electionMetadata]
   */
  init(electionData, electionMetadata) {
    if (USE_SJCL) {
      sjcl.random.startCollectors();
    }

    // we're asynchronous if we have SJCL and Worker
    this.synchronous = !(USE_SJCL && typeof globalThis.Worker !== "undefined");

    // we do in the browser only if it's asynchronous
    BigInt.in_browser = !this.synchronous;

    // set up dummy bigint for fast parsing and serialization
    if (!BigInt.in_browser) setBigInt(BigIntDummy);

    this.election_metadata = electionMetadata;
    this.setup_election(electionData, electionMetadata);
  }

  /** Para `window.onbeforeunload`: avisa si hay una papeleta a medio llenar. */
  onBeforeUnload(evt) {
    if (!this.started_p) return undefined;
    if (evt) {
      evt.returnValue = LEAVE_MESSAGE;
    }
    return LEAVE_MESSAGE;
  }
}
