import Crypto from "./Crypto.js";
import { endpoints, fetchEgParams, requireTransport } from "./transport.js";
import { splitTallyForWorkers } from "./split-tally.js";

/**
 * Desencriptacion parcial del custodio, homomorfica o mixnet, repartida en Web
 * Workers.
 *
 * Opciones, ademas de `reactFunctions`:
 *   - transport: de `createTransport`, obligatorio.
 *   - workerFactory(): devuelve un Worker que corre
 *     `@clcert/psifos-crypto/workers/decrypt`. Con Vite:
 *       import DecryptWorker from "@clcert/psifos-crypto/workers/decrypt?worker";
 *       { workerFactory: () => new DecryptWorker() }
 *   - afterSend(): se espera despues de que el backend acepta la desencriptacion
 *     y antes de darla por completada (el council libera ahi los resultados).
 *     Si falla, se registra y el flujo sigue: la desencriptacion ya quedo enviada.
 */
export default class DecryptAndProve extends Crypto {
  constructor(
    shortName,
    index,
    setFeedbacks,
    setProgress,
    { reactFunctions, transport, workerFactory, afterSend } = {}
  ) {
    super({ reactFunctions });

    this.transport = requireTransport(transport, "DecryptAndProve");
    if (typeof workerFactory !== "function") {
      throw new Error("DecryptAndProve: falta la opcion workerFactory");
    }
    this.workerFactory = workerFactory;
    this.afterSend = typeof afterSend === "function" ? afterSend : null;
    this.activeWorkers = [];

    this.shortName = shortName;
    this.setFeedbacks = typeof setFeedbacks === "function" ? setFeedbacks : () => {};
    // Optional progress callback: setProgress(index, {phase, percentage, sent, total, verified})
    // Used by the trustee panel to render an inline progress bar (no modal).
    this.setProgress = typeof setProgress === "function" ? setProgress : null;
    this.index = index;

    this.params = null;
    this.certificates = null;
    this.points = null;
    this.election = null;
    this.trustee = null;
    this.trusteeCrypto = null;
    this.descriptions = {};
    this.workers = {};
    this.resultWorkers = {};
    this.workersQuestions = {};
    this.finalTally = [];
    const cores = globalThis.navigator && globalThis.navigator.hardwareConcurrency;
    this.totalWorkers = cores ? Math.max(cores, 4) : 1;
    this.questionsComplete = {};
    this.totalTally = {};
    this.lengthTally = null;

    // MIXNET chunked-upload flow: each (group, question) result is POSTed as soon
    // as it is ready, then a finalize + status-polling step replaces the single
    // monolithic POST. Homomorphic elections keep using sendDecrypt().
    this.isMixnet = false;
    this.chunkSends = []; // promises of in-flight per-chunk uploads
    this.chunksSent = 0; // chunks successfully uploaded so far
    this.expectedChunks = 0; // total chunks this trustee will upload
    // Bound how many chunk uploads run at once. Chunks are produced ~simultaneously
    // as workers finish; sending them all at once would spike server RAM (each body
    // is buffered) and the DB pool — especially on the -w 2 AWS backend. A small
    // pool keeps almost all the parallel speed while capping the in-flight bodies.
    this.MAX_CONCURRENT_CHUNKS = 2;
    // Max votes per chunk — caps the SIZE of each upload regardless of CPU cores or
    // election size. Each vote carries num_answers ciphertexts + ZK proofs, so a
    // small number keeps every request small (CloudFlare timed out around 400 votes
    // in one payload). The workers still split the heavy DECRYPTION work by cores;
    // this only bounds what each network request carries.
    this.VOTES_PER_CHUNK = 50;
    this._chunkQueue = []; // pending {group,q_num,with_votes,payload,range}
    this._inFlight = 0; // chunks currently uploading
    // Decryption progress (the slow client-side part): votes decrypted across all
    // workers vs total, used to drive the bar from the very start.
    this.votesDecrypted = 0;
    this.totalVotesToDecrypt = 0;
    this._workerDecCounts = {}; // per-worker last reported decrypted count
    this.MAX_CHUNK_RETRIES = 5;
    this.POLL_INTERVAL_MS = 3000;
    this.POLL_TIMEOUT_MS = 30 * 60 * 1000; // 30 min ceiling for verification

    // Progress is split across three phases so the bar moves continuously:
    //   decrypting 0-40%  |  sending 40-70%  |  verifying 70-100%
    this.PHASE_DECRYPT_MAX = 40;
    this.PHASE_SEND_MAX = 70;

    // Set as soon as ANY worker reports an error, so the other (still-running)
    // workers' late results are ignored instead of being queued/sent uselessly.
    this._aborted = false;
  }

  // Emit progress to the optional panel callback.
  // phase: "decrypting" | "sending" | "verifying" | "done" | "failed".
  reportProgress(phase, percentage, extra = {}) {
    if (!this.setProgress) return;
    this.setProgress(this.index, {
      phase,
      percentage: Math.max(0, Math.min(100, Math.round(percentage))),
      ...extra,
    });
  }

  reportDecryptProgress() {
    const total = this.totalVotesToDecrypt || 1;
    const frac = Math.min(1, this.votesDecrypted / total);
    this.reportProgress("decrypting", frac * this.PHASE_DECRYPT_MAX, {
      decrypted: this.votesDecrypted,
      total: this.totalVotesToDecrypt,
    });
  }

  /** Espera `afterSend` sin dejar que su fallo frene el flujo. */
  async runAfterSend() {
    if (!this.afterSend) return;
    try {
      await this.afterSend();
    } catch (error) {
      console.error(error);
    }
  }

  async getDecrypt() {
    const response = await this.transport.get(endpoints.decryptAndProve(this.shortName), {
      headers: { "Content-Type": "application/json" },
    });
    const jsonResponse = await response.json();
    return jsonResponse;
  }

  async sendDecrypt(descriptions) {
    this.reactFunction("setFeedbackMessage", ": Enviando información...");
    this.setFeedbacks(this.index, ": Enviando información...");
    let response;
    try {
      response = await this.transport.postJson(
        endpoints.decryptAndProve(this.shortName),
        descriptions
      );
    } catch (error) {
      console.error(error);
      this.reactFunction(
        "setFeedbackMessage",
        ": Error de conexión al enviar información, intente nuevamente"
      );
      this.setFeedbacks(
        this.index,
        ": Error de conexión al enviar información, intente nuevamente"
      );
      this.reactFunction("setActualStep", 0);
      return;
    }
    if (response.status === 200) {
      await this.runAfterSend();
      this.reactFunction(
        "setFeedbackMessage",
        "Desencriptación Parcial Completada ✓"
      );
      this.setFeedbacks(this.index, ": Desencriptación Parcial Completada ✓");
      this.reactFunction("setActualStep", 2);
      const jsonResponse = await response.json();
      return jsonResponse;
    } else {
      this.reactFunction(
        "setFeedbackMessage",
        ": Error al enviar información, intente nuevamente"
      );
      this.setFeedbacks(
        this.index,
        ": Error al enviar información, intente nuevamente"
      );
      this.reactFunction("setActualStep", 0);
    }
  }

  /** Termina los workers de un intento anterior para que no sigan gastando CPU. */
  terminateWorkers() {
    this.activeWorkers.forEach((worker) => {
      try {
        worker.terminate();
      } catch {
        /* ya terminado */
      }
    });
    this.activeWorkers = [];
  }

  createWorker(bash, sk, q_num, worker_num, group, with_votes, voteOffset, totalChunks) {
    const worker = this.workerFactory();
    this.activeWorkers.push(worker);
    worker.postMessage({
      params: this.params,
      trustee: this.trustee,
      trustee_crypto: this.trusteeCrypto,
      election: this.election,
      secretKey: sk,
      certificates: this.certificates,
      points: this.points,
      tally: bash,
    });

    const self = this;

    const checkAndSendAux = this.check_and_send.bind(this);
    const reactFunction = this.reactFunction.bind(this);

    worker.onerror = function (e) {
      console.error("Error en worker de desencriptación:", e.message);
      self._aborted = true;
      self.reportProgress("failed", 0, { failed: 1 });
      self.setFeedbacks(self.index, ": Error en worker: " + e.message);
      reactFunction("setFeedbackMessage", "Error al procesar la clave privada");
      reactFunction("setActualStep", 0);
    };

    worker.onmessage = function (event) {
      if (event.data.type === "log") return console.log(event.data.msg);
      if (self._aborted) return; // another worker already failed; ignore stragglers

      // Decryption progress heartbeat from the worker (its slice's done/total).
      if (event.data.type === "decrypt_progress") {
        const key = `${group}|${q_num}|${worker_num}`;
        const prev = self._workerDecCounts[key] || 0;
        const delta = event.data.done - prev;
        if (delta > 0) {
          self._workerDecCounts[key] = event.data.done;
          self.votesDecrypted += delta;
          self.reportDecryptProgress();
          self.setFeedbacks(
            self.index,
            `: Desencriptando ${self.votesDecrypted}/${self.totalVotesToDecrypt}...`
          );
        }
        return;
      }

      if (event.data.type === "error") {
        console.error("Error de desencriptación:", event.data.message);
        self._aborted = true;
        const isInvalidKey = event.data.message === "Clave incorrecta";
        // Invalid key needs a NEW file upload (retrying the same key would just
        // fail again); other errors (e.g. a transient decrypt bug) can offer a
        // plain retry. The panel renders each phase differently.
        self.reportProgress(isInvalidKey ? "invalid_key" : "failed", 0, {
          failed: 1,
          message: event.data.message,
        });
        reactFunction("setFeedbackMessage", event.data.message);
        self.setFeedbacks(self.index, ": " + event.data.message);
        reactFunction("setActualStep", 0);
        return;
      }
      if (event.data.type === "result") {
        const tally_factors_and_proof = event.data.tally_factors_and_proof;

        // MIXNET: this worker decrypted a range of votes; split that range into
        // upload chunks of at most VOTES_PER_CHUNK votes so each request stays
        // small (independent of CPU cores / election size). Each sub-chunk keeps
        // its absolute vote_offset so the backend reassembles by range. The queue
        // then uploads at most MAX_CONCURRENT_CHUNKS at a time.
        if (self.isMixnetTally(tally_factors_and_proof.tally_type)) {
          self.isMixnet = true;
          const factors = tally_factors_and_proof.decryption_factors || [];
          const proofs = tally_factors_and_proof.decryption_proofs || [];
          const tallyType = tally_factors_and_proof.tally_type;
          for (let start = 0; start < factors.length; start += self.VOTES_PER_CHUNK) {
            const end = Math.min(start + self.VOTES_PER_CHUNK, factors.length);
            const subPayload = {
              decryption_factors: factors.slice(start, end),
              decryption_proofs: proofs.slice(start, end),
              tally_type: tallyType,
            };
            self.enqueueChunk(group, q_num, with_votes, subPayload, {
              voteOffset: voteOffset + start, // absolute offset within the question
            });
          }
        }

        // Store the worker result (still needed for the homomorphic concat path).
        self.resultWorkers[group][q_num][worker_num] = tally_factors_and_proof;
        self.workers[group][q_num] = self.workers[group][q_num] + 1;

        // When all workers of this question are done, finalize the question.
        if (
          self.workers[group][q_num] === self.workersQuestions[group][q_num]
        ) {
          if (!self.isMixnetTally(tally_factors_and_proof.tally_type)) {
            // HOMOMORPHIC: concatenate worker results into one factor_proofs (legacy).
            let factor_proofs = {
              decryption_factors: [],
              decryption_proofs: [],
              tally_type: "",
            };
            self.resultWorkers[group][q_num].forEach((result) => {
              factor_proofs.decryption_factors =
                factor_proofs.decryption_factors.concat(result.decryption_factors);
              factor_proofs.decryption_proofs =
                factor_proofs.decryption_proofs.concat(result.decryption_proofs);
              factor_proofs.tally_type = result.tally_type;
            });
            self.descriptions[group][q_num] = factor_proofs;
          }
          self.questionsComplete[group] = self.questionsComplete[group] + 1;
        }
        // En caso de que terminamos todas las preguntas
        if (self.questionsComplete[group] === self.totalTally[group]) {
          self.finalTally.push({
            group: group,
            with_votes: with_votes,
            decryptions: self.descriptions[group],
          });
          checkAndSendAux();
        }
      }
    };
  }

  check_and_send() {
    if (this.lengthTally === this.finalTally.length) {
      if (this.isMixnet) {
        // Chunks were already uploaded incrementally; finalize + poll.
        this.finalizeMixnet();
      } else {
        this.sendDecrypt(this.finalTally);
      }
    }
  }

  isMixnetTally(tallyType) {
    return tallyType === "mixnet" || tallyType === "stvnc";
  }

  async sendChunkWithRetry(group, q_num, with_votes, factor_proofs, range = {}) {
    const url = endpoints.mixnetChunk(this.shortName);
    const voteCount = (factor_proofs.decryption_factors || []).length;
    const body = JSON.stringify({
      group: group,
      with_votes: with_votes,
      question_index: q_num + 1, // backend combine reads q_num + 1
      vote_offset: range.voteOffset || 0,
      vote_count: voteCount,
      total_chunks: range.totalChunks,
      is_last: !!range.isLast,
      decryptions: factor_proofs,
    });

    let lastError = null;
    for (let attempt = 0; attempt < this.MAX_CHUNK_RETRIES; attempt++) {
      try {
        const response = await this.transport.postJson(url, body);
        if (response.status === 200) {
          this.chunksSent += 1;
          const total = this.expectedChunks || this.chunksSent;
          // Sending occupies 40%-70% of the bar (decrypting was 0%-40%,
          // verifying is 70%-100%) so the bar advances continuously.
          const pct =
            this.PHASE_DECRYPT_MAX +
            (this.chunksSent / total) * (this.PHASE_SEND_MAX - this.PHASE_DECRYPT_MAX);
          this.reportProgress("sending", pct, {
            sent: this.chunksSent,
            total: total,
          });
          this.setFeedbacks(
            this.index,
            `: Enviando ${this.chunksSent}/${total}...`
          );
          return true;
        }
        lastError = `HTTP ${response.status}`;
      } catch (err) {
        lastError = err;
      }
      // Exponential backoff: 0.5s, 1s, 2s, 4s, ...
      await new Promise((r) => setTimeout(r, 500 * Math.pow(2, attempt)));
    }
    console.error(
      `Falló el envío del chunk (group=${group}, q=${q_num + 1}):`,
      lastError
    );
    throw new Error(`chunk_upload_failed:${group}:${q_num + 1}`);
  }

  // Queue a chunk for upload with bounded concurrency. Returns a promise (tracked
  // in chunkSends) that settles when this chunk actually finishes, so finalize can
  // await all of them.
  enqueueChunk(group, q_num, with_votes, payload, range) {
    let resolveDone, rejectDone;
    const done = new Promise((res, rej) => {
      resolveDone = res;
      rejectDone = rej;
    });
    // finalizeMixnet lo revisa con Promise.allSettled cuando terminan todos los
    // workers; hasta entonces un rechazo quedaria como "no manejado".
    done.catch(() => {});
    this.chunkSends.push(done);
    this._chunkQueue.push({ group, q_num, with_votes, payload, range, resolveDone, rejectDone });
    this._pumpChunkQueue();
  }

  _pumpChunkQueue() {
    while (this._inFlight < this.MAX_CONCURRENT_CHUNKS && this._chunkQueue.length > 0) {
      const task = this._chunkQueue.shift();
      this._inFlight += 1;
      this.sendChunkWithRetry(task.group, task.q_num, task.with_votes, task.payload, task.range)
        .then(task.resolveDone, task.rejectDone)
        .finally(() => {
          this._inFlight -= 1;
          this._pumpChunkQueue(); // start the next queued chunk as a slot frees up
        });
    }
  }

  // On panel load, check whether this trustee already has an upload in progress
  // (chunks persisted server-side from a previous session). Reflects the real
  // state in the bar so a reload resumes instead of looking like nothing happened.
  // Returns a summary, or null if there's nothing in progress.
  async checkExistingStatus() {
    const statusUrl = endpoints.mixnetStatus(this.shortName);
    try {
      const resp = await this.transport.get(statusUrl, {
        headers: { "Content-Type": "application/json" },
      });
      if (resp.status !== 200) return null;
      const data = await resp.json();
      const total =
        (data.verified || 0) +
        (data.pending || 0) +
        (data.verifying || 0) +
        (data.failed || 0);
      if (total === 0) return null; // nothing uploaded yet

      this.isMixnet = true;
      if (data.all_verified) {
        this.reportProgress("done", 100, {
          verified: data.verified,
          total: data.verified,
        });
        this.setFeedbacks(this.index, ": Desencriptación Parcial Completada ✓");
      } else if (data.failed && data.failed > 0) {
        this.reportProgress("failed", 0, { failed: data.failed });
      } else {
        // Still verifying from a previous session: resume polling.
        const pct =
          total > 0
            ? this.PHASE_SEND_MAX + ((data.verified || 0) / total) * (100 - this.PHASE_SEND_MAX)
            : this.PHASE_SEND_MAX;
        this.reportProgress("verifying", pct, {
          verified: data.verified || 0,
          total,
        });
        this.pollStatus();
      }
      return data;
    } catch (err) {
      return null;
    }
  }

  async finalizeMixnet() {
    try {
      this.reactFunction("setFeedbackMessage", ": Enviando información...");
      this.setFeedbacks(this.index, ": Enviando información...");

      // Wait for every chunk upload to settle before finalizing.
      const results = await Promise.allSettled(this.chunkSends);
      const failed = results.filter((r) => r.status === "rejected");
      if (failed.length > 0) {
        this.reactFunction(
          "setFeedbackMessage",
          ": Error al enviar información, intente nuevamente"
        );
        this.setFeedbacks(
          this.index,
          ": Error al enviar información, intente nuevamente"
        );
        this.reactFunction("setActualStep", 0);
        return;
      }

      const finalizeResp = await this.transport.request(endpoints.mixnetFinalize(this.shortName), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
      });
      if (finalizeResp.status !== 200) {
        this.reactFunction(
          "setFeedbackMessage",
          ": Error al finalizar el envío, intente nuevamente"
        );
        this.setFeedbacks(
          this.index,
          ": Error al finalizar el envío, intente nuevamente"
        );
        this.reactFunction("setActualStep", 0);
        return;
      }

      await this.pollStatus();
    } catch (error) {
      console.error(error);
      this.reactFunction(
        "setFeedbackMessage",
        ": Error al enviar información, intente nuevamente"
      );
      this.reactFunction("setActualStep", 0);
    }
  }

  async pollStatus() {
    const statusUrl = endpoints.mixnetStatus(this.shortName);
    const deadline = Date.now() + this.POLL_TIMEOUT_MS;

    while (Date.now() < deadline) {
      let data = null;
      try {
        const resp = await this.transport.get(statusUrl, {
          headers: { "Content-Type": "application/json" },
        });
        if (resp.status === 200) {
          data = await resp.json();
        }
      } catch (err) {
        // transient; retry on the next tick
      }

      if (data) {
        if (data.all_verified) {
          await this.runAfterSend();
          this.reportProgress("done", 100, { verified: data.verified, total: data.verified });
          this.reactFunction(
            "setFeedbackMessage",
            "Desencriptación Parcial Completada ✓"
          );
          this.setFeedbacks(
            this.index,
            ": Desencriptación Parcial Completada ✓"
          );
          this.reactFunction("setActualStep", 2);
          return;
        }
        if (data.failed && data.failed > 0) {
          this.reportProgress("failed", 0, { failed: data.failed });
          this.reactFunction(
            "setFeedbackMessage",
            ": Verificación fallida en algunos paquetes, intente nuevamente"
          );
          this.setFeedbacks(
            this.index,
            ": Verificación fallida, intente nuevamente"
          );
          this.reactFunction("setActualStep", 0);
          return;
        }
        const verified = data.verified || 0;
        const total = verified + (data.pending || 0) + (data.verifying || 0);
        // Verification occupies the final stretch (70%-100%).
        const pct =
          total > 0
            ? this.PHASE_SEND_MAX + (verified / total) * (100 - this.PHASE_SEND_MAX)
            : this.PHASE_SEND_MAX;
        this.reportProgress("verifying", pct, { verified, total });
        this.reactFunction(
          "setFeedbackMessage",
          `: Verificando desencriptación (${verified}/${total})...`
        );
      }

      await new Promise((r) => setTimeout(r, this.POLL_INTERVAL_MS));
    }

    // Timed out waiting for verification.
    this.reactFunction(
      "setFeedbackMessage",
      ": La verificación está tardando, revise el estado más tarde"
    );
    this.setFeedbacks(this.index, ": Verificación en proceso");
  }

  handlerDecrypt = async (sk) => {
    try {
      // Reset per-attempt state. Needed because handlerDecrypt can be called again
      // (retry after a failed/invalid-key attempt) on the same instance — without
      // this, counters from the previous attempt would carry over and corrupt the
      // progress math (e.g. totalVotesToDecrypt doubling, stale _aborted flag).
      this.terminateWorkers();
      this._aborted = false;
      this.isMixnet = false;
      this.chunkSends = [];
      this.chunksSent = 0;
      this.expectedChunks = 0;
      this._chunkQueue = [];
      this._inFlight = 0;
      this.votesDecrypted = 0;
      this.totalVotesToDecrypt = 0;
      this._workerDecCounts = {};
      this.workers = {};
      this.resultWorkers = {};
      this.workersQuestions = {};
      this.descriptions = {};
      this.finalTally = [];
      this.questionsComplete = {};
      this.totalTally = {};
      this.lengthTally = 0;

      // Show the bar at 0% IMMEDIATELY, before the (slow) tally download, so the
      // user gets feedback the instant they upload the key — not seconds later.
      this.reportProgress("preparing", 0, {});
      this.setFeedbacks(this.index, ": Preparando desencriptación...");

      const eg_params = await fetchEgParams(this.transport, this.shortName);
      const data = await this.getDecrypt();

      this.params = JSON.parse(eg_params);
      this.certificates = JSON.parse(data.certificates);
      this.points = JSON.parse(data.points);
      this.election = data.election;
      this.trustee = data.trustee;
      this.trusteeCrypto = data.trustee_crypto;
      this.encryptedTally = data.encrypted_tally;

      if (!sk) {
        this.reportProgress("invalid_key", 0, { failed: 1 });
        this.reactFunction(
          "setFeedbackMessage",
          "Formato de archivo incorrecto"
        );
        this.setFeedbacks(this.index, "Formato de archivo incorrecto");
        this.reactFunction("setActualStep", 0);
        return;
      }

      const groupedTally = this.encryptedTally.reduce((acc, item) => {
        if (!acc[item.group]) {
          acc[item.group] = [];
        }
        acc[item.group].push(item);
        return acc;
      }, {});

      Object.values(groupedTally).forEach((items) => {
        if (items[0].with_votes) {
          this.lengthTally += 1;
          // expectedChunks is accumulated per-worker in doTally (one chunk/worker).
          // Count total votes to decrypt (drives the "decrypting" phase of the bar)
          // and detect mixnet up front so the bar can render from 0% immediately.
          items.forEach((it) => {
            if (this.isMixnetTally(it.tally_type)) {
              this.isMixnet = true;
            }
            try {
              const parsed = JSON.parse(it.encrypted_tally);
              this.totalVotesToDecrypt += Array.isArray(parsed) ? parsed.length : 0;
            } catch (e) {
              /* counted later in doTally */
            }
          });
        }
      });

      // The progress bar is a MIXNET-only feature. Now that we know the tally type:
      //  - mixnet: switch the "preparing" bar into the "decrypting" phase.
      //  - homomorphic/other: clear the bar so the classic (no-bar) flow is shown.
      if (this.isMixnet) {
        this.reportProgress("decrypting", 0, {
          decrypted: 0,
          total: this.totalVotesToDecrypt,
        });
      } else if (this.setProgress) {
        this.setProgress(this.index, null); // hide the bar for non-mixnet elections
      }

      for (const [group, items] of Object.entries(groupedTally)) {
        if (items[0].with_votes) {
          this.doTally(items, sk, group, items[0].with_votes);
        }
      }
    } catch (error) {
      console.error("Error en la desencriptación:", error);
      this.setFeedbacks(this.index, ": Error: " + (error && error.message ? error.message : String(error)));
      this.reactFunction("setFeedbackMessage", "Error al procesar la clave privada");
      this.reactFunction("setActualStep", 0);
    }
  };

  doTally = (tally, sk, group, with_votes) => {
    this.totalTally[group] = tally.length;
    this.questionsComplete[group] = 0;
    this.workers[group] = [];
    this.resultWorkers[group] = [];
    this.workersQuestions[group] = [];
    this.descriptions[group] = [];

    tally.forEach((t, q_num) => {
      t.encrypted_tally = JSON.parse(t.encrypted_tally);
      this.workers[group][q_num] = 0;
      this.resultWorkers[group][q_num] = [];

      // Ambas ramas arreglaron el mismo bug por separado: el trozo va en
      // `encrypted_tally`, que es lo que lee `Tally.fromJSONObject`. Ponerlo en
      // `tally` hacia que cada worker desencriptara el escrutinio entero.
      //
      // El reparto vive en `splitTallyForWorkers` para poder probarlo sin los
      // servicios HTTP de esta clase, y devuelve el `voteOffset` que la subida
      // por chunks necesita para situar cada desencriptacion parcial.
      const chunks = splitTallyForWorkers(t, this.totalWorkers);
      this.workersQuestions[group][q_num] = chunks.length;

      // Los chunks de SUBIDA se dimensionan por VOTES_PER_CHUNK, no por el
      // numero de workers: son dos particiones distintas del mismo escrutinio.
      this.expectedChunks += Math.max(
        1,
        Math.ceil(t.encrypted_tally.length / this.VOTES_PER_CHUNK)
      );

      chunks.forEach(({ tally: bash, voteOffset }, i) => {
        this.createWorker(
          bash, sk, q_num, i, group, with_votes, voteOffset, chunks.length
        );
      });
    });
  };
}
