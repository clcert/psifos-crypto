// Comprobacion de tipos: asi usan el paquete frontend y council.
// `npm run typecheck` lo compila sin emitir; no se ejecuta.
import {
  Booth,
  CheckSecretKey,
  createTransport,
  DecryptAndProve,
  KeyGenerator,
  trusteeStep,
} from "@clcert/psifos-crypto";
import { ElGamal, sjcl } from "@clcert/psifos-crypto/zp";
import { getCurve } from "@clcert/psifos-crypto/ec";

const transport = createTransport({
  baseUrl: "https://op.example",
  getHeaders: () => ({ "X-App": "council" }),
});

const kg = new KeyGenerator("eleccion", 0, (_index: number, _text: string) => {}, {
  transport,
  saveKeyFile: (_text, filename, content) => filename.length > 0 && content.private_key === "",
  reactFunctions: { setActualStep: (step) => void step },
});
void kg.initParams().then(() => kg.step_0());
kg.stopProcess();

const decrypt = new DecryptAndProve("eleccion", 0, null, (_i, progress) => void progress?.phase, {
  transport,
  workerFactory: () => new Worker("decrypt.js"),
  afterSend: async () => {},
});
void decrypt.handlerDecrypt("clave");

const checker = new CheckSecretKey("eleccion", "uuid", { transport });
const message: string = checker.checkSk("clave");

const booth = new Booth({ workerFactory: () => new Worker("booth.js") });
booth.init("{}", { randomize_answer_order: false });
const leave: string | undefined = booth.onBeforeUnload();

const step: 5 = trusteeStep.waiting_decryptions;
void [message, leave, step, ElGamal, sjcl, getCurve("P-256")];
