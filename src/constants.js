/**
 * Pasos del custodio tal como los numera el backend (`trustee_crypto.current_step`).
 * Es contrato con psifos-backend-op: no se renumeran aqui.
 */
export const trusteeStep = Object.freeze({
  config_step: 0,
  secret_key_step: 1,
  certificates_step: 2,
  coefficients_step: 3,
  points_step: 4,
  waiting_decryptions: 5,
  decryptions_sent: 6,
});
