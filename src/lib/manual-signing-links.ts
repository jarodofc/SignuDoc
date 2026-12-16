import {
  getDb,
  queryOne,
  withTransaction,
  type DbPool,
} from "./db/connection.ts";
import { EnvelopeMutationError } from "./envelopes.ts";
import { issueSigningLink } from "./services/signing-links.ts";
import { SIGNING_LINK_TTL_SECONDS } from "./types/domain.ts";

/** Only the envelope owner can create a new bearer link for an active signer.
 * Reissuing intentionally invalidates the previous link, using the same
 * envelope-first lock order as signing and cancellation.
 */
export async function issueManualSigningLink(
  userId: string,
  envelopeId: string,
  signerId: string,
  database: DbPool = getDb(),
): Promise<{ url: string; expiresAt: number }> {
  return withTransaction(async (tx) => {
    const envelope = await queryOne<{
      delivery: string;
      status: string;
      expiresAt: number | null;
    }>(
      tx,
      `SELECT delivery, status, expires_at AS "expiresAt" FROM envelopes
       WHERE id = $1 AND user_id = $2 FOR NO KEY UPDATE`,
      [envelopeId, userId],
    );
    if (!envelope) throw new EnvelopeMutationError("Envelope not found.", 404);
    const now = Math.floor(Date.now() / 1000);
    if (
      envelope.delivery !== "manual" ||
      envelope.status !== "sent" ||
      (envelope.expiresAt !== null && envelope.expiresAt <= now)
    ) {
      throw new EnvelopeMutationError(
        "This envelope cannot issue a manual link.",
        409,
      );
    }
    const signer = await queryOne<{ status: string }>(
      tx,
      `SELECT status FROM signers WHERE id = $1 AND envelope_id = $2
       AND role IN ('signer', 'approver') FOR UPDATE`,
      [signerId, envelopeId],
    );
    if (!signer) throw new EnvelopeMutationError("Signer not found.", 404);
    if (signer.status !== "notified") {
      throw new EnvelopeMutationError(
        "This signer is not waiting to sign.",
        409,
      );
    }
    const link = await issueSigningLink({
      issuedAt: now,
      expiresInSeconds:
        envelope.expiresAt === null
          ? SIGNING_LINK_TTL_SECONDS
          : envelope.expiresAt - now,
    });
    await tx.query(
      `UPDATE signers SET signing_token_hash = $1, signing_token_expires_at = $2,
       consented_at = NULL, updated_at = $3 WHERE id = $4 AND envelope_id = $5`,
      [link.tokenHash, link.exp, now, signerId, envelopeId],
    );
    return { url: link.url, expiresAt: link.exp };
  }, database);
}
