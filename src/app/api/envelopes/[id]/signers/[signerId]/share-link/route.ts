import { NextResponse } from "next/server";
import { requireVerifiedSenderSession } from "@/lib/auth/route-session";
import { EnvelopeMutationError } from "@/lib/envelopes";
import { issueManualSigningLink } from "@/lib/manual-signing-links";
import {
  applyRateLimit,
  buildRateLimitKey,
} from "@/lib/security/route-controls";

export async function POST(
  request: Request,
  context: {
    params: Promise<{ id: string; signerId: string }>;
  },
) {
  const session = await requireVerifiedSenderSession(request);
  if (session instanceof Response) return session;
  const { id, signerId } = await context.params;
  const limit = await applyRateLimit({
    category: "manual_signing_link",
    key: buildRateLimitKey(["manual-signing-link", session.user.id]),
    limit: 60,
    request,
    userId: session.user.id,
    windowMs: 60 * 60 * 1000,
  });
  if (limit) return limit;
  const headers = { "cache-control": "private, no-store" };
  try {
    const link = await issueManualSigningLink(session.user.id, id, signerId);
    return NextResponse.json(link, { headers });
  } catch (error) {
    if (error instanceof EnvelopeMutationError) {
      return NextResponse.json(
        { error: error.message },
        { headers, status: error.statusCode },
      );
    }
    return NextResponse.json(
      { error: "Could not generate the signing link." },
      { headers, status: 500 },
    );
  }
}
