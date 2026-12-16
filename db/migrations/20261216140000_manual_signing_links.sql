-- Manual delivery: the sender shares private links without notification emails.
ALTER TABLE envelopes DROP CONSTRAINT IF EXISTS envelopes_delivery_check;
ALTER TABLE envelopes ADD CONSTRAINT envelopes_delivery_check
  CHECK (delivery IN ('email', 'embedded', 'manual'));
