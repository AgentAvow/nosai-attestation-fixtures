# AgentAvow cases for the NOSAI blind round

Six cases, `AV-01` to `AV-06`, contributed by AgentAvow for the blind round in
NOSAI-Federation/community Discussion #14. Each folder is self-contained: `case.json`
names the inputs, the evaluation time and the claims to evaluate. Check every file against
`manifest.json` before you start.

Two issuers appear:

- `did:web:agentgraph.co`: AgentAvow production. These attestations were returned by the
  public API and are unmodified. Only public keys and public lists are included.
- `did:example:agentavow-nosai-fixture-issuer`: a fixture issuer. Everything signed by it
  was constructed for this round with test keys generated for it. Its payloads say so in
  `fixtureNotice`.

Case folders are numbered in an arbitrary order. The numbering says nothing about the
expected results.

## What to record, per case

Record these separately. Please don't let one stand in for another.

1. `inputs_match_manifest`: true or false.
2. `signature`:
   - `cryptographic`: `valid`, `invalid`, or `not_checked` (no key to check it with);
   - `key_status`: whether the key that signed it is acceptable under `keys/trusted-keys.json`
     (pinned by RFC 7638 thumbprint) and `keys/key-revocations.json`, at `evaluation_time`;
   - the signing key's RFC 7638 thumbprint, if known.
3. `artifact_correspondence`: whether the attestation is about the supplied artifact
   (`established`, `contradicted`, `insufficient_evidence` or `not_evaluated`), with reason
   codes. If you observed something you could not authenticate, record it as diagnostic
   only.
4. For each claim in `case.json`: an outcome (`supported`, `contradicted`,
   `insufficient_evidence` or `not_evaluated`) and reason codes. Each claim says what it is
   about. Please keep its scope; don't widen it.
5. Prior exposure: whether your team knew the expected result before evaluating.

Use your own reason codes if you prefer. At reveal we will map codes rather than require
ours. Codes we expect to use include `key_unavailable`, `key_not_in_trusted_set`,
`key_revoked`, `revocation_list_stale`, `attestation_expired`, `artifact_digest_mismatch`,
`subject_mismatch`, `attestation_covers_other_artifact`, `signature_not_accepted`,
`issuance_rules_reproduce_signed_decision`, `current_rules_produce_different_decision` and
`scoring_rules_version_not_accepted`. Not every code applies, and this list is not
complete.

## Notes

- Verify signatures over the exact compact JWS bytes (EdDSA, Ed25519). Payloads are
  RFC 8785 canonical JSON.
- The revocation list is `agentavow-key-revocations-v1`, as described at
  https://agentavow.com/docs/verify-attestations (section "The revocation list"). Verify
  its JWS with a pinned key. A covered key with no entry was not revoked as of the list's
  `issuedAt`. A key missing from `keysCovered` is one the list says nothing about. Under the
  issuer's published rule, every signature by a revoked key counts as revoked, whatever
  its `issuedAt`.
- Production attestations expire 24 hours after `issuedAt`. Use `evaluation_time` from
  `case.json`, not your clock.
- Don't unpack or run anything in the tarballs. Hash them.
