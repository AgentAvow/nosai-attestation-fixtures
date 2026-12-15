# nosai-attestation-fixtures

The AgentAvow half of the combined case in
[NOSAI-Federation/community Discussion #14](https://github.com/NOSAI-Federation/community/discussions/14).

It holds two AgentAvow attestations for the npm package
`@modelcontextprotocol/server-filesystem`, one for version 2.4.2 and one for 2.4.3, as
they were returned. Next to them are the exact tarballs they cover, the npm registry
records for those tarballs, and the public key that signed them, pinned by its RFC 7638
thumbprint. Every file has its SHA-256, size, source URL, retrieval time and HTTP status
in `MANIFEST.json`.

The attribution side of the case (a claim that the source revision does not support)
is not here. It should come from an independent participant, so the two halves stay
separate.

## What each attestation establishes

Each JWS is a statement signed by AgentAvow (`did:web:agentgraph.co`, kid
`agentgraph-security-v1`, Ed25519). It says:

- **this artifact**: `subject.id` names the package and version, for example
  `npm:@modelcontextprotocol/server-filesystem@2.4.2`;
- **these bytes**: `scan.coverage.artifact_digest` is the SHA-256 of the tarball that
  was scanned;
- **this source revision, by this evidence**: `scan.coverage.linked_repo` and
  `provenance_binding` name the repo and commit given by npm's SLSA provenance for that
  tarball, with binding `slsa-provenance` and the Rekor log index AgentAvow recorded;
- **checked by this scanner and these rules**: `scan.scannerVersion` and
  `scan.scoringRulesVersion`;
- **at this time**: `scan.coverage.point_in_time`, `scannedAt`, `issuedAt`;
- **signed by this key**: the key whose RFC 7638 thumbprint is
  `6U8Zqv4KpmzaI_MMt0-72wwKx7p72zvQdULYhS3uUWQ`.

| Version | Signed artifact_digest (sha256) | Source revision (from SLSA provenance) |
|---|---|---|
| 2.4.2 | `b3baeb774e274e7c75fd7d2362f584106364e9abf486ded9a6d322d3cbc550d5` | `modelcontextprotocol/servers@e849e7cd19678b358ec1cd0465a74e122b6443c1` |
| 2.4.3 | `dd56121cefdb0744d4b7ae2b67417f4cc54330189eb408ecb8fa4c6a08ea252c` | `modelcontextprotocol/servers@172e0d52ae4add9ce7bbade3bfa842fce34157ce` |

Both were signed with scanner `1.1.0+src.03cfb542a6e3` and rules `scoring-v2`.

## What it does not establish

- Anything about who wrote the code at that source revision, or whose work went into
  it. Provenance links a tarball to a commit. It says nothing about authorship or
  attribution of the commit's contents.
- Any broader claim of reuse or derivation, in either direction.
- That the scan findings are recomputable byte for byte. The signature can be checked
  offline. Re-running the scan is a separate question.
- That the attestation is current. `expiresAt` is 24 hours after `issuedAt`. After that
  the signature still verifies as a historical record, but it is not something to accept
  for a new decision without fetching a fresh one and checking
  `keys/key-revocations.json` (a newer copy of it, at
  `https://agentavow.com/.well-known/key-revocations.json`).

Mapped to the three questions in the discussion:

1. *Does the published artifact correspond to the identified source revision under the
   supplied provenance evidence?* These files speak to this one: the artifact identity
   part directly (signed subject and digest, checkable against the tarball), and the
   source revision part as AgentAvow's signed report of what npm's provenance says. The
   npm provenance bundles are in `registry/` so you can check that part yourself;
   `verify.mjs` does not verify the Sigstore bundles.
2. *Does that exact source revision support the separately supplied attribution claim?*
   Nothing here.
3. *Does the evidence establish any broader conclusion about actual reuse or
   derivation?* Nothing here.

## Verify offline

Requires Node 18 or later. No network and no packages.

```sh
node verify.mjs
```

It checks:

1. every file's SHA-256 and size against `MANIFEST.json`;
2. that `keys/jwks.json` holds the key with kid `agentgraph-security-v1` and the pinned
   RFC 7638 thumbprint, and that it is Ed25519;
3. each JWS signature (EdDSA) under that key, that each `.jws` file equals the `jws`
   field of its raw response, and the signed subject, digest, scanner and rules versions;
4. each tarball against npm's `dist.integrity` (sha512) and `dist.shasum` (sha1) from
   `registry/packument.json`;
5. that each attestation's signed `artifact_digest` and subject match its own tarball;
6. the **substitution controls**: the 2.4.2 attestation with the 2.4.3 tarball, and the
   reverse. Both signatures are authentic, so these must be rejected on artifact
   identity. The run passes only if both are rejected, and it prints why.

The verifier only hashes the tarballs. It never unpacks them or runs anything in them.

To check the files without Node: `shasum -a 256 -c` against the digests in
`MANIFEST.json`.

## Notes

- `attestations/*.response.json` are the full API responses. Only the `jws` field is
  signed. The other fields are a convenience view and are not covered by the signature.
- The responses also carry `jws_pq`, a second signature (ML-DSA-87) over the same
  payload. `verify.mjs` does not check it.
- `keys/jwks.json` lists the same Ed25519 key twice, under kid `agentgraph-security-v1`
  and under a kid equal to its thumbprint. Pin by thumbprint, not by kid: a planned key
  change keeps the kid.
- Retrieval times are the HTTP `Date` header of each response, kept in `fetch-log/`.
  All fetches were made on 2026-12-15 between 19:22 and 19:24 UTC.

## Files

| Path | What it is |
|---|---|
| `attestations/2.4.2.response.json`, `attestations/2.4.3.response.json` | raw API responses from `/api/v1/public/scan/package/npm/@modelcontextprotocol/server-filesystem?version=…` |
| `attestations/2.4.2.jws`, `attestations/2.4.3.jws` | the compact JWS from each response, byte for byte |
| `tarballs/server-filesystem-2.4.2.tgz`, `tarballs/server-filesystem-2.4.3.tgz` | the npm tarballs, unmodified |
| `registry/packument.json` | npm registry metadata for the package (holds `dist.integrity`, `dist.shasum`) |
| `registry/npm-attestations-2.4.2.json`, `registry/npm-attestations-2.4.3.json` | npm's SLSA provenance bundles for each version |
| `keys/jwks.json` | AgentAvow's public JWKS |
| `keys/key-revocations.json` | AgentAvow's signed key-revocation list at fetch time |
| `fetch-log/*.headers.txt` | HTTP response headers for each fetch |
| `third-party-licenses/modelcontextprotocol-server-filesystem-LICENSE` | the package's license file, from the tarballs |
| `MANIFEST.json` | digests, sizes, sources, retrieval times, status codes, and the signed fields per attestation |
| `verify.mjs` | the offline verifier |
| `LICENSE` | licensing for this repository |
