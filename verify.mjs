#!/usr/bin/env node
// Offline verifier for the AgentAvow half of the NOSAI combined case.
// No network, no dependencies beyond Node's standard library (node:crypto, node:fs, node:path).
// It never extracts or runs anything from the tarballs; it only hashes their bytes.
//
// Usage: node verify.mjs            (run from this folder, or pass the folder as the first argument)
// Exit code 0 only if every genuine check passes AND both substitution controls fail.
// License: MIT (see LICENSE).

import { createHash, createPublicKey, verify as edVerify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

const ROOT = resolve(process.argv[2] || new URL('.', import.meta.url).pathname);
const read = (p) => readFileSync(join(ROOT, p));
const sha256hex = (buf) => createHash('sha256').update(buf).digest('hex');
const b64u = (buf) => Buffer.from(buf).toString('base64url');
const b64uDecode = (s) => Buffer.from(s, 'base64url');

let problems = 0;
const ok = (msg) => console.log(`  PASS  ${msg}`);
const bad = (msg) => { problems++; console.log(`  FAIL  ${msg}`); };
const check = (cond, msg) => (cond ? ok(msg) : bad(msg));

const manifest = JSON.parse(read('MANIFEST.json'));

// 1. File digests and sizes.
console.log('1. File digests (MANIFEST.json files[])');
for (const f of manifest.files) {
  let buf;
  try { buf = read(f.path); } catch { bad(`${f.path}: missing`); continue; }
  const h = sha256hex(buf);
  check(h === f.sha256 && buf.length === f.size,
    `${f.path} sha256=${h.slice(0, 16)}... size=${buf.length}`);
}

// 2. Pinned key: RFC 7638 thumbprint.
console.log('2. Signing key pinned by RFC 7638 thumbprint');
function rfc7638(jwk) {
  // Required members only, lexicographic order, no whitespace (RFC 7638 section 3.2).
  const members = {
    OKP: ['crv', 'kty', 'x'],
    EC: ['crv', 'kty', 'x', 'y'],
    RSA: ['e', 'kty', 'n'],
  }[jwk.kty];
  if (!members) return null;
  const obj = {};
  for (const m of members) obj[m] = jwk[m];
  return b64u(createHash('sha256').update(JSON.stringify(obj)).digest());
}
const pin = manifest.signingKey;
const jwks = JSON.parse(read(pin.jwksFile));
const pinned = jwks.keys.find((k) => k.kid === pin.kid && rfc7638(k) === pin.rfc7638Thumbprint);
check(Boolean(pinned), `JWKS has kid "${pin.kid}" with thumbprint ${pin.rfc7638Thumbprint}`);
check(pinned && pinned.kty === 'OKP' && pinned.crv === 'Ed25519', 'pinned key is OKP / Ed25519');
check(pinned && pinned.x === pin.jwk.x, 'pinned key bytes equal the JWK recorded in MANIFEST.json');
const publicKey = pinned ? createPublicKey({ key: pinned, format: 'jwk' }) : null;

// 3. Each JWS: signature, header, payload fields.
function verifyJws(compact) {
  const parts = compact.split('.');
  if (parts.length !== 3) return { valid: false, reason: 'not a compact JWS' };
  const [h, p, s] = parts;
  const header = JSON.parse(b64uDecode(h).toString('utf8'));
  const payload = JSON.parse(b64uDecode(p).toString('utf8'));
  if (header.alg !== 'EdDSA') return { valid: false, reason: `alg ${header.alg}`, header, payload };
  if (header.kid !== pin.kid) return { valid: false, reason: `kid ${header.kid}`, header, payload };
  const valid = publicKey
    ? edVerify(null, Buffer.from(`${h}.${p}`, 'ascii'), publicKey, b64uDecode(s))
    : false;
  return { valid, reason: valid ? '' : 'signature does not verify', header, payload };
}

console.log('3. Attestations: signature, subject, versions, raw response');
const atts = {};
for (const a of manifest.attestations) {
  const compact = read(a.jwsFile).toString('ascii');
  const r = verifyJws(compact);
  atts[a.packageVersion] = { ...a, payload: r.payload };
  check(r.valid, `${a.jwsFile}: EdDSA signature verifies under the pinned key${r.reason ? ` (${r.reason})` : ''}`);
  const resp = JSON.parse(read(a.responseFile));
  check(resp.jws === compact, `${a.jwsFile} is byte-identical to the "jws" field of ${a.responseFile}`);
  const pl = r.payload || {};
  const sc = pl.scan || {};
  check(pl.subject?.id === a.subject, `subject.id = ${pl.subject?.id}`);
  check(sc.scannerVersion === a.scannerVersion && sc.scoringRulesVersion === a.scoringRulesVersion,
    `scannerVersion ${sc.scannerVersion}, scoringRulesVersion ${sc.scoringRulesVersion}`);
  check(sc.coverage?.artifact_digest === a.artifactDigest, `signed artifact_digest = ${sc.coverage?.artifact_digest}`);
  const expired = Date.parse(pl.expiresAt) < Date.now();
  console.log(`  INFO  issuedAt ${pl.issuedAt}, expiresAt ${pl.expiresAt}` +
    (expired ? ' (expired: still verifies as a historical record; not current for a new decision)' : ''));
}

// 4. Registry metadata: npm dist.integrity / dist.shasum against the tarball bytes.
console.log('4. Tarballs against the npm registry record (registry/packument.json)');
const packument = JSON.parse(read(manifest.registry.packumentFile));
for (const t of manifest.tarballs) {
  const buf = read(t.path);
  const dist = packument.versions[t.packageVersion].dist;
  const sri = 'sha512-' + createHash('sha512').update(buf).digest('base64');
  const sha1 = createHash('sha1').update(buf).digest('hex');
  check(sri === dist.integrity, `${t.path} sha512 matches dist.integrity`);
  check(sha1 === dist.shasum, `${t.path} sha1 matches dist.shasum`);
}

// 5. Pairing: does this attestation cover this tarball, for this expected version?
function pairing(attVersion, tarVersion) {
  const a = atts[attVersion];
  const t = manifest.tarballs.find((x) => x.packageVersion === tarVersion);
  const expectedSubject = `npm:${manifest.packageName}@${tarVersion}`;
  const tarDigest = 'sha256:' + sha256hex(read(t.path));
  const reasons = [];
  const signed = a.payload?.scan?.coverage?.artifact_digest;
  if (signed !== tarDigest) {
    reasons.push(`signed artifact_digest ${signed} != sha256 of ${t.path} (${tarDigest})`);
  }
  if (a.payload?.subject?.id !== expectedSubject) {
    reasons.push(`signed subject ${a.payload?.subject?.id} != expected ${expectedSubject}`);
  }
  return reasons;
}

console.log('5. Each attestation against its own tarball');
for (const v of Object.keys(atts)) {
  const reasons = pairing(v, v);
  check(reasons.length === 0, `attestation ${v} + tarball ${v}: artifact identity matches${reasons.length ? ' -- ' + reasons.join('; ') : ''}`);
}

console.log('6. Substitution controls (these pairings must NOT match)');
const versions = Object.keys(atts);
for (const [x, y] of [[versions[0], versions[1]], [versions[1], versions[0]]]) {
  const reasons = pairing(x, y);
  if (reasons.length > 0) {
    ok(`control: attestation ${x} + tarball ${y} rejected as expected`);
    for (const r of reasons) console.log(`          reason: ${r}`);
  } else {
    bad(`control: attestation ${x} + tarball ${y} was ACCEPTED; the substitution went undetected`);
  }
}

console.log('');
if (problems === 0) {
  console.log('RESULT: PASS (all genuine checks passed; both substitution controls failed as expected)');
  process.exit(0);
} else {
  console.log(`RESULT: FAIL (${problems} problem${problems === 1 ? '' : 's'})`);
  process.exit(1);
}
