// `node ext.mjs <issue|verify> <ext-keys.json> [< bundle.json]`
import crypto from 'node:crypto';
import fs from 'node:fs';

const b64u = (buf) => Buffer.from(buf).toString('base64url');
const unb64u = (s) => Buffer.from(s, 'base64url');

const PSS = (hash) => ({ padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: crypto.createHash(hash).digest().length });
const JWS = {
  ES512: { hash: 'sha512', opts: { dsaEncoding: 'ieee-p1363' } },
  PS384: { hash: 'sha384', opts: PSS('sha384') },
  PS512: { hash: 'sha512', opts: PSS('sha512') },
  'ML-DSA-65': { hash: null, opts: {} },
};
const jwsSign = (alg, jwk, input) =>
  crypto.sign(JWS[alg].hash, input, { key: crypto.createPrivateKey({ key: jwk, format: 'jwk' }), ...JWS[alg].opts });
const jwsVerify = (alg, jwk, input, sig) =>
  crypto.verify(JWS[alg].hash, input, { key: crypto.createPublicKey({ key: jwk, format: 'jwk' }), ...JWS[alg].opts }, sig);

const jwsCheck = (entry, keys) => {
  const parts = entry.token.split('.');
  if (parts.length !== 3) return 'not three segments';
  const header = JSON.parse(unb64u(parts[0]).toString());
  if (header.alg !== entry.alg) return `header alg ${header.alg}`;
  const jwk = keys.find((k) => k.kid === header.kid);
  if (!jwk) return `no key for kid ${header.kid}`;
  if (!jwsVerify(entry.alg, jwk, `${parts[0]}.${parts[1]}`, unb64u(parts[2]))) return 'bad signature';
  return unb64u(parts[1]).toString() === entry.payload ? null : 'payload differs';
};
const jwsFlip = (token) => {
  const [h, p, s] = token.split('.');
  const sig = unb64u(s);
  sig[sig.length >> 1] ^= 1;
  return `${h}.${p}.${b64u(sig)}`;
};

const [mode, keysPath] = process.argv.slice(2);
const secrets = JSON.parse(fs.readFileSync(keysPath, 'utf8'));
let failed = 0;
const report = (ok, text) => {
  console.error(`${ok ? 'PASS' : 'FAIL'} ${text}`);
  if (!ok) failed++;
};
const stdin = () => JSON.parse(fs.readFileSync(0, 'utf8'));

if (mode === 'verify') {
  const bundle = stdin();
  const keys = bundle.jwks.keys;
  for (const t of bundle.tokens) {
    const why = jwsCheck(t, keys);
    report(why === null, `node verifies jose ${t.alg}${why ? ` (${why})` : ''}`);
  }
  for (const t of bundle.tampered) {
    const why = jwsCheck(t, keys);
    report(why === 'bad signature', `node refuses jose ${t.alg} with one signature byte flipped (${why})`);
  }
  for (const t of bundle.wrong_kid) {
    const why = jwsCheck(t, keys);
    report(why !== null && why.startsWith('no key for kid'), `node lookup fails for jose ${t.alg} with a wrong kid (${why})`);
  }
} else if (mode === 'issue') {
  const out = { tokens: [], tampered: [] };
  for (const [alg, jwk] of Object.entries(secrets.jws)) {
    const payload = JSON.stringify({ iss: 'interop', alg });
    const input = `${b64u(JSON.stringify({ alg, kid: jwk.kid }))}.${b64u(payload)}`;
    const token = `${input}.${b64u(jwsSign(alg, jwk, input))}`;
    out.tokens.push({ alg, kid: jwk.kid, token, payload });
    out.tampered.push({ alg, kid: jwk.kid, token: jwsFlip(token), payload });
  }
  process.stdout.write(JSON.stringify(out));
} else {
  console.error('usage: ext.mjs <issue|verify> <ext-keys.json>');
  process.exit(2);
}
process.exitCode = failed ? 1 : 0;
