// `node json.mjs <issue|check> <jws-keys.json> [< bundle.json]`
import crypto from 'node:crypto';
import fs from 'node:fs';

const b64u = (buf) => Buffer.from(buf).toString('base64url');
const unb64u = (s) => Buffer.from(s, 'base64url');

const [mode, jwsKeysPath] = process.argv.slice(2);
const jwsKeys = Object.values(JSON.parse(fs.readFileSync(jwsKeysPath, 'utf8')));
const jwsKey = (kid) => jwsKeys.find((k) => k.kid === kid);

const union = (...headers) => {
  const out = {};
  for (const h of headers) {
    for (const [name, value] of Object.entries(h ?? {})) {
      if (name in out) throw new Error(`${name} is in two headers`);
      out[name] = value;
    }
  }
  return out;
};
const parseProtected = (text) => (text ? JSON.parse(unb64u(text).toString()) : {});

const JWS = {
  ES256: (jwk) => ({ hash: 'sha256', key: jwk, opts: { dsaEncoding: 'ieee-p1363' } }),
  EdDSA: (jwk) => ({ hash: null, key: jwk, opts: {} }),
};
const jwsSign = (alg, jwk, input) => {
  const { hash, opts } = JWS[alg](jwk);
  return crypto.sign(hash, Buffer.from(input), { key: crypto.createPrivateKey({ key: jwk, format: 'jwk' }), ...opts });
};
const jwsVerify = (alg, jwk, input, sig) => {
  const { hash, opts } = JWS[alg](jwk);
  return crypto.verify(hash, Buffer.from(input), { key: crypto.createPublicKey({ key: jwk, format: 'jwk' }), ...opts }, sig);
};

const signEntry = (alg, prot, header, payloadText) => {
  const protectedText = b64u(JSON.stringify(prot));
  const jwk = jwsKey(prot.kid ?? header.kid);
  const signature = b64u(jwsSign(alg, jwk, `${protectedText}.${payloadText}`));
  return { protected: protectedText, header, signature };
};

const jwsCheck = (doc, payload) => {
  if (unb64u(doc.payload).toString() !== payload) return [{ alg: '?', why: 'payload differs' }];
  return (doc.signatures ?? [doc]).map((e) => {
    try {
      const h = union(parseProtected(e.protected), e.header);
      const jwk = jwsKey(h.kid);
      if (!jwk) return { alg: h.alg, why: `no key for kid ${h.kid}` };
      const ok = jwsVerify(h.alg, jwk, `${e.protected ?? ''}.${doc.payload}`, unb64u(e.signature));
      return { alg: h.alg, why: ok ? null : 'bad signature' };
    } catch (err) {
      return { alg: '?', why: err.message };
    }
  });
};

const flipByte = (text) => { const b = unb64u(text); b[b.length >> 1] ^= 1; return b64u(b); };

let failed = 0;
const report = (ok, text) => {
  console.error(`${ok ? 'PASS' : 'FAIL'} ${text}`);
  if (!ok) failed++;
};

if (mode === 'issue') {
  const payload = JSON.stringify({ iss: 'interop', note: 'json serializations, é' });
  const payloadText = b64u(payload);
  const es = signEntry('ES256', { alg: 'ES256' }, { kid: jwsKeys.find((k) => k.alg === 'ES256').kid }, payloadText);
  const ed = signEntry('EdDSA', { alg: 'EdDSA', kid: jwsKeys.find((k) => k.alg === 'EdDSA').kid }, { 'x-note': 'unprotected' }, payloadText);
  const jws = [
    { name: 'general', doc: { payload: payloadText, signatures: [es, ed] }, content: payload },
    { name: 'flattened ES256', doc: { payload: payloadText, ...es }, content: payload },
    { name: 'flattened EdDSA', doc: { payload: payloadText, ...ed }, content: payload },
  ];
  process.stdout.write(JSON.stringify({ jws }));
} else if (mode === 'check') {
  const bundle = JSON.parse(fs.readFileSync(0, 'utf8'));
  for (const { name, doc, content: payload } of bundle.jws) {
    const signatures = doc.signatures ?? [doc];
    jwsCheck(doc, payload).forEach((v) => report(v.why === null, `node verifies jose jws ${name} ${v.alg}${v.why ? ` (${v.why})` : ''}`));
    signatures.forEach((_, i) => {
      const damaged = structuredClone(doc);
      const target = damaged.signatures ? damaged.signatures[i] : damaged;
      target.signature = flipByte(target.signature);
      const v = jwsCheck(damaged, payload)[i];
      report(v.why === 'bad signature', `node refuses jose jws ${name} ${v.alg} with a signature byte changed (${v.why})`);
    });
  }
} else {
  console.error('usage: json.mjs <issue|check> <jws-keys.json>');
  process.exit(2);
}
process.exitCode = failed ? 1 : 0;
