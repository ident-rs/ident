// The Node half of the interop test, driven by tests/it/row_keys_alg_mldsa.rs: node:crypto alone, no source of the
// provider read. stdin is { jwks, tokens }; stdout is one boolean for each token: whether its signature verifies under the ML-DSA-65
// key of `jwks` that its `kid` names.
import { createPublicKey, verify } from 'node:crypto';
import { readFileSync } from 'node:fs';

const { jwks, tokens } = JSON.parse(readFileSync(0, 'utf8'));
const verdicts = tokens.map(({ kid, token }) => {
  const jwk = jwks.keys.find((k) => k.kid === kid && k.kty === 'AKP' && k.alg === 'ML-DSA-65');
  if (!jwk) throw new Error(`no ML-DSA-65 key is published as ${kid}`);
  const key = createPublicKey({ key: jwk, format: 'jwk' });
  const at = token.lastIndexOf('.');
  return verify(null, Buffer.from(token.slice(0, at)), key, Buffer.from(token.slice(at + 1), 'base64url'));
});
console.log(JSON.stringify(verdicts));
