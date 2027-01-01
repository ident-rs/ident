import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { send } from '../script/api.ts';
import { post } from './single.mjs';

const ui = join(import.meta.dirname, '..');
const problem = (slug, status, headers = {}) =>
    new Response(JSON.stringify({ type: `https://ident.rs/problem/${slug}`, title: 'A title', status }), { status, headers: { 'Content-Type': 'application/problem+json', ...headers } });
const refusal = (reason, seconds = '') => ({ refusal: { reason, seconds } });

const answers = [
    ['a 200 with JSON', () => new Response('{"a":1}'), { body: { a: 1 } }],
    ['a 200 with something else', () => new Response('<p>hello'), refusal('failed')],
    ['a 202', () => new Response('{}', { status: 202 }), { body: {} }],
    ['a 204', () => new Response(null, { status: 204 }), refusal('failed')],
    ['rejected', () => problem('rejected', 400), refusal('rejected')],
    ['anonymous', () => problem('anonymous', 403), refusal('anonymous')],
    ['gone', () => problem('gone', 410), refusal('gone')],
    ['malformed', () => problem('malformed', 400), refusal('malformed')],
    ['busy', () => problem('busy', 503, { 'Retry-After': '1' }), refusal('busy', '1')],
    ['limited', () => problem('limited', 429, { 'Retry-After': '60' }), refusal('limited', '60')],
    ['limited until a date', () => problem('limited', 429, { 'Retry-After': 'Wed, 21 Oct 2026 07:28:00 GMT' }), refusal('busy')],
    ['another problem', () => problem('origin', 403), refusal('failed')],
    ...[['forbidden', 403], ['taken', 409], ['last-admin', 409], ['changed', 409]].map(([slug, status]) => [slug, () => problem(slug, status), refusal(slug)]),
    ['breached', () => problem('breached', 422), refusal('breached')],
    ['too-large', () => problem('too-large', 413), refusal('too-large')],
    ['one that says more of an application', () => new Response(JSON.stringify({ type: 'https://ident.rs/problem/application', member: 'client_id', reason: 'taken', detail: 'Words.' }), { status: 422 }), { refusal: { reason: 'application', seconds: '', why: { member: 'client_id', reason: 'taken', detail: 'Words.' } } }],
    ['the reference of an answer', () => problem('server', 500, { 'Ident-Request': 'abcdefghijkl' }), { refusal: { reason: 'failed', seconds: '', reference: 'abcdefghijkl' } }],
    ['a reference in another form', () => problem('server', 500, { 'Ident-Request': 'abc DEF' }), refusal('failed')],
    ['unavailable', () => problem('unavailable', 503), refusal('unavailable')],
    ['a 503 that is another problem', () => problem('server', 503), refusal('failed')],
    ['a bare 503', () => new Response(null, { status: 503 }), refusal('unreachable')],
    ['a 503 of something in between', () => new Response('<h1>503</h1>', { status: 503 }), refusal('unreachable')],
    ['a bare 501', () => new Response(null, { status: 501 }), refusal('failed')],
    ['a slug of another authority', () => new Response('{"type":"busy"}', { status: 503 }), refusal('failed')],
    ['no answer', () => Promise.reject(new TypeError('no network')), refusal('unreachable')],
    ['a body that breaks off', () => new Response(new ReadableStream({ start: (c) => c.error(new TypeError('gone')) })), refusal('unreachable')],
];
for (const [what, answer, want] of answers) {
    test(`${what} is read`, async (t) => {
        t.mock.method(globalThis, 'fetch', async () => answer());
        assert.deepEqual(await post('/x', {}), want);
    });
}

test('a request is one POST of JSON', async (t) => {
    const { mock } = t.mock.method(globalThis, 'fetch', async () => new Response('{}'));
    await post('/api/v1/login/passkey/start', {});
    assert.deepEqual(mock.calls.map(({ arguments: [path, { signal, ...rest }] }) => [path, rest]), [['/api/v1/login/passkey/start', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' }]]);
});

test('a request without a body has no media type, and a 204 is an answer but where a body is wanted', async (t) => {
    const { mock } = t.mock.method(globalThis, 'fetch', async () => new Response(null, { status: 204 }));
    assert.deepEqual(await send('DELETE', '/x'), { body: null });
    assert.deepEqual(await send('PATCH', '/x', { a: 1 }), { body: null });
    assert.deepEqual(await send('POST', '/x', {}), { body: null });
    assert.deepEqual(await post('/x', {}), refusal('failed'));
    const { signal, ...rest } = mock.calls[0].arguments[1];
    assert.deepEqual(rest, { method: 'DELETE', headers: {}, body: null });
});

test('an answer that does not come, or not to its end, is none after half a minute, and later for a large body', async (t) => {
    const waits = [];
    t.mock.method(AbortSignal, 'timeout', (wait) => (waits.push(wait), AbortSignal.abort(new DOMException('late', 'TimeoutError'))));
    const never = (signal) => new Promise((_, stop) => (signal.aborted ? stop(signal.reason) : signal.addEventListener('abort', () => stop(signal.reason))));
    t.mock.method(globalThis, 'fetch', (_, { signal }) => never(signal));
    assert.deepEqual(await send('GET', '/x'), refusal('unreachable'));
    t.mock.method(globalThis, 'fetch', async (_, { signal }) => new Response(new ReadableStream({ start: (c) => void never(signal).catch((e) => c.error(e)) })));
    assert.deepEqual(await send('PUT', '/x', 'a'.repeat(799_998)), refusal('unreachable'));
    assert.deepEqual(waits, [30_000, 130_000]);
});

test('each problem a script names is one the host answers', () => {
    const host = readFileSync(join(ui, '../ident-host/src/problem.rs'), 'utf8');
    const slugs = new Set([...host.matchAll(/^ +Self::\w+ => \(\s*"([a-z-]+)",\s*\d+,/gm)].map((m) => m[1]));
    const scripts = readdirSync(join(ui, 'script')).map((f) => readFileSync(join(ui, 'script', f), 'utf8'));
    const named = scripts.flatMap((text) => [...text.matchAll(/https:\/\/ident\.rs\/problem\/([a-z-]*)/g)].map((m) => m[1]));
    assert.ok(slugs.size > 0 && named.length > 0, 'no slug was read');
    assert.deepEqual(named.filter((slug) => !slugs.has(slug)), []);
});

test('what the page asked for early is given once, and dropped at the first other request', async (t) => {
    const sent = [];
    t.after(() => delete globalThis.document);
    t.mock.method(globalThis, 'fetch', async (path) => (sent.push(path), new Response(JSON.stringify(sent.length))));
    globalThis.document = { querySelectorAll: () => ['/a', '/b', '/c'].map((path) => ({ getAttribute: () => path })) };
    const early = await import('../script/api.ts?early');
    assert.deepEqual(sent, ['/a', '/b', '/c']);
    assert.deepEqual([await early.send('GET', '/a'), sent.length], [{ body: 1 }, 3]);
    assert.deepEqual(await early.send('GET', '/a'), { body: 4 });
    // it may be of somebody who is signed out by now
    assert.deepEqual(await early.send('GET', '/b'), { body: 5 });
});
