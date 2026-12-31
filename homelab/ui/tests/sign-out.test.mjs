import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { post } from '../script/api.ts';
import { leaveOf, leaving } from '../script/leaving.ts';

const read = (file) => readFileSync(join(import.meta.dirname, '..', file), 'utf8');
const PAGE = 'https://id.example/sign-out';
const FIELDS = 'post_logout_redirect_uri=https%3A%2F%2Fapp.example%2Fout&state=a%26b+c';
const HELD = `${PAGE}#request=${encodeURIComponent(FIELDS)}&client_id=notes-app`;
const BACK = 'https://app.example/out?state=a%26b+c';

const json = (body) => () => new Response(JSON.stringify(body));
const problem = (slug, status, headers) => () => new Response(JSON.stringify({ type: `https://ident.rs/problem/${slug}`, title: 'A title', status }), { status, headers });

const page = (t, answer, go = () => {}) => {
    const seen = { sent: [], went: [], shown: [] };
    t.mock.method(globalThis, 'fetch', async (path, { method, body }) => {
        seen.sent.push([method, path, body]);
        return answer();
    });
    const press = leaving(leaveOf(HELD).request, {
        request: post,
        here: () => PAGE,
        go: (to) => (seen.went.push(to), go()),
        show: (state, fields = {}) => seen.shown.push(fields.seconds ? `${state} ${fields.seconds}` : state),
    });
    return { press, seen };
};
const sent = (confirm) => ['POST', '/api/v1/sign-out', JSON.stringify({ request: FIELDS, confirm })];

for (const [what, confirm, body, went, shown] of [
    ['a yes with a way back goes there', true, { signed_out: true, location: BACK }, [BACK], 'leaving'],
    ['a yes goes back to an application by its own scheme', true, { signed_out: true, location: 'com.example.app:/out' }, ['com.example.app:/out'], 'leaving'],
    ['a yes without a way back stays, whatever address the request names', true, { signed_out: true }, [], 'signed-out'],
    ['a yes with a location that runs stays', true, { signed_out: true, location: 'javascript:alert(1)' }, [], 'signed-out'],
    ['a yes with the location of this page stays', true, { signed_out: true, location: HELD }, [], 'signed-out'],
    ['a no stays', false, { signed_out: false }, [], 'kept'],
    ['a no stays, whatever location comes with it', false, { signed_out: false, location: BACK }, [], 'kept'],
]) {
    test(`${what}, and nothing is sent after it`, async (t) => {
        const { press, seen } = page(t, json(body));
        await press(confirm);
        await press(!confirm);
        assert.deepEqual(seen, { sent: [sent(confirm)], went, shown: ['sending', shown] });
    });
}

test('a double click sends one answer, and so does the other button after the first', async (t) => {
    const answered = Promise.withResolvers();
    const { press, seen } = page(t, () => answered.promise);
    const first = press(false);
    await press(false);
    await press(true);
    assert.deepEqual(seen.shown, ['sending']);
    answered.resolve(json({ signed_out: false })());
    await first;
    assert.deepEqual(seen.sent, [sent(false)]);
});

for (const [what, answer, want] of [
    ['a request the provider refuses', problem('rejected', 400), 'refused'],
    ['a request the host cannot read', problem('malformed', 400), 'refused'],
    ['a fault of the host', problem('server', 500), 'failed'],
    ['a yes answered as a no', json({ signed_out: false, location: BACK }), 'failed'],
    ['an answer that does not say', json({ location: BACK }), 'failed'],
    ['a busy host', problem('busy', 503, { 'Retry-After': '1' }), 'busy 1'],
    ['a limit', problem('limited', 429, { 'Retry-After': '60' }), 'limited 60'],
    ['no answer', () => Promise.reject(new TypeError('no network')), 'unreachable'],
]) {
    test(`${what} is shown as ${want.split(' ')[0]}, and can be answered again`, async (t) => {
        const { press, seen } = page(t, answer);
        await press(true);
        assert.deepEqual([seen.went, seen.shown], [[], ['sending', want]]);
        await press(false);
        assert.deepEqual(seen.sent, [sent(true), sent(false)]);
    });
}

test('a no answered as a yes is not shown as a no', async (t) => {
    const { press, seen } = page(t, json({ signed_out: true, location: BACK }));
    await press(false);
    assert.deepEqual([seen.went, seen.shown], [[], ['sending', 'failed']]);
});

test('a browser that refuses to leave is signed out all the same', async (t) => {
    const { press, seen } = page(t, json({ signed_out: true, location: BACK }), () => { throw new DOMException('no', 'SyntaxError'); });
    await press(true);
    assert.deepEqual(seen.shown, ['sending', 'leaving', 'signed-out']);
});

test('the request is read as the host spells it, also one without a field or a known application', () => {
    assert.deepEqual(leaveOf(HELD), { request: FIELDS, client: 'notes-app', name: '' });
    assert.deepEqual(leaveOf(`${HELD}&client_name=The%20notes`), { request: FIELDS, client: 'notes-app', name: 'The notes' });
    assert.deepEqual(leaveOf(`${PAGE}#request=state%3Dx`), { request: 'state=x', client: '', name: '' });
    assert.deepEqual(leaveOf(`${PAGE}#request=`), { request: '', client: '', name: '' });
    assert.deepEqual(leaveOf(`${PAGE}#request=a%3Db%26client_id%3Dother&client_id=%3Cimg%2Fsrc%3Dx%3E`), { request: 'a=b&client_id=other', client: '<img/src=x>', name: '' });
});

test('a fragment that is missing or broken anywhere is no request', () => {
    const broken = ['', '#', '#request', '#client_id=a', '#client_id=a&request=b', '#request=%', '#request=%E0%A4%A', '#request=a%0Ab', '#request=a%20b', '#request=a=b', '#request=a&client_id=', '#request=a&client_name=b', '#request=a&client_id=b&client_name=%0A', '#request=a&client_id=%',
        '#request=a&client_id=a%20b', '#request=a&client_id=%E2%80%AEapp', '#request=a&client_id=b&client_id=c', '#request=a&request=b', '#request=a&more=1', '#xrequest=a', '?request=a'];
    for (const hash of broken) assert.equal(leaveOf(PAGE + hash), null, hash);
});

test('the page has a text for each state but ready, and two buttons that differ in name alone', () => {
    const html = read('pages/sign-out.html');
    const states = [.../export type State =([^;]*);/.exec(read('script/leaving.ts'))[1].matchAll(/'([a-z-]+)'/g)].map((m) => m[1]);
    const texts = [...html.matchAll(/<template id="say-([a-z-]+)"[ >]/g)].map((m) => m[1]);
    assert.equal(states.length, 11);
    assert.deepEqual(['ready', ...texts].sort(), states.sort());
    const headed = [...html.matchAll(/id="say-([a-z-]+)" data-heading="([^"]+)"/g)].map(([, state, heading]) => `${state}: ${heading}`);
    assert.deepEqual(headed, ['leaving: Signed out', 'signed-out: Signed out', 'kept: Not signed out', 'missing: Not signed out', 'refused: Not signed out']);
    assert.deepEqual([...html.matchAll(/<button[^>]*>/g)].map((m) => m[0]), ['<button id="stay" class="plain" type="button">', '<button id="leave" class="plain" type="button">']);
});
