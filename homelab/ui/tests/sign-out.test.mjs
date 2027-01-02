import assert from 'node:assert/strict';
import { test } from 'node:test';
import { askedOut, clientOf, leaveOf, leaving } from '../script/leaving.ts';
import { drawing, opened, post, saysOf, states, wordsOf } from './single.mjs';

const PAGE = 'https://id.example/sign-out';
const FIELDS = 'post_logout_redirect_uri=https%3A%2F%2Fapp.example%2Fout&state=a%26b+c';
const HELD = `${PAGE}#request=${encodeURIComponent(FIELDS)}`;
const BACK = 'https://app.example/out?state=a%26b+c';

const json = (body) => () => new Response(JSON.stringify(body));
const problem = (slug, status, headers) => () => new Response(JSON.stringify({ type: `https://ident.rs/problem/${slug}`, title: 'A title', status }), { status, headers });

const page = (t, answer, go = () => {}) => {
    const seen = { sent: [], went: [], shown: [] };
    t.mock.method(globalThis, 'fetch', async (path, { method, body }) => {
        seen.sent.push([method, path, body]);
        return answer();
    });
    const press = leaving(leaveOf(HELD), {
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

test('only a bare request fragment is accepted, never client fields in the address', () => {
    assert.equal(leaveOf(HELD), FIELDS);
    assert.equal(leaveOf(`${PAGE}#request=state%3Dx`), 'state=x');
    assert.equal(leaveOf(`${PAGE}#request=`), '');
    const broken = ['', '#', '#request', '#client_id=a', '#client_id=a&request=b', '#request=%', '#request=%E0%A4%A', '#request=a%0Ab', '#request=a%20b', '#request=a=b', '#request=a&client_id=b', '#request=a&client_id=b&client_name=The%20notes', '#request=a&client_name=b', '#request=a&request=b', '#request=a&more=1', '#xrequest=a', '?request=a'];
    for (const hash of broken) assert.equal(leaveOf(PAGE + hash), null, hash);
});

test('the client details are read from the host answer', () => {
    assert.deepEqual(clientOf({}), { client: '', name: '' });
    assert.deepEqual(clientOf({ client_id: 'notes-app' }), { client: 'notes-app', name: '' });
    assert.deepEqual(clientOf({ client_id: 'notes-app', client_name: 'The notes' }), { client: 'notes-app', name: 'The notes' });
    assert.deepEqual(clientOf({ client_id: '<img/src=x>' }), { client: '<img/src=x>', name: '' });
    for (const bad of [
        null,
        { client_id: '' },
        { client_id: 'a b' },
        { client_id: '\u202Eapp' },
        { client_name: 'The notes' },
        { client_id: 'notes-app', client_name: '' },
        { client_id: 'notes-app', client_name: 'a\nb' },
        { client_id: 'notes-app', client_name: 'n'.repeat(65) },
    ]) {
        assert.equal(clientOf(bad), null, JSON.stringify(bad));
    }
});

test('the page asks the host which application asked, and refuses a rejected request', async (t) => {
    const asked = [];
    t.mock.method(globalThis, 'fetch', async (path, init = {}) => {
        asked.push([init.method ?? 'GET', path, init.body]);
        return json({ client_id: 'notes-app', client_name: 'The notes' })();
    });
    const { load } = opened(t, HELD);
    const { draw } = await drawing('sign-out');
    const one = await load(askedOut);
    assert.deepEqual(asked, [['POST', '/api/v1/sign-out/question', JSON.stringify({ request: FIELDS })]]);
    assert.match(wordsOf(draw(one.seen)), /The notes \(notes-app\) asks to sign you out\./);
});

test('a rejected sign-out request shows refused without offering to sign out', async (t) => {
    t.mock.method(globalThis, 'fetch', problem('rejected', 400));
    const { load } = opened(t, HELD);
    const { draw } = await drawing('sign-out');
    const one = await load(askedOut);
    assert.equal(one.seen.said.state, 'refused');
    assert.equal(one.seen.view, 'over');
    assert.doesNotMatch(wordsOf(draw(one.seen)), /asks to sign you out/);
});

test('the page says each state but ready, and has two buttons that differ in name alone', async (t) => {
    const { fixtures } = await import('../fixtures/sign-out.ts');
    const all = await states(t, 'sign-out', askedOut, fixtures);
    for (const [state, said] of Object.entries(saysOf(all))) assert.equal(said === '', state === 'ready', `${state}: ${said}`);
    const headed = Object.entries(all).filter(([, { heading }]) => heading !== undefined).map(([state, { heading }]) => `${state}: ${heading}`);
    assert.deepEqual(headed, ['leaving: Signed out', 'signed-out: Signed out', 'kept: Not signed out', 'missing: Not signed out', 'refused: Not signed out']);
    const buttons = [...all.ready.html.matchAll(/<button([^>]*)>([^<]*)</g)];
    assert.deepEqual(buttons.map((one) => one[2]), ['Do not sign out', 'Sign out']);
    assert.equal(buttons[0][1], buttons[1][1]);
});
