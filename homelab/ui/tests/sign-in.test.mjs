import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { post } from '../script/api.ts';
import { taken } from '../script/resume.ts';
import { signIn, supported, ticketOf } from '../script/sign-in.ts';

const START = '/api/v1/login/passkey/start';
const FINISH = '/api/v1/login/passkey';
const RESUME = '/login/resume';
const TICKET = 'Az09-_'.repeat(8).slice(0, 43);
const LOGIN = 'https://id.example/login';
const HELD = `${LOGIN}#ticket=${TICKET}`;
const OPTIONS = { challenge: 'AAAA' };
const ASSERTION = { id: 'BBBB', type: 'public-key' };

const json = (body) => () => new Response(JSON.stringify(body));
const problem = (slug, status, headers) => () => new Response(JSON.stringify({ type: `https://ident.rs/problem/${slug}`, title: 'A title', status }), { status, headers });
const named = (name) => () => Promise.reject(new DOMException('no', name));

const page = (t, { at = HELD, home = '/', credentials = async () => ASSERTION, go = () => {}, ...host } = {}) => {
    const answers = { [START]: json(OPTIONS), [FINISH]: json({}), [RESUME]: json({ location: 'https://app.example/cb?code=1' }), ...host };
    const seen = { sent: [], asked: [], went: [], shown: [] };
    t.mock.method(globalThis, 'fetch', async (path, { body }) => {
        seen.sent.push([path, body]);
        return answers[path]();
    });
    const press = signIn({
        request: post,
        credentials: (options) => (seen.asked.push(options), credentials()),
        ticket: ticketOf(at),
        home,
        here: () => LOGIN,
        go: (to) => (seen.went.push(to), go()),
        mark: () => {},
        show: (state, fields = {}) => seen.shown.push(fields.seconds ? `${state} ${fields.seconds}` : state),
    });
    return { press, seen };
};
const paths = (seen) => seen.sent.map(([path]) => path);

test('a sign-in with a ticket goes back to the client', async (t) => {
    const { press, seen } = page(t);
    await press();
    assert.deepEqual(seen, {
        sent: [[START, '{}'], [FINISH, JSON.stringify(ASSERTION)], [RESUME, `{"ticket":"${TICKET}"}`]],
        asked: [OPTIONS],
        went: ['https://app.example/cb?code=1'],
        shown: ['waiting', 'checking', 'signed-in'],
    });
});

test('a sign-in without a ticket goes to the home page', async (t) => {
    const { press, seen } = page(t, { at: LOGIN });
    await press();
    assert.deepEqual([paths(seen), seen.went, seen.shown], [[START, FINISH], ['/'], ['waiting', 'checking', 'signed-in']]);
});

test('a sign-in for the code of a device goes back to its page, and one with a ticket still to its client', async (t) => {
    for (const [at, want] of [[LOGIN, '/device'], [HELD, 'https://app.example/cb?code=1']]) {
        const { press, seen } = page(t, { at, home: '/device' });
        await press();
        assert.deepEqual(seen.went, [want]);
    }
});

const ends = [
    ['a start answered busy', { [START]: problem('busy', 503, { 'Retry-After': '1' }) }, 'busy 1'],
    ['a start answered limited', { [START]: problem('limited', 429, { 'Retry-After': '60' }) }, 'limited 60'],
    ['a start without an answer', { [START]: () => Promise.reject(new TypeError('no network')) }, 'unreachable'],
    ['a start answered by a bare 503', { [START]: () => new Response(null, { status: 503 }) }, 'unreachable'],
    ['a start answered with another problem', { [START]: problem('server', 500) }, 'failed'],
    ['an authenticator that is refused', { credentials: named('NotAllowedError') }, 'cancelled'],
    ['an authenticator that gives nothing', { credentials: async () => null }, 'cancelled'],
    ['an authenticator that fails', { credentials: named('SecurityError') }, 'failed'],
    ['a finish answered rejected', { [FINISH]: problem('rejected', 400) }, 'rejected'],
    ['a finish without the cookie of the start', { [FINISH]: problem('cookieless', 400) }, 'cookieless'],
    ['a finish answered busy', { [FINISH]: problem('busy', 503, { 'Retry-After': '1' }) }, 'busy 1'],
];
for (const [what, change, want] of ends) {
    test(`${what} is shown as ${want.split(' ')[0]}`, async (t) => {
        const { press, seen } = page(t, change);
        await press();
        assert.equal(seen.shown.at(-1), want);
        assert.deepEqual(seen.went, []);
        const once = seen.sent.length;
        await press();
        assert.equal(seen.sent.length, 2 * once, 'the button is usable again');
    });
}

for (const location of ['https://app.example/cb?code=1&state=a%20b', 'com.example.app:/cb?code=1', '/account']) {
    test(`the location ${location} is followed`, async (t) => {
        const { press, seen } = page(t, { [RESUME]: json({ location }) });
        await press();
        assert.deepEqual([seen.went, seen.shown.at(-1)], [[new URL(location, LOGIN).href], 'signed-in']);
        await press();
        assert.equal(seen.sent.length, 3, 'nothing is sent once the person is on the way');
    });
}

const stays = [
    ['a javascript: location', json({ location: 'javascript:alert(1)' }), 'failed'],
    ['a javascript: location in other letters', json({ location: ' JaVa\tScript:alert(1)' }), 'failed'],
    ['a data: location', json({ location: 'data:text/html,x' }), 'failed'],
    ['a blob: location', json({ location: 'blob:https://id.example/1' }), 'failed'],
    ['a location that is no string', json({ location: ['https://app.example/cb'] }), 'failed'],
    ['a location that is no URL', json({ location: 'https://' }), 'failed'],
    ['an empty location', json({ location: '' }), 'failed'],
    ['a location that is a fragment', json({ location: '#x' }), 'failed'],
    ['the location of this page with another ticket', json({ location: `/login#ticket=${'B'.repeat(43)}` }), 'failed'],
    ['the whole location of this page', json({ location: LOGIN }), 'failed'],
    ['no location', json({}), 'failed'],
    ['a body that is no object', json(null), 'failed'],
    ['a body that is no JSON', () => new Response('https://app.example/cb'), 'failed'],
    ['a location under another status', () => new Response('{"location":"https://app.example/cb"}', { status: 201 }), 'failed'],
    ['no session', problem('anonymous', 403), 'failed'],
    ['a refused ticket', problem('rejected', 400), 'gone'],
    ['a body the host cannot read', problem('malformed', 400), 'failed'],
    ['a busy host', problem('busy', 503, { 'Retry-After': '1' }), 'busy 1'],
    ['a limit', problem('limited', 429, { 'Retry-After': '60' }), 'limited 60'],
    ['no answer', () => Promise.reject(new TypeError('no network')), 'unreachable'],
];
for (const [what, answer, want] of stays) {
    test(`a resume answered with ${what} is shown as ${want.split(' ')[0]}`, async (t) => {
        const { press, seen } = page(t, { [RESUME]: answer });
        await press();
        assert.deepEqual([paths(seen), seen.went, seen.shown], [[START, FINISH, RESUME], [], ['waiting', 'checking', 'signed-in', want]]);
        await press();
        assert.deepEqual(seen.sent.slice(3), seen.sent.slice(0, 3), 'the button starts a new sign-in that still holds the ticket');
    });
}

test('a browser that refuses to leave is shown as failed', async (t) => {
    const { press, seen } = page(t, { go: () => { throw new DOMException('no', 'SyntaxError'); } });
    await press();
    assert.deepEqual([seen.went.length, seen.shown], [1, ['waiting', 'checking', 'signed-in', 'failed']]);
    await press();
    assert.equal(seen.sent.length, 6, 'the button is usable again');
});

test('a press while a sign-in is under way does nothing', async (t) => {
    const asked = Promise.withResolvers();
    const { press, seen } = page(t, { credentials: () => asked.promise });
    const first = press();
    await press();
    assert.deepEqual([paths(seen), seen.shown], [[START], ['waiting']]);
    asked.resolve(ASSERTION);
    await first;
    assert.deepEqual(paths(seen), [START, FINISH, RESUME]);
});

test('a ticket is 43 characters of base64url and the whole fragment', () => {
    assert.equal(ticketOf(HELD), TICKET);
    for (const hash of ['', '#', `#${TICKET}`, `#ticket=${TICKET}A`, `#ticket=${TICKET.slice(1)}`, `#ticket=${TICKET.slice(1)}.`, `#a=1&ticket=${TICKET}`, `#x#ticket=${TICKET}`, `?ticket=${TICKET}`]) assert.equal(ticketOf(LOGIN + hash), null, hash);
});

test('the fragment is out of the address and of the history once it is read', () => {
    const replaced = [];
    const history = { state: 'kept', replaceState: (...given) => replaced.push(given) };
    const opened = (href) => taken(new URL(href), history);
    assert.equal(opened(`${LOGIN}?a=1#ticket=${TICKET}`), `${LOGIN}?a=1#ticket=${TICKET}`);
    assert.deepEqual(replaced, [['kept', '', '/login?a=1']]);
    assert.equal(opened(LOGIN), LOGIN);
    assert.equal(replaced.length, 1, 'an address without a fragment stays as it is');
});

test('a browser without the JSON forms is not supported', () => {
    const whole = class { static parseRequestOptionsFromJSON() {} toJSON() {} };
    assert.deepEqual([whole, undefined, class { toJSON() {} }, class { static parseRequestOptionsFromJSON() {} }].map(supported), [true, false, false, false]);
});

test('the page has a text for each state but ready', () => {
    const read = (file) => readFileSync(join(import.meta.dirname, '..', file), 'utf8');
    const states = [.../export type State =([^;]*);/.exec(read('script/sign-in.ts'))[1].matchAll(/'([a-z-]+)'/g)].map((m) => m[1]);
    const texts = [...read('pages/login.html').matchAll(/<template id="say-([a-z-]+)">/g)].map((m) => m[1]);
    assert.equal(states.length, 21);
    assert.deepEqual(['ready', ...texts].sort(), states.sort());
});
