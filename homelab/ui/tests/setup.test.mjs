import assert from 'node:assert/strict';
import { test } from 'node:test';
import { supported } from '../script/ceremony.ts';
import { founding, settingUp, tokenOf } from '../script/found.ts';
import { faults, isLine, tidy } from '../script/names.ts';
import { post, saysOf, states } from './single.mjs';

const SETUP = '/api/v1/setup';
const START = '/api/v1/enrol/passkey/start';
const FINISH = '/api/v1/enrol/passkey/finish';
const TOKEN = 'Az09-_'.repeat(8).slice(0, 43);
const ADA = { username: 'ada', email: 'ada@id.example', name: 'Ada Lovelace' };
const OPTIONS = { challenge: 'AAAA', user: { name: 'ada' } };
const MADE = { id: 'BBBB', type: 'public-key' };
const CODES = ['AAAAAA-BBBBBB', 'CCCCCC-DDDDDD'];

const json = (body) => () => new Response(JSON.stringify(body));
const problem = (slug, status, headers) => () => new Response(JSON.stringify({ type: `https://ident.rs/problem/${slug}`, title: 'A title', status }), { status, headers });
const silent = () => Promise.reject(new TypeError('no network'));
const unlogged = () => new Response(JSON.stringify({ type: 'https://ident.rs/problem/full', title: 'A title', status: 409, reason: 'log', detail: 'A text.' }), { status: 409 });
const named = (name) => () => Promise.reject(new DOMException('no', name));

const page = (t, { token = TOKEN, credentials = async () => MADE, ...host } = {}) => {
    const answers = { [SETUP]: json({ username: 'ada' }), [START]: json(OPTIONS), [FINISH]: json({ codes: CODES }), ...host };
    const seen = { sent: [], asked: [], marked: [], shown: [] };
    t.mock.method(globalThis, 'fetch', async (path, { body }) => {
        seen.sent.push([path, body]);
        return answers[path]();
    });
    const presses = founding(token, {
        known: '',
        request: post,
        credentials: (options) => (seen.asked.push(options), credentials()),
        mark: (wrong) => seen.marked.push(wrong),
        keep: () => false,
        show: (state, fields = {}) => seen.shown.push([state, ...Object.values(fields).filter(Boolean)].join(' ')),
    });
    return { ...presses, seen };
};

test('a founding sends the token once, makes the passkey and shows the codes', async (t) => {
    const { found, passkey, seen } = page(t);
    await found({ username: ' ada ', email: 'ada@ID.example ', name: 'Ada Lovelace' });
    await passkey(' My passkey ');
    assert.deepEqual(seen, {
        sent: [[SETUP, JSON.stringify({ token: TOKEN, ...ADA })], [START, '{}'], [FINISH, JSON.stringify({ label: 'My passkey', response: MADE })]],
        asked: [OPTIONS],
        marked: [[], []],
        shown: ['sending', 'founded ada', 'waiting', 'checking', `codes ${CODES.join(' ')}`],
    });
    await found(ADA);
    assert.deepEqual([seen.sent.length, seen.shown.at(-1)], [3, 'unlinked'], 'the token is forgotten');
});

test('names the host would refuse are marked and not sent', async (t) => {
    const { found, passkey, seen } = page(t);
    await found({ username: 'Ada', email: 'ada', name: ' ' });
    await passkey('');
    assert.deepEqual(seen, { sent: [], asked: [], marked: [['username', 'email', 'name'], ['label']], shown: ['check', 'check'] });
});

const setups = [
    ['gone', problem('gone', 410), 'gone'],
    ['malformed', problem('malformed', 400), 'malformed'],
    ['busy', problem('busy', 503, { 'Retry-After': '1' }), 'busy 1'],
    ['limited', problem('limited', 429, { 'Retry-After': '60' }), 'limited 60'],
    ['rejected', problem('rejected', 400), 'failed'],
    ['a refused origin', problem('origin', 403), 'failed'],
    ['a bare 503', () => new Response(null, { status: 503 }), 'unreachable'],
    ['nothing', silent, 'unreachable'],
];
for (const [what, answer, want] of setups) {
    test(`a setup answered with ${what} is shown as ${want.split(' ')[0]}`, async (t) => {
        const { found, seen } = page(t, { [SETUP]: answer });
        await found(ADA);
        assert.deepEqual(seen.shown, ['sending', want]);
        await found(ADA);
        assert.deepEqual(seen.sent[1], seen.sent[0], 'the button sends the same token again');
    });
}

const enrolments = [
    ['a start answered gone', { [START]: problem('gone', 410) }, 'ended'],
    ['a start without the cookies', { [START]: problem('cookieless', 400) }, 'cookieless'],
    ['a start answered malformed', { [START]: problem('malformed', 400) }, 'failed'],
    ['a start without an answer', { [START]: silent }, 'unreachable'],
    ['a device that is refused', { credentials: named('NotAllowedError') }, 'cancelled'],
    ['a device that gives nothing', { credentials: async () => null }, 'cancelled'],
    ['a device that holds a passkey already', { credentials: named('InvalidStateError') }, 'known'],
    ['a device that fails', { credentials: named('SecurityError') }, 'failed'],
    ['a finish answered gone', { [FINISH]: problem('gone', 410) }, 'unkept'],
    ['a finish answered rejected', { [FINISH]: problem('rejected', 400) }, 'rejected'],
    ['a finish without an answer', { [FINISH]: silent }, 'lost'],
    ['a finish without room for the passkey', { [FINISH]: problem('full', 409) }, 'full'],
    ['a finish that the history has no room for', { [FINISH]: unlogged }, 'spent'],
    ['a finish answered malformed', { [FINISH]: problem('malformed', 400) }, 'failed'],
    ['a finish answered limited', { [FINISH]: problem('limited', 429, { 'Retry-After': '60' }) }, 'limited 60'],
    ['a finish without codes', { [FINISH]: json({}) }, 'done'],
    ['a finish with an empty set', { [FINISH]: json({ codes: [] }) }, 'lost'],
    ['a finish with a code that is no text', { [FINISH]: json({ codes: ['A', 1] }) }, 'lost'],
    ['a finish with a code of two words', { [FINISH]: json({ codes: ['A B'] }) }, 'lost'],
];
for (const [what, change, want] of enrolments) {
    test(`${what} is shown as ${want.split(' ')[0]}`, async (t) => {
        const { passkey, seen } = page(t, { token: null, ...change });
        await passkey('My passkey');
        assert.equal(seen.shown.at(-1), want);
        const once = seen.sent.length;
        await passkey('My passkey');
        assert.equal(seen.sent.length, 2 * once, 'the button is usable again');
    });
}

test('a press while another is under way does nothing', async (t) => {
    const asked = Promise.withResolvers();
    const { passkey, seen } = page(t, { credentials: () => asked.promise });
    const first = passkey('One');
    await passkey('Two');
    await new Promise(setImmediate);
    assert.deepEqual([seen.sent, seen.shown, seen.marked], [[[START, '{}']], ['waiting', 'waiting ada'], [[]]]);
    asked.resolve(MADE);
    await first;
    assert.equal(seen.sent.length, 2);
});

test('a token is 43 characters of base64url and the whole fragment', () => {
    const at = 'https://id.example/setup';
    assert.equal(tokenOf(`${at}#${TOKEN}`), TOKEN);
    for (const rest of ['', '#', `#token=${TOKEN}`, `#${TOKEN}A`, `#${TOKEN.slice(1)}`, `#${TOKEN.slice(1)}.`, `?${TOKEN}`]) assert.equal(tokenOf(at + rest), null, rest);
});

test('the names are judged as homelab/ident-accounts/src/names.rs judges them', () => {
    const wrong = (change) => faults({ ...ADA, ...change });
    for (const username of ['a', 'a-_9', 'a.b', 'a.b-c.d', 'a'.repeat(32), `${'a.'.repeat(15)}aa`]) assert.deepEqual(wrong({ username }), [], username);
    for (const username of ['', 'A', '9a', '-a', '.a', 'a.', 'a..b', 'a b', 'a'.repeat(33), `${'a.'.repeat(16)}a`]) assert.deepEqual(wrong({ username }), ['username'], username);
    const long = `a@${`${'b'.repeat(61)}.`.repeat(4)}`;
    for (const email of ['a@b', "o'x+1/2.y@a-b.example", `${'a'.repeat(64)}@b.c`, `a@${'b'.repeat(63)}.c`, `${long}cccc`]) assert.deepEqual(wrong({ email }), [], email);
    for (const email of ['', 'a', '@b', 'a@', 'a@b@c', '.a@b', 'a..b@c', 'a@-b', 'a@b-', 'a@b..c', 'a@B', 'a b@c', `${'a'.repeat(65)}@b`, `a@${'b'.repeat(64)}`, `${long}ccccc`]) assert.deepEqual(wrong({ email }), ['email'], email);
    const cat = String.fromCodePoint(0x1f408);
    for (const text of ['a', '\u00e9 \u5b57', cat.repeat(64)]) assert.equal(isLine(text), true, text);
    for (const text of ['', 'a\tb', 'a\u007f', 'a\u009f', cat.repeat(65)]) assert.equal(isLine(text), false, JSON.stringify(text));
    assert.deepEqual(tidy({ username: ' Ada', email: ' Ada@ID.Example ', name: ' A  B ' }), { username: 'Ada', email: 'Ada@id.example', name: 'A  B' });
});

test('a browser without the JSON forms of a registration and of a sign-in is not supported', () => {
    const whole = class { static parseCreationOptionsFromJSON() {} static parseRequestOptionsFromJSON() {} toJSON() {} };
    assert.deepEqual([whole, undefined, class { toJSON() {} }, class { static parseCreationOptionsFromJSON() {} toJSON() {} }, class { static parseRequestOptionsFromJSON() {} toJSON() {} }].map(supported), [true, false, false, false, false]);
});

test('the setup page says how to get a new link wherever it asks for one', async (t) => {
    const { fixtures } = await import('../fixtures/setup.ts');
    const says = saysOf(await states(t, 'setup', settingUp, fixtures));
    for (const state of ['cookieless', 'gone', 'ended', 'unkept', 'unseen', 'replaced']) assert.match(says[state], /new .*: run ident cloudflare deploy --new-link, or ask the person who gave you the link\.$/, state);
});
