import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { fixtures } from '../fixtures/device.ts';
import { send } from '../script/api.ts';
import { allowing, codeOf, minutes, questionOf, typing } from '../script/user-code.ts';
import { saysOf, states, wordsOf } from './single.mjs';

const read = (file) => readFileSync(join(import.meta.dirname, '..', file), 'utf8');
const ACCOUNT = 'GET /api/v1/account';
const VERIFY = 'POST /api/v1/device/verify';
const APPROVE = 'POST /api/v1/device/approve';
const START = 'POST /api/v1/login/passkey/start';
const PROOF = 'POST /api/v1/step-up/passkey';
const OWN = { id: 'id-ada', username: 'ada', name: 'Ada Lovelace', role: 'member', passkeys: [{ id: 'one', label: 'Phone', added: 1 }], pair: false };
const TICKET = 'Az09-_'.repeat(8).slice(0, 43);
const ASKED = { ticket: TICKET, client_id: 'tv', scope: 'offline_access openid', started: 1000, expires: 1600 };
const TYPED = `${VERIFY} {"user_code":"BCDFGHJK"}`;
const YES = `${APPROVE} {"ticket":"${TICKET}","client_id":"tv","scope":"offline_access openid"}`;
const NO = `${APPROVE} {"ticket":"${TICKET}"}`;

const json = (body) => () => new Response(JSON.stringify(body));
const done = () => new Response(null, { status: 204 });
const silent = () => Promise.reject(new TypeError('no network'));
const problem = (slug, status, headers) => () => new Response(JSON.stringify({ type: `https://ident.rs/problem/${slug}`, title: 'A title', status }), { status, headers });
const STALE = problem('step-up', 403);
const ONLY = () => new Response(JSON.stringify({ type: 'https://ident.rs/problem/step-up', title: 'A title', status: 403, reason: 'passkey', detail: 'Words.' }), { status: 403 });
const settled = () => new Promise((then) => setTimeout(then, 20));

const page = async (t, answers = {}) => {
    const host = { [ACCOUNT]: json(OWN), [VERIFY]: json(ASKED), [APPROVE]: done, [START]: json({}), [PROOF]: json({}), ...answers };
    const seen = { sent: [], named: new Set(), shown: [], went: [], last: null };
    t.mock.method(globalThis, 'fetch', async (path, { method, headers, body }) => {
        if (method !== 'GET') seen.named.add(headers['Ident-Account']);
        seen.sent.push([method, path, body].filter(Boolean).join(' '));
        const next = host[`${method} ${path}`];
        return (Array.isArray(next) ? (next.length > 1 ? next.shift() : next[0]) : next)();
    });
    const presses = typing({
        request: send,
        asserted: async () => ({ made: 'assertion' }),
        show: (state, shown) => (seen.shown.push([state, ...Object.values(shown.fields).filter(Boolean)].join(' ')), (seen.last = shown)),
        go: (to) => seen.went.push(to),
    });
    await presses.load();
    const [sent, shown] = [seen.sent.length, seen.shown.length];
    return { ...presses, seen, since: () => ({ sent: seen.sent.slice(sent), shown: seen.shown.slice(shown) }) };
};

test('a code is read however it is typed, and nothing else is one', () => {
    for (const typed of ['BCDF-GHJK', 'bcdfghjk', ' b c d f - g h j k ', 'BCDF–GHJK.']) assert.equal(codeOf(typed), 'BCDFGHJK', typed);
    for (const typed of ['', 'BCDF-GHJ', 'BCDF-GHJKL', 'BCDF-GHJA', 'BCDF-GHJY', 'BCDF-GHJ8', 'BCDF-GHJÇ']) assert.equal(codeOf(typed), '', typed);
});

test('the page reads its own address nowhere, and fills in no code', () => {
    assert.doesNotMatch(read('script/user-code.ts') + read('screens/device.tsx'), /\b(?:href|search|hash|URL|taken|localStorage|sessionStorage)\b|\blocation\b/);
    assert.match(read('screens/device.tsx'), /\[code, set\] = useState\(''\)/);
});

test('before a press the page only reads who is signed in, and somebody signed out signs in first', async (t) => {
    const { seen } = await page(t);
    assert.deepEqual([seen.sent, seen.shown, seen.went], [[ACCOUNT], ['loading', 'ready'], []]);
    const out = await page(t, { [ACCOUNT]: problem('anonymous', 403) });
    assert.deepEqual([out.seen.sent, out.seen.went, out.seen.last.me], [[ACCOUNT], ['/login?device'], null]);
    const cut = await page(t, { [ACCOUNT]: silent });
    assert.deepEqual([cut.seen.shown.at(-1), cut.seen.went], ['unread', []]);
});

for (const [what, allow, body, end] of [['yes', true, YES, 'allowed'], ['no', false, NO, 'denied']]) {
    test(`a code leads to its question, and a ${what} is sent with the values of the question, for the account in sight`, async (t) => {
        const { type, answer, seen, since } = await page(t);
        await type('bcdf ghjk');
        assert.deepEqual([since(), seen.last.question.client], [{ sent: [TYPED], shown: ['sending', 'question'] }, 'tv']);
        await answer(allow);
        assert.deepEqual(since(), { sent: [TYPED, body], shown: ['sending', 'question', 'sending', end] });
        assert.deepEqual([seen.last.question, [...seen.named]], [null, ['id-ada']]);
        await answer(true);
        assert.equal(since().sent.length, 2, 'an answered question is not answered again');
    });
}

test('a double press sends once, and so does the other button after the first', async (t) => {
    const held = Promise.withResolvers();
    const { type, answer, since } = await page(t, { [APPROVE]: () => held.promise });
    await Promise.all([type('BCDFGHJK'), type('BCDFGHJK')]);
    const first = answer(false);
    await answer(true);
    held.resolve(done());
    await first;
    assert.deepEqual(since().sent, [TYPED, NO]);
});

test('what is no code is not sent', async (t) => {
    const { type, since } = await page(t);
    await type('ABCD-EFGH');
    assert.deepEqual(since(), { sent: [], shown: ['mistyped'] });
});

const REFUSALS = [
    ['a code that waits for no answer', problem('missing', 404), 'missing', 'missing', false],
    ['an application that is not for the person', problem('forbidden', 403), 'forbidden', 'forbidden', false],
    ['another session or none', problem('anonymous', 403), 'signed-out', 'signed-out', false],
    ['what the host does not take', problem('rejected', 400), 'stranger', 'over', false],
    ['a limit', problem('limited', 429, { 'Retry-After': '60' }), 'limited 60', 'limited 60', true],
    ['a busy host', problem('busy', 503), 'busy', 'busy', true],
    ['no answer', silent, 'unreachable', 'lost', true],
    ['a fault of the host', problem('server', 500), 'failed', 'failed', false],
];
for (const [what, answer, typed, answered, stays] of REFUSALS) {
    test(`${what} is told at the code and at the question`, async (t) => {
        const first = await page(t, { [VERIFY]: answer });
        await first.type('BCDFGHJK');
        assert.deepEqual([first.seen.shown.at(-1), first.seen.last.question], [typed, null]);
        const second = await page(t, { [APPROVE]: answer });
        await second.type('BCDFGHJK');
        await second.answer(true);
        assert.deepEqual([second.seen.shown.at(-1), second.seen.last.question !== null], [answered, stays]);
    });
}

test('an old login is confirmed in place, and then the same request goes again, once', async (t) => {
    const { type, answer, prove, seen, since } = await page(t, { [VERIFY]: [STALE, json(ASKED)], [APPROVE]: STALE });
    const typed = type('BCDFGHJK');
    await settled();
    assert.deepEqual([seen.shown.at(-1), seen.last.proving], ['prove', true]);
    await prove();
    await typed;
    assert.deepEqual([since().sent, seen.last.proving], [[TYPED, `${START} {}`, `${PROOF} {"made":"assertion"}`, TYPED], false]);
    const said = answer(true);
    await settled();
    assert.deepEqual([seen.shown.at(-1), seen.last.question.client], ['prove', 'tv']);
    await prove();
    await said;
    assert.deepEqual([since().sent.filter((one) => one === YES).length, seen.shown.at(-1)], [2, 'failed']);
});

test('an application that takes a passkey only asks for it, also after a password, and the same request goes again', async (t) => {
    const PAIR = 'POST /api/v1/step-up/pair';
    const both = json({ ...OWN, pair: true });
    for (const [refusals, want] of [[[ONLY], ['passkey']], [[STALE, ONLY], ['prove', 'passkey']]]) {
        const { type, prove, seen, since } = await page(t, { [ACCOUNT]: both, [PAIR]: json({}), [VERIFY]: [...refusals, json(ASKED)] });
        void type('BCDFGHJK');
        for (const state of want) {
            await settled();
            assert.deepEqual([seen.shown.at(-1), seen.last.proving, seen.last.passkey], [state, true, state === 'passkey']);
            await prove(state === 'prove' ? { password: 'twelve chars', code: '123456' } : undefined);
        }
        await settled();
        assert.deepEqual([since().sent.filter((one) => one === TYPED).length, seen.shown.at(-1)], [refusals.length + 1, 'question']);
    }
    const { type, prove, seen } = await page(t, { [VERIFY]: ONLY });
    void type('BCDFGHJK');
    await settled();
    await prove();
    await settled();
    assert.equal(seen.shown.at(-1), 'failed', 'a passkey that is asked for again is a fault');
});

test('whoever has no passkey is told so, and is asked for nothing', async (t) => {
    const { type, answer, since, seen } = await page(t, { [ACCOUNT]: json({ ...OWN, passkeys: [], pair: true }), [APPROVE]: ONLY });
    await type('BCDFGHJK');
    void answer(true);
    await settled();
    assert.deepEqual([since().sent, seen.shown.at(-1), seen.last.proving], [[TYPED, YES], 'no-passkey', false]);
});

test('a confirmation that is given up sends nothing, and the question stays', async (t) => {
    const { type, answer, no, seen, since } = await page(t, { [APPROVE]: STALE });
    await type('BCDFGHJK');
    const said = answer(true);
    await settled();
    no();
    await said;
    assert.deepEqual([since().sent, seen.shown.at(-1), seen.last.proving, seen.last.question.client], [[TYPED, YES], 'unproven', false, 'tv']);
});

test('a question that cannot be read whole is none', () => {
    assert.deepEqual(questionOf({ ...ASKED, resource: 'https://api.example' }), { ticket: TICKET, client: 'tv', name: '', scope: 'offline_access openid', resource: 'https://api.example', started: 1000, expires: 1600 });
    assert.equal(questionOf(ASKED).resource, '');
    assert.equal(questionOf({ ...ASKED, client_name: 'The television' }).name, 'The television');
    for (const broken of [null, {}, { ...ASKED, client_id: 'a tv' }, { ...ASKED, client_id: '\u202Evt' }, { ...ASKED, scope: '' }, { ...ASKED, client_name: 'a\nb' }, { ...ASKED, started: 'now' }, { ...ASKED, resource: 1 }, { ...ASKED, ticket: undefined }]) assert.equal(questionOf(broken), null, JSON.stringify(broken));
});

test('the age of a code is in whole minutes, and a wrong clock makes it no nonsense', () => {
    for (const [now, want] of [[1000, 0], [1059, 0], [1060, 1], [1599, 9], [0, 0], [99_999, 10]]) assert.equal(minutes(questionOf(ASKED), now), want, String(now));
});

test('the page says each state but those that only open a part', async (t) => {
    const all = await states(t, 'device', allowing, fixtures);
    for (const [state, said] of Object.entries(saysOf(all))) assert.equal(said === '', ['ready', 'question', 'prove'].includes(state), `${state}: ${said}`);
    assert.match(wordsOf(all.forbidden.html), /^This application is not open to ada\./);
    assert.match(wordsOf(all.question.html), /Sign in a device as ada\?.*The device asked 2 minutes ago, to:.*No Yes, sign it in$/);
});
