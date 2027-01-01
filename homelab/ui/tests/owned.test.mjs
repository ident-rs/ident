import assert from 'node:assert/strict';
import { test } from 'node:test';
import { fixtures, own } from '../fixtures/account.ts';
import { send } from '../script/api.ts';
import { owning, seenOf } from '../script/owned.ts';

const json = (body) => () => new Response(JSON.stringify(body));
const settled = () => new Promise((done) => setTimeout(done, 20));
const OWN = { id: own.id, username: own.username, email: own.email, name: own.name, role: 'admin', passkeys: own.passkeys, pair: true, codes_left: 8, codes_made: 1_790_000_000 };
const ACCOUNT = { 'GET /api/v1/account': json(OWN), 'GET /api/v1/account/sessions': json({ sessions: own.sessions.map(({ passkey, ...one }) => ({ ...one, ...(passkey && { passkey }) })) }), 'GET /api/v1/account/consents': json({ consents: [] }) };

const page = async (t, { answers = {}, copies = true } = {}) => {
    const sent = [];
    const host = { ...ACCOUNT, ...answers };
    t.mock.method(globalThis, 'fetch', async (path, { method }) => (sent.push(`${method} ${path}`), (host[`${method} ${path}`] ?? (() => Promise.reject(new TypeError('no network'))))()));
    let now = null;
    const copied = [];
    const copy = async (text) => { if (!copies) throw new Error('no'); copied.push(text); };
    const presses = owning({ request: send, created: async () => ({}), asserted: async () => ({}), able: true, draw: (seen) => (now = seen), go: () => {}, copy });
    await presses.load();
    return { ...presses, sent, copied, get now() { return now; } };
};

test('each state but those that only open a part says something', () => {
    const quiet = Object.entries(fixtures).filter(([state, shown]) => seenOf(null, state, shown).told === null).map(([state]) => state);
    assert.deepEqual(quiet.sort(), ['ask', 'codes', 'device', 'key', 'prove', 'ready']);
    assert.deepEqual(seenOf(null, 'some', fixtures.some).told, { is: 'wrong', text: 'Sessions that could not be ended: 1. Try again.' });
    assert.deepEqual(['working', 'waiting', 'named', 'left', 'breached'].map((state) => seenOf(null, state, fixtures[state]).told.is), ['working', 'done', 'done', 'done', 'wrong']);
});

test('a question stands over the account, and Cancel leaves everything as it is', async (t) => {
    const here = await page(t);
    const sent = here.sent.length;
    here.act({ does: 'remove', id: own.passkeys[1].id, label: 'Key in the drawer' });
    await settled();
    assert.deepEqual([here.now.view, here.now.under, here.now.asked.id], ['ask', 'account', own.passkeys[1].id]);
    here.no();
    assert.deepEqual([here.now.view, here.now.asked, here.now.told, here.sent.length], ['account', null, null, sent]);
});

test('what runs is not closed away, and says so in the question', async (t) => {
    const late = Promise.withResolvers();
    const here = await page(t, { answers: { 'DELETE /api/v1/account/pair': () => late.promise } });
    here.act({ does: 'unpair' });
    await settled();
    void here.yes('');
    here.no();
    assert.deepEqual([here.now.view, here.now.told.text, here.now.going], ['ask', 'Working.', true]);
    late.resolve(new Response(null, { status: 204 }));
    await settled();
    assert.deepEqual([here.now.view, here.now.told, here.now.going], ['account', { is: 'done', text: 'Password removed.' }, false]);
});

test('what is shown only once stays while it is copied, and is gone with its view or with the page', async (t) => {
    for (const copies of [true, false]) {
        const here = await page(t, { copies });
        for (const [state, what, text, said] of [['key', 'key', 'JBSW', ['Key copied.', 'Copying did not work. Type the key into your app.']], ['device', 'link', 'https://x', ['Link copied.', 'Copying did not work. Select the link and copy it.']], ['codes', 'codes', 'A\nB', ['Codes copied.', 'Copying did not work. Print the codes, or write them down.']]]) {
            here.show(state, fixtures[state]);
            const { once } = here.now;
            assert.ok(once[what].length > 0, state);
            here.copy(what, text);
            await settled();
            assert.deepEqual([here.now.once, here.now.told.text, here.now.under], [once, said[copies ? 0 : 1], 'account'], state);
            here.forget();
            assert.deepEqual([here.now.once, here.now.keeps], [{ key: '', uri: '', link: '', codes: [] }, false], 'left');
            here.show(state, fixtures[state]);
            await here.load();
            assert.deepEqual([here.now.view, here.now.once.codes.length + here.now.once.key.length + here.now.once.link.length], ['account', 0], state);
        }
        t.mock.restoreAll();
    }
});

test('the field that is wrong is known, and what is typed stays there alone and while it is sent', () => {
    const of = (state, shown = fixtures[state]) => { const { wrong, keeps } = seenOf(null, state, shown); return [wrong, keeps]; };
    assert.deepEqual([of('check'), of('breached'), of('miscoded'), of('unmatched'), of('working'), of('added')], [['to', true], ['password', false], ['otp', false], ['own-password', false], [undefined, true], [undefined, false]]);
    assert.deepEqual(of('check', { own, asked: null, fields: { at: 'name' } }), ['name', true]);
    assert.deepEqual(of('check', { own, asked: null, fields: {} }), ['label', true]);
});
