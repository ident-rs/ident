import assert from 'node:assert/strict';
import { test } from 'node:test';
import { consenting, deciding, described, questionOf, ticketOf } from '../script/decision.ts';
import { called } from '../script/resume.ts';
import { drawing, opened, post, saysOf, states, wordsOf } from './single.mjs';

const TICKET = 'Az09-_'.repeat(8).slice(0, 43);
const PAGE = 'https://id.example/consent';
const HELD = `${PAGE}#ticket=${TICKET}`;
const ASKED = { client_id: 'notes-app', scope: 'openid email', remember: true };
const ONCE = { allow: true, remember: false };
const DENY = { allow: false, remember: false };

const json = (body) => () => new Response(JSON.stringify(body));
const problem = (slug, status, headers) => () => new Response(JSON.stringify({ type: `https://ident.rs/problem/${slug}`, title: 'A title', status }), { status, headers });

const page = (t, answer = json({ location: 'https://app.example/cb?code=1' }), go = () => {}) => {
    const seen = { sent: [], went: [], shown: [] };
    t.mock.method(globalThis, 'fetch', async (path, { body }) => {
        seen.sent.push([path, body]);
        return answer();
    });
    const press = deciding(questionOf(TICKET, ASKED), {
        request: post,
        here: () => PAGE,
        go: (to) => (seen.went.push(to), go()),
        show: (state, fields = {}) => seen.shown.push(fields.seconds ? `${state} ${fields.seconds}` : state),
    });
    return { press, seen };
};

for (const [what, decision, body] of [
    ['allows once', ONCE, `{"ticket":"${TICKET}","scope":"openid email"}`],
    ['allows and is remembered', { allow: true, remember: true }, `{"ticket":"${TICKET}","scope":"openid email","remember":true}`],
    ['refuses', DENY, `{"ticket":"${TICKET}"}`],
    ['refuses with the box ticked', { allow: false, remember: true }, `{"ticket":"${TICKET}"}`],
]) {
    test(`a person who ${what} sends exactly that and goes back to the client`, async (t) => {
        const { press, seen } = page(t);
        await press(decision);
        assert.deepEqual(seen, { sent: [['/api/v1/consent', body]], went: ['https://app.example/cb?code=1'], shown: ['sending', 'sent'] });
        await press(DENY);
        assert.equal(seen.sent.length, 1, 'nothing is sent once the person is on the way');
    });
}

test('a double click sends one decision, and so does the other button after the first', async (t) => {
    const answered = Promise.withResolvers();
    const { press, seen } = page(t, () => answered.promise);
    const first = press(ONCE);
    await press(ONCE);
    await press(DENY);
    assert.deepEqual(seen.shown, ['sending']);
    answered.resolve(json({ location: 'https://app.example/cb?code=1' })());
    await first;
    assert.deepEqual(seen.sent, [['/api/v1/consent', `{"ticket":"${TICKET}","scope":"openid email"}`]]);
});

for (const [what, answer, want] of [
    ['a ticket that is expired, spent or of another account', problem('rejected', 400), 'gone'],
    ['a session that ended', problem('anonymous', 403), 'signed-out'],
    ['a body the host cannot read', problem('malformed', 400), 'failed'],
    ['a fault of the host', problem('server', 500), 'failed'],
    ['a busy host', problem('busy', 503, { 'Retry-After': '1' }), 'busy 1'],
    ['a limit', problem('limited', 429, { 'Retry-After': '60' }), 'limited 60'],
    ['no answer', () => Promise.reject(new TypeError('no network')), 'unreachable'],
    ['a location that runs', json({ location: 'javascript:alert(1)' }), 'failed'],
    ['the location of this page', json({ location: HELD }), 'failed'],
]) {
    test(`${what} is shown as ${want.split(' ')[0]}`, async (t) => {
        const { press, seen } = page(t, answer);
        await press(ONCE);
        assert.deepEqual([seen.went, seen.shown], [[], ['sending', want]]);
        await press(DENY);
        assert.equal(seen.sent.length, 2, 'the buttons are usable again');
    });
}

test('a browser that refuses to leave is shown as failed', async (t) => {
    const { press, seen } = page(t, undefined, () => { throw new DOMException('no', 'SyntaxError'); });
    await press(ONCE);
    assert.deepEqual(seen.shown, ['sending', 'failed']);
});

test('only a bare ticket fragment is accepted, never client fields in the address', () => {
    assert.equal(ticketOf(HELD), TICKET);
    const broken = [
        '',
        '#',
        `#${TICKET}`,
        `#ticket=${TICKET.slice(1)}`,
        `#ticket=${TICKET}A`,
        `#ticket=${TICKET}&client_id=notes-app&scope=openid`,
        `#ticket=${TICKET}&client_name=Notes`,
        `#ticket=${TICKET}&more=1`,
        `#x#ticket=${TICKET}`,
        `?ticket=${TICKET}`,
    ];
    for (const hash of broken) assert.equal(ticketOf(PAGE + hash), null, hash);
});

test('the question is read from the host answer, and a name with markup stays its text', () => {
    assert.deepEqual(questionOf(TICKET, ASKED), { ticket: TICKET, client: 'notes-app', name: '', alike: '', scope: 'openid email', resource: '', remember: '' });
    assert.equal(questionOf(TICKET, { client_id: 'notes-app', scope: 'openid' }).remember, 'no');
    const full = { client_id: '<img/src=x>&scope=openid', client_name: "Mum's <b> nötes&", alike: true, scope: 'openid a&b', resource: 'https://api.example/v1', remember: true };
    assert.deepEqual(questionOf(TICKET, full), { ticket: TICKET, client: '<img/src=x>&scope=openid', name: "Mum's <b> nötes&", alike: 'yes', scope: 'openid a&b', resource: 'https://api.example/v1', remember: '' });
    assert.deepEqual(questionOf(TICKET, { client_id: 'notes-app', client_name: 'Notes' }), { ticket: TICKET, client: 'notes-app', name: 'Notes', alike: '', scope: '', resource: '', remember: 'no' });
    for (const bad of [
        null,
        {},
        { client_id: '' },
        { client_id: 'notes app' },
        { client_id: '\u202Eapp' },
        { client_id: 'notes-app', client_name: '' },
        { client_id: 'notes-app', client_name: 'a\nb' },
        { client_id: 'notes-app', client_name: 'n'.repeat(65) },
        { client_id: 'notes-app', scope: 'openid  email' },
        { client_id: 'notes-app', resource: 'https://api.example/v1' },
        { client_id: 'notes-app', scope: 'openid', resource: 'a\nb' },
    ]) {
        assert.equal(questionOf(TICKET, bad), null, JSON.stringify(bad));
    }
});

test('an application is called by its name with its client_id beside it, or by that alone', () => {
    assert.deepEqual(called('notes-app', 'Notes'), { client: 'Notes', beside: '(notes-app)' });
    // the characters of Unicode's Bidi_Control
    assert.deepEqual(called('evil-app', '\u2066Family\u061C\u200E\u200F \u202A\u202B\u202C\u202Dphotos\u2067\u2068\u2069\u202E'), { client: 'Family photos', beside: '(evil-app)' });
    for (const name of ['', 'notes-app', '\u202E', '\u2069notes-app']) assert.deepEqual(called('notes-app', name), { client: 'notes-app', beside: '' });
});

test('the scopes begin with who the person is and end with the access that stays, and one without words is shown by its name', () => {
    assert.deepEqual(described('offline_access email notes.read openid other'), [
        { name: 'openid', scope: 'openid' },
        { name: 'email', scope: 'email' },
        { name: 'other', scope: 'notes.read' },
        { name: 'other', scope: 'other' },
        { name: 'offline_access', scope: 'offline_access' },
    ]);
});

test('the page says each state but ready, with a box that is off and two buttons that differ in name alone', async (t) => {
    const { fixtures } = await import('../fixtures/consent.ts');
    const all = await states(t, 'consent', consenting, fixtures);
    for (const [state, said] of Object.entries(saysOf(all))) assert.equal(said === '', ['ready', 'closed'].includes(state), `${state}: ${said}`);
    const { html } = all.ready;
    assert.match(html, /role="checkbox"[^>]*aria-checked="false"/);
    const buttons = [...html.matchAll(/<button([^>]*)>([^<]*)</g)];
    assert.deepEqual(buttons.map((one) => one[2]), ['Do not allow', 'Allow']);
    assert.equal(buttons[0][1], buttons[1][1]);
    assert.match(all.closed.html, />Go back</);
    assert.doesNotMatch(all.closed.html, />Allow</);
});

test('the page asks the host for the question and who is signed in, and refuses an unknown ticket', async (t) => {
    const sent = [];
    t.mock.method(globalThis, 'fetch', async (path, init = {}) => {
        sent.push([init.method ?? 'GET', path, init.body]);
        if (path === '/api/v1/consent/question') return json(ASKED)();
        return json({ username: 'ben' })();
    });
    const { load, seen } = opened(t, HELD);
    const { draw } = await drawing('consent');
    const one = await load(consenting);
    assert.deepEqual(sent, [
        ['POST', '/api/v1/consent/question', JSON.stringify({ ticket: TICKET })],
        ['GET', '/api/v1/account', null],
    ]);
    assert.match(wordsOf(draw(one.seen)), /You are signed in as ben\./);
    one.presses.open(`${PAGE}#main`);
    assert.equal(seen.loads, 0);
    one.presses.open(HELD.replace(TICKET, TICKET.replace('A', 'B')));
    assert.equal(seen.loads, 1);
});

test('a rejected ticket shows gone without showing any account or application', async (t) => {
    const sent = [];
    t.mock.method(globalThis, 'fetch', async (path) => {
        sent.push(path);
        return problem('rejected', 400)();
    });
    const { load } = opened(t, HELD);
    const { draw } = await drawing('consent');
    const one = await load(consenting);
    assert.deepEqual(sent, ['/api/v1/consent/question']);
    assert.equal(one.seen.said.state, 'gone');
    assert.equal(one.seen.asked, null);
    assert.doesNotMatch(wordsOf(draw(one.seen)), /You are signed in as/);
});
