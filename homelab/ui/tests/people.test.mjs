import assert from 'node:assert/strict';
import { test } from 'node:test';
import { applications, fixtures, me, people } from '../fixtures/admin.ts';
import { send } from '../script/api.ts';
import { found } from '../script/listed.ts';
import { linesOf, NOTHING, without } from '../script/invitees.ts';
import { looked, lookIn } from '../script/look.ts';
import { linkOf } from '../script/own.ts';
import { ACTIONS, EVENTS, toldOf } from '../script/past.ts';
import { backupOf, dayOf, endOf, hasJoined, hashOf, isOver, LIST, pageOf, personOf, placeOf } from '../script/people.ts';
import { backupSays, calledIn, copiedFrom, draftIn, entered, follow, isLastAdmin, KINDS, LEFT, listedOf, lockedWord, questionOf, seenWord, statusMore, textOf, WORDS } from '../script/peopled.ts';
import { peopling } from '../script/peopling.ts';
import { linkOf as taken } from '../script/redeem.ts';
import { TOLD } from '../script/told.ts';
import { answered, host } from './people-host.mjs';

const U = '/api/v1/admin/users';
const [ADA, GRACE, ALAN, MARY, EMMY] = people;
const LINK = '/link#BwcHBwcHBwcHBwcHBwcHBw.q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s';
const problem = (kind, status, more = {}, headers = {}) => ({ status, headers, body: { type: `https://ident.rs/problem/${kind}`, title: 'A title', status, ...more } });
const ENDED = problem('anonymous', 403);
const STALE = problem('step-up', 403);
const SPENT = problem('full', 409, { reason: 'log', detail: 'A text.' });
const SESSIONS = [{ id: 'one', created: 1, last_seen: 2, auth_time: 1, method: 'passkey', passkey: 'key-grace', browser: 'Firefox on Linux' }, { id: 'two', created: 1, last_seen: 3, auth_time: 1, method: 'pair', browser: 'Chrome on Android' }];
const MORE = { [GRACE.id]: { passkeys: [{ id: 'key-grace', label: 'Phone', added: 1 }], codes_left: 8, sessions: SESSIONS, past: [{ at: 1, event: 'logged-in', actor: GRACE.id }] }, [MARY.id]: { passkeys: [{ id: 'key-mary', label: 'Phone', added: 1 }], codes_left: 8, sessions: [], past: [] } };
const SILENT = 'silent';

const settled = () => new Promise((done) => setTimeout(done, 20));
/** `seen.twist` answers in the place of the host, or returns nothing. What it makes `SILENT` has no answer, and after `done` the host has done it all the same. */
const page = async (t, place = LIST, { of = {}, twist = () => undefined } = {}) => {
    const own = host({ more: MORE, ...of });
    const seen = { sent: [], went: [], hashes: [], named: [], last: null, twist };
    t.mock.method(globalThis, 'fetch', async (path, { method, headers, body }) => {
        seen.sent.push([method, path, body].filter(Boolean).join(' '));
        if (method !== 'GET') seen.named.push(headers['Ident-Account']);
        await new Promise(setImmediate);
        const twisted = await seen.twist(method, path, body);
        if (twisted === 'done') own.answer(method, path, body && JSON.parse(body));
        if (twisted === SILENT || twisted === 'done') throw new TypeError('no network');
        const { status, body: text, headers: more } = twisted ?? (path.startsWith('/api/v1/login') || path.startsWith('/api/v1/step-up') ? { status: 200, body: {} } : own.answer(method, path, body && JSON.parse(body)));
        return new Response(text === undefined ? null : JSON.stringify(text), { status, headers: more });
    });
    const copied = [];
    globalThis.location = { href: 'https://id.example/admin' };
    const presses = peopling({ request: send, asserted: async () => ({ made: 'assertion' }), draw: (shown) => (seen.last = shown), go: (to) => seen.went.push(to), at: (hash) => seen.hashes.push(hash), copy: async (text) => copied.push(text), save: () => undefined });
    presses.open(`https://id.example/admin${hashOf(place)}`);
    await presses.load();
    await settled();
    seen.sent.length = 0;
    const open = async (to) => {
        presses.open(`https://id.example/admin${hashOf(to)}`);
        await settled();
    };
    return { own, seen, presses, open, copied, person: (id) => seen.last.people.find((one) => one.id === id), writes: () => seen.sent.filter((one) => !one.startsWith('GET') && !one.includes('/step-up') && !one.includes('/login')), said: () => seen.last.said?.text ?? '' };
};
const of = (one) => ({ at: 'person', id: one.id });
const at = (one, rest = '') => `${U}/${one.id}${rest}`;
/** The first request like this one is answered so, and the next ones by the host. */
const once = (method, path, ...answers) => (asked, at) => (asked === method && at === path ? answers.shift() : undefined);

test('the host of these tests answers as the real one', () => {
    const [{ body: { users } }, { body: bob }, { body: { sessions } }] = answered;
    const { entries } = answered.find(({ ask }) => ask === 'GET users/@bob@/audit').body;
    const [family, guests] = answered.find(({ ask }) => ask === 'GET messages').body.messages;
    const own = host({
        users: structuredClone(users),
        stored: ['family', 'guests'],
        more: { '@bob@': { passkeys: bob.passkeys, codes_left: bob.codes_left, codes_made: bob.codes_made, sessions: sessions.map((one) => ({ ...one, id: 'one' })), past: entries.slice(-4) } },
        messages: [family, guests].map((one, n) => ({ ...one, id: `m-${n}` })),
        now: 1_000_005,
        own: '@ada@',
    });
    const ids = { '@eve@': 'new-1', '@message@': 'm-0', '@session@': 'one' };
    const plain = (text) => text.replaceAll(/"id":"(?!@(?:bob|ada)@|dGhl)[^"]+"/g, '"id":"-"').replaceAll(/\/link#[^"]+/g, '/link');
    for (const { ask, with: body, ...want } of answered) {
        const [method, path] = ask.split(' ');
        const got = own.answer(method, `/api/v1/admin/${path.replaceAll(/@(?:eve|message|session)@/g, (name) => ids[name])}`, structuredClone(body));
        const [told, asked] = [got, want].map((one) => JSON.parse(plain(JSON.stringify(one))));
        assert.deepEqual(told, asked, ask);
    }
});

test('the list tells of everybody, and nobody is read alone but the one who is opened', async (t) => {
    const { seen, open } = await page(t);
    assert.deepEqual(seen.last.people, people.map((one) => ({ ...one, ways: null })));
    assert.deepEqual([seen.last.is, seen.last.me, seen.last.backup.is, seen.last.applications], ['ready', { ...me, passkey: true }, 'made', []]);
    await open(of(GRACE));
    assert.deepEqual(seen.sent, [`GET ${at(GRACE)}`, `GET ${at(GRACE, '/sessions')}`]);
    assert.deepEqual([seen.last.live.length, personIn(seen).ways.passkeys[0].label], [2, 'Phone']);
});
const personIn = ({ last }) => last.people.find(({ id }) => id === last.place.id);

test('who has no session goes to the sign-in, and who is no administrator asks for no list', async (t) => {
    const { seen } = await page(t, LIST, { twist: (_, path) => (path === '/api/v1/account' ? ENDED : undefined) });
    assert.deepEqual([seen.last.is, seen.went], ['signed-out', ['/login']]);
    const other = await page(t, LIST, { twist: (_, path) => (path === '/api/v1/account' ? { status: 200, body: { id: ADA.id, name: ADA.name, username: 'ada', role: 'member', passkeys: [], pair: true } } : undefined) });
    assert.deepEqual([other.seen.last.is, other.seen.last.me.name, other.seen.last.people], ['forbidden', ADA.name, []]);
});

test('one that could not be read makes the list incomplete, and an entry without an account does not', async (t) => {
    const cut = (fault) => (_, path) => (path === '/api/v1/admin/groups' ? { status: 200, body: { version: 'x', groups: [], users: [{ id: 'id-kurt', username: 'kurt', fault }] } } : undefined);
    for (const [fault, partly] of [['unread', true], ['missing', false]]) {
        const { seen } = await page(t, LIST, { twist: cut(fault) });
        assert.deepEqual([seen.last.partly, listedOf(seen.last).map(({ username, read }) => [username, read])], [partly, [['kurt', fault]]]);
    }
});

test('somebody who cannot be read again stays, and one that is gone leaves the list', async (t) => {
    const { seen, presses, open, said } = await page(t);
    seen.twist = (_, path) => (path === at(GRACE) ? SILENT : undefined);
    await open(of(GRACE));
    assert.deepEqual([personIn(seen).name, personIn(seen).ways, seen.last.live.length], [GRACE.name, 'unread', 2]);
    seen.twist = () => undefined;
    const pressed = presses.again();
    assert.equal(personIn(seen).ways, null);
    await pressed;
    assert.equal(personIn(seen).ways.codes_left, 8);
    seen.twist = (_, path) => (path === at(MARY) ? problem('missing', 404) : undefined);
    await open(of(MARY));
    assert.deepEqual([seen.last.place, said(), seen.last.people.some(({ id }) => id === MARY.id)], [LIST, `${MARY.name} is not there any more.`, false]);
});

test('a reading that comes after its person was left changes nothing', async (t) => {
    const { seen, open } = await page(t);
    const { promise, resolve } = Promise.withResolvers();
    seen.twist = (_, path) => (path === at(GRACE, '/sessions') ? promise.then(() => undefined) : undefined);
    await open(of(GRACE));
    await open(of(ALAN));
    resolve();
    await settled();
    assert.deepEqual([seen.last.place.id, seen.last.live], [ALAN.id, []]);
});

test('sessions are being read until they are answered, and not known when they are not', async (t) => {
    const { seen, presses, open } = await page(t);
    seen.twist = (_, path) => (path === at(GRACE, '/sessions') ? SILENT : undefined);
    presses.open(`https://id.example/admin${hashOf(of(GRACE))}`);
    assert.equal(seen.last.live, 'reading');
    await settled();
    assert.equal(seen.last.live, 'unread');
    seen.twist = () => undefined;
    await presses.again();
    assert.equal(seen.last.live.length, 2);
    await open(LIST);
});

test('each thing that is typed is sent alone, with the value it was made against', async (t) => {
    const { seen, presses, writes, said } = await page(t, of(GRACE));
    presses.type({ name: ' Grace B. Hopper ', groups: ['household', 'finance'], day: '2099-12-31', email: 'Grace@New.Example' });
    await presses.save();
    assert.deepEqual(writes(), [
        `PUT ${at(GRACE, '/name')} {"from":"Grace Hopper","name":"Grace B. Hopper"}`,
        `PUT ${at(GRACE, '/groups')} {"from":["household"],"groups":["finance","household"]}`,
        `PUT ${at(GRACE, '/end')} {"from":null,"end":${endOf('2099-12-31')}}`,
        `PUT ${at(GRACE, '/email')} {"from":"grace@id.example","email":"Grace@new.example","vouched":true}`,
    ]);
    assert.deepEqual([said(), seen.last.draft, seen.last.live], ['Grace B. Hopper is saved.', draftIn(personIn(seen)), []]);
});

test('a last day that was set in another time zone stays as it is until another one is typed', async (t) => {
    const end = endOf('2099-12-31') - 6 * 3600;
    const users = host().state.users.map((one) => (one.id === GRACE.id ? { ...one, end } : one));
    const { seen, presses, writes } = await page(t, of(GRACE), { of: { users } });
    presses.type({ name: 'Grace', groups: [] });
    await presses.save();
    assert.deepEqual([writes().map((one) => one.split(' ')[1]), personIn(seen).end], [[at(GRACE, '/name'), at(GRACE, '/groups')], end]);
    presses.type({ day: '2099-12-30' });
    await presses.save();
    assert.equal(writes()[2], `PUT ${at(GRACE, '/end')} {"from":${end},"end":${endOf('2099-12-30')}}`);
});

test('what is overtaken goes on by itself once, if that field is as it was', async (t) => {
    const { seen, presses, writes, said } = await page(t, of(GRACE));
    seen.twist = once('PUT', at(GRACE, '/groups'), problem('changed', 409));
    presses.type({ groups: [] });
    await presses.save();
    assert.deepEqual([writes().length, said()], [2, 'Grace Hopper is saved.']);
});

test('what somebody else changed meanwhile stands beside what is typed, and nothing is sent until one is chosen', async (t) => {
    const { own, seen, presses, writes } = await page(t, of(GRACE));
    own.answer('PUT', at(GRACE, '/groups'), { from: ['household'], groups: ['guests'] });
    own.beside.get(GRACE.id).past[0].actor = MARY.id;
    presses.type({ groups: ['finance', 'household'] });
    await presses.save();
    assert.deepEqual([writes().length, seen.last.theirs.groups, seen.last.draft.groups, seen.last.by, seen.last.working], [1, ['guests'], ['finance', 'household'], { name: 'Mary Somerville' }, false]);
    await presses.save();
    assert.equal(writes().length, 1, 'it waits for the choice');
    presses.keep();
    await presses.save();
    assert.equal(writes()[1], `PUT ${at(GRACE, '/groups')} {"from":["guests"],"groups":["finance","household"]}`);
    assert.deepEqual(personIn(seen).groups, ['finance', 'household']);
});

test('what is saved already is said when the rest is not, and the rest stays typed', async (t) => {
    const { seen, presses, writes, said } = await page(t, of(GRACE));
    seen.twist = once('PUT', at(GRACE, '/groups'), SPENT);
    presses.type({ name: 'Grace', groups: [] });
    await presses.save();
    assert.match(said(), /^Saved so far: Name\. For the rest: The history takes no more/);
    assert.deepEqual([personIn(seen).name, seen.last.from.name, seen.last.draft.groups, seen.last.from.groups], ['Grace', 'Grace', [], ['household']]);
    await presses.save();
    assert.deepEqual([writes().length, said()], [3, 'Grace is saved.']);
});

test('a change without an answer is looked up, and said as it is', async (t) => {
    for (const [twist, want, groups] of [['done', 'Grace Hopper is saved.', []], [SILENT, TOLD.unsure, ['household']]]) {
        const { seen, presses, said } = await page(t, of(GRACE));
        seen.twist = once('PUT', at(GRACE, '/groups'), twist);
        presses.type({ groups: [] });
        await presses.save();
        assert.deepEqual([said(), personIn(seen).groups, seen.last.draft.groups], [want, groups, []]);
    }
});

test('a change without an answer, whose person cannot be read either, is not called known', async (t) => {
    const { seen, presses, said } = await page(t, of(GRACE));
    seen.twist = () => SILENT;
    presses.type({ groups: [] });
    await presses.save();
    assert.deepEqual([said(), seen.last.said.again, seen.last.draft.groups], [TOLD.undecided, true, []]);
});

test('a field with a fault is marked and nothing is sent', async (t) => {
    const { seen, presses, writes, said } = await page(t, of(GRACE));
    for (const [typed, field] of [[{ name: '  ' }, 'name'], [{ email: 'grace' }, 'email'], [{ day: '2020-01-01' }, 'day'], [{ day: '9999-12-31' }, 'day'], [{ day: '?' }, 'day'], [{ groups: Array.from({ length: 97 }, (_, n) => `g${n}`) }, 'groups']]) {
        presses.type(typed);
        await presses.save();
        assert.deepEqual([Object.keys(seen.last.wrong), said()], [[field], TOLD.check]);
        presses.undo();
    }
    assert.deepEqual([writes(), seen.last.draft], [[], draftIn(GRACE)]);
});

test('a last day ends at the midnight after it, where the administrator is', () => {
    assert.deepEqual([endOf('2027-02-28'), endOf('2026-12-31')], [new Date(2027, 2, 1).getTime() / 1000, new Date(2027, 0, 1).getTime() / 1000]);
    assert.deepEqual([dayOf(endOf('2027-02-28')), dayOf(endOf('2028-02-29')), endOf(''), endOf('soon')], ['2027-02-28', '2028-02-29', null, null]);
});

test('an address that somebody else has, and a group that is none, are said at their field', async (t) => {
    const { seen, presses, said } = await page(t, of(GRACE));
    presses.type({ email: 'ada@id.example' });
    await presses.save();
    assert.deepEqual([said(), seen.last.wrong], [WORDS.taken, { email: WORDS.taken }]);
    presses.undo();
    presses.type({ groups: ['household', 'lost'] });
    await presses.save();
    assert.deepEqual([said(), seen.last.wrong], ['There is no such group. Make it first.', { groups: 'There is no such group. Make it first.' }]);
});

test('a new address whose mail is lost is saved, and says so', async (t) => {
    for (const answer of [{ status: 200, body: { unmailed: true } }, problem('unavailable', 503)]) {
        const { own, seen, presses, said } = await page(t, of(GRACE));
        seen.twist = (method, path, body) => (method === 'PUT' ? (own.answer(method, path, JSON.parse(body)), answer) : undefined);
        presses.type({ email: 'new@id.example' });
        await presses.save();
        assert.deepEqual([said(), personIn(seen).email], ['Grace Hopper is saved, but the mail about the new address may be lost. Tell them yourself.', 'new@id.example']);
    }
});

test('the own address asks first, and then the page is signed out', async (t) => {
    const { seen, presses, writes, said } = await page(t, of(ADA));
    presses.type({ email: 'countess@id.example' });
    await presses.save();
    assert.deepEqual([writes(), seen.last.asks.act, questionOf(seen.last).title], [[], 'save', 'Change your own address?']);
    await presses.act();
    assert.deepEqual([writes().length, seen.last.is, said(), seen.last.people], [1, 'signed-out', WORDS.signedOut, []]);
});

test('another part waits until what is typed is saved or undone', async (t) => {
    const { seen, presses, said } = await page(t, of(GRACE));
    presses.type({ groups: [] });
    presses.turn('account');
    assert.deepEqual([seen.last.part, said()], ['access', 'Save or undo the changes under Access first.']);
    presses.undo();
    presses.turn('account');
    assert.equal(seen.last.part, 'account');
});

test('a role waits until what is typed is saved or undone', async (t) => {
    const { seen, presses, said } = await page(t, of(GRACE));
    presses.type({ name: 'Grace' });
    presses.ask('role');
    assert.deepEqual([seen.last.asks, said()], [null, 'Save or undo the changes under Account first.']);
    presses.undo();
    presses.ask('role');
    assert.equal(seen.last.asks.act, 'role');
});

test('what is typed is left only after a question', async (t) => {
    const typings = [[of(GRACE), (presses) => presses.type({ groups: [] })], [{ at: 'invite', id: '' }, (presses) => presses.fill({ name: 'Eve' })], [{ at: 'invite', id: '' }, (presses) => presses.paste({ text: 'Eve' })], [{ at: 'messages', id: '' }, (presses) => presses.write({ text: 'Hello' })]];
    for (const [place, type] of typings) {
        const { seen, presses, open } = await page(t, place);
        type(presses);
        await open(of(ALAN));
        assert.deepEqual([seen.last.place, seen.last.asks.act, seen.hashes], [place, 'leave', [hashOf(place)]], place.at);
        presses.close();
        assert.deepEqual([seen.last.asks, seen.last.place], [null, place]);
        await open(of(ALAN));
        await presses.act();
        assert.equal(seen.last.place.id, ALAN.id);
    }
});

test('what is typed outlives the session, and a page with nothing typed does not', async (t) => {
    const { seen, presses, said } = await page(t, of(GRACE));
    seen.twist = () => ENDED;
    presses.type({ groups: [] });
    await presses.save();
    assert.deepEqual([said(), seen.last.draft.groups, seen.last.working], [TOLD.over, [], false]);
    presses.undo();
    await presses.now('vouch');
    assert.deepEqual([seen.last.is, seen.last.people], ['signed-out', []]);
});

test('groups of somebody else are added and none is taken away', async (t) => {
    const { seen, presses, writes, said } = await page(t, of(EMMY));
    presses.copyFrom(ADA.id);
    assert.deepEqual([seen.last.draft.groups, writes(), said()], [['household', 'finance'], [], '2 groups of Ada Lovelace are added: household, finance. Not saved.']);
    presses.copyFrom(GRACE.id);
    assert.equal(said(), 'Emmy Noether is in all groups of Grace Hopper already.');
    assert.match(copiedFrom(draftIn(EMMY), { ...GRACE, groups: ['lost'] }, [], 'Emmy').says, /lost is not copied, because there is no such group\.$/);
});

test('each act asks first if it has to, is one request, and the person is read again', async (t) => {
    const acts = [
        ['off', ALAN, `POST ${at(ALAN, '/disable')} {}`, 'Sign-in is off for Alan Turing.', ({ standing }) => standing === 'disabled'],
        ['out', GRACE, `DELETE ${at(GRACE, '/sessions')}`, 'Grace Hopper is signed out here.', (_, { live }) => live.length === 0],
        ['there', GRACE, `DELETE ${at(GRACE, '/sessions/one')}`, 'Grace Hopper is signed out there.', (_, { live }) => live.length === 1],
        ['role', GRACE, `PUT ${at(GRACE, '/role')} {"from":"member","role":"admin"}`, 'Grace Hopper is an administrator now.', ({ admin }) => admin],
    ];
    for (const [act, one, sent, says, so] of acts) {
        const { seen, presses, writes, said } = await page(t, of(one));
        presses.ask(act, 'one');
        assert.deepEqual([writes(), questionOf(seen.last) !== null], [[], true], act);
        presses.close();
        await presses.act();
        assert.deepEqual(writes(), [], 'nothing without the question');
        presses.ask(act, 'one');
        await presses.act();
        assert.deepEqual([writes(), said(), so(personIn(seen), seen.last)], [[sent], says, true], act);
    }
});

test('turning on, confirming and opening ask nothing', async (t) => {
    const held = { ...host().state.users.find(({ id }) => id === GRACE.id), held: true };
    const { seen, presses, writes, said, open } = await page(t, of(GRACE), { of: { users: [host().state.users[0], held, { ...host().state.users[3] }] } });
    await presses.now('open');
    assert.deepEqual([personIn(seen).held, said()], [false, 'The account of Grace Hopper is open.']);
    await presses.now('vouch');
    assert.deepEqual([personIn(seen).proof, said()], ['vouched', 'The address of Grace Hopper is confirmed.']);
    await open(of(MARY));
    await presses.now('on');
    assert.deepEqual([personIn(seen).standing, writes()], ['active', [`POST ${at(GRACE, '/open')} {}`, `POST ${at(GRACE, '/vouch')} {"email":"grace@id.example"}`, `POST ${at(MARY, '/enable')} {}`]]);
});

test('an address that somebody else changed is not confirmed', async (t) => {
    const { own, seen, presses, said } = await page(t, of(GRACE));
    own.state.users.find(({ id }) => id === GRACE.id).email = 'other@id.example';
    await presses.now('vouch');
    assert.deepEqual([said(), personIn(seen).email, personIn(seen).proof], [WORDS.vouch, 'other@id.example', 'none']);
});

test('an act without an answer is looked up, and what the page shows is said', async (t) => {
    for (const [twist, want] of [['done', 'Sign-in is off for Grace Hopper.'], [SILENT, TOLD.unsure], [problem('unavailable', 503), TOLD.busy]]) {
        const { seen, presses, said } = await page(t, of(GRACE));
        seen.twist = once('POST', at(GRACE, '/disable'), twist);
        presses.ask('off');
        await presses.act();
        assert.equal(said(), want);
    }
});

test('a session that is gone already is signed out there', async (t) => {
    const { own, seen, presses, said } = await page(t, of(GRACE));
    presses.ask('there', 'one');
    own.answer('DELETE', at(GRACE, '/sessions/one'));
    await presses.act();
    assert.deepEqual([said(), seen.last.live.map(({ id }) => id)], ['Grace Hopper is signed out there.', ['two']]);
});

test('the last administrator stays one, by the page and by the host', async (t) => {
    const { seen, presses, writes, said } = await page(t, of(ADA));
    presses.ask('role');
    assert.deepEqual([seen.last.asks, said(), writes()], [null, WORDS.lastAdmin, []]);
    assert.equal(isLastAdmin({ people, partly: true }, ADA), false, 'nobody knows');
    for (const act of ['off', 'delete']) {
        seen.twist = (method) => (method === 'GET' ? undefined : problem('last-admin', 409));
        presses.ask(act);
        await presses.act();
        assert.equal(said(), WORDS.lastAdmin);
    }
});

test('a role asks for a passkey, and who has none is told so', async (t) => {
    const wanted = problem('step-up', 403, { reason: 'passkey', detail: 'Confirm with a passkey.' });
    const { seen, presses, said } = await page(t, of(GRACE));
    seen.twist = once('PUT', at(GRACE, '/role'), wanted);
    presses.ask('role');
    const pressed = presses.act();
    await settled();
    assert.deepEqual([seen.last.proof, seen.last.strict], ['', true]);
    await presses.prove();
    await pressed;
    assert.deepEqual([seen.last.proof, said()], [null, 'Grace Hopper is an administrator now.']);
    const none = await page(t, of(GRACE), { twist: (method, path) => (path === '/api/v1/account' ? { status: 200, body: { id: ADA.id, name: ADA.name, username: 'ada', role: 'admin', passkeys: [], pair: true } } : method === 'PUT' ? wanted : undefined) });
    none.presses.ask('role');
    await none.presses.act();
    assert.deepEqual([none.seen.last.proof, none.said()], [null, WORDS.passkey]);
});

test('the question before somebody becomes an administrator says what it ends', () => {
    const asks = (one) => questionOf({ ...fixtures.ready, people: [ADA, one], place: of(one), asks: { act: 'role', id: '' } }).says.join(' ');
    assert.match(asks({ ...GRACE, end: endOf('2099-12-31') }), /your account too\..*signed out here.*last day is taken away.*Mail does not help.*passkey/);
    assert.doesNotMatch(asks({ ...GRACE, end: null }), /last day/);
    assert.match(questionOf({ ...fixtures.ready, people: [ADA, { ...GRACE, admin: true }], place: of(ADA), asks: { act: 'role', id: '' } }).says[0], /^You can then no longer open these pages/);
});

test('what ends the own session or role leaves the page', async (t) => {
    const two = host().state.users.map((one) => (one.id === GRACE.id ? { ...one, role: 'admin' } : one));
    for (const [act, is, says] of [['off', 'signed-out', WORDS.signedOut], ['out', 'signed-out', WORDS.signedOut], ['role', 'forbidden', 'Ada Lovelace is a member now.'], ['delete', 'signed-out', WORDS.signedOut]]) {
        const { seen, presses, said } = await page(t, of(ADA), { of: { users: structuredClone(two) } });
        presses.ask(act);
        await presses.act();
        assert.deepEqual([seen.last.is, said(), seen.last.people], [is, says, []], act);
    }
});

test('a deletion asks, and the person leaves the list', async (t) => {
    const { seen, presses, writes, said } = await page(t, of(GRACE));
    presses.ask('delete');
    assert.match(questionOf(seen.last).says.join(' '), /cannot be undone, and the username grace can never be used again/);
    await presses.act();
    assert.deepEqual([writes(), said(), seen.last.place, seen.last.people.length, seen.hashes], [[`DELETE ${at(GRACE)}`], 'Grace Hopper is deleted.', LIST, 4, ['#people']]);
});

test('a deletion that stands while the clearing is lost says so, and one that was not made stays', async (t) => {
    const { own, seen, presses, said } = await page(t, of(GRACE));
    seen.twist = (method, path) => (method === 'DELETE' ? (own.answer(method, path), problem('unavailable', 503)) : undefined);
    presses.ask('delete');
    await presses.act();
    assert.match(said(), /is deleted, but some of the data may still be stored/);
    const other = await page(t, of(GRACE));
    other.seen.twist = once('DELETE', at(GRACE), SILENT);
    other.presses.ask('delete');
    await other.presses.act();
    assert.deepEqual([other.said(), other.seen.last.place.id], [TOLD.unsure, GRACE.id]);
});

test('an entry without an account can be deleted', async (t) => {
    const cut = { id: 'id-kurt', username: 'kurt', fault: 'missing' };
    const { seen, presses, writes, said } = await page(t, { at: 'person', id: cut.id }, { of: { users: [host().state.users[0]] }, twist: (_, path) => (path === '/api/v1/admin/groups' ? { status: 200, body: { version: 'x', groups: [], users: [host().state.users[0], cut] } } : undefined) });
    assert.deepEqual(seen.sent, []);
    presses.ask('delete');
    await presses.act();
    assert.deepEqual([writes(), said(), listedOf(seen.last).length], [[`DELETE ${U}/id-kurt`], 'kurt is deleted.', 1]);
});

test('a link is shown once, outlives no place, and is left only after a question', async (t) => {
    const { seen, presses, open, writes, copied, said } = await page(t, of(ALAN));
    await presses.link('copy');
    assert.match(seen.last.link, /^https:\/\/id\.example\/link#/);
    assert.deepEqual([writes(), said()], [[`POST ${at(ALAN, '/link')} {"delivery":"copy"}`], 'The link is ready. Give it to them yourself.']);
    await presses.copy('The link', seen.last.link);
    assert.deepEqual([copied, said()], [[seen.last.link], 'The link is copied.']);
    await open(LIST);
    assert.equal(seen.last.asks.act, 'leave');
    await presses.act();
    assert.deepEqual([seen.last.link, seen.last.place], ['', LIST]);
});

test('a link stays in sight until an act ends it', async (t) => {
    const { seen, presses } = await page(t, of(GRACE));
    await presses.link('copy');
    const { link } = seen.last;
    presses.type({ groups: [] });
    await presses.save();
    await presses.now('vouch');
    assert.deepEqual([seen.last.link, personIn(seen).groups, personIn(seen).proof], [link, [], 'vouched']);
    presses.type({ email: 'new@id.example' });
    await presses.save();
    assert.equal(seen.last.link, '');
    await presses.link('copy');
    presses.ask('out');
    await presses.act();
    assert.equal(seen.last.link, '');
});

test('who is off, over or held gets no link', async (t) => {
    const users = host().state.users;
    const { presses, writes, open } = await page(t, of(MARY), { of: { users: [users[0], users[3], { ...users[1], held: true }, { ...users[4], standing: 'ended', end: 5 }] } });
    for (const one of [MARY, GRACE, EMMY]) {
        await open(of(one));
        await presses.link('copy');
    }
    assert.deepEqual(writes(), []);
    const ended = { ...GRACE, standing: 'ended', end: 5 };
    assert.deepEqual([isOver(ended), isOver(GRACE), hasJoined(ended), hasJoined(ALAN), statusMore(ALAN)], [true, false, true, false, statusMore(ALAN)]);
});

test('a link whose answer is lost may have ended the one before', async (t) => {
    const { seen, presses, said } = await page(t, of(GRACE));
    for (const answer of [SILENT, { status: 200, body: {} }, { status: 200, body: { link: 'https://elsewhere.example/' } }]) {
        seen.twist = once('POST', at(GRACE, '/link'), answer);
        await presses.link('copy');
        assert.deepEqual([said(), seen.last.link], [WORDS.unlinked, '']);
    }
    seen.twist = once('POST', at(GRACE, '/link'), problem('unavailable', 503));
    await presses.link('copy');
    assert.equal(said(), TOLD.busy);
    seen.twist = once('POST', at(GRACE, '/link'), problem('full', 409));
    await presses.link('copy');
    assert.equal(said(), WORDS.mails);
});

test('an invitation is mailed again only to who has not joined', async (t) => {
    const { presses, said, open } = await page(t, of(ALAN));
    await presses.link('mail');
    assert.equal(said(), 'The invitation is sent to Alan Turing again.');
    await open(of(GRACE));
    await presses.link('mail');
    assert.equal(said(), WORDS.joined);
});

test('a link the page shows is one that the page of a link takes', () => {
    assert.equal(linkOf({ link: LINK }), LINK);
    assert.notEqual(taken(`https://id.example${LINK}`), null);
    assert.deepEqual([linkOf({ link: 'https://elsewhere.example/' }), linkOf(null)], [null, null]);
});

test('the history is read when it opens, goes on below, and has what is done meanwhile', async (t) => {
    const { seen, presses } = await page(t, of(GRACE));
    seen.twist = (_, path) => (path === at(GRACE, '/audit') ? { status: 200, body: { entries: [{ at: 9, event: 'logged-in', actor: GRACE.id }], next: 4 } } : path.endsWith('?before=4') ? { status: 200, body: { entries: [{ at: 3, event: 'invited' }] } } : undefined);
    presses.turn('history');
    assert.equal(seen.last.past, 'reading');
    await settled();
    assert.deepEqual([seen.last.past.length, seen.last.older], [1, 4]);
    await presses.past(true);
    assert.deepEqual([seen.last.past.map(({ at }) => at), seen.last.older], [[9, 3], null]);
    seen.twist = () => undefined;
    await presses.now('vouch');
    await settled();
    assert.equal(seen.last.past[0].event, 'email-vouched');
});

test('a history that cannot be read is said, and can be read again', async (t) => {
    const { seen, presses } = await page(t, of(GRACE));
    seen.twist = (_, path) => (path.includes('/audit') ? SILENT : undefined);
    presses.turn('history');
    await settled();
    assert.equal(seen.last.past, 'unread');
    seen.twist = () => undefined;
    await presses.past();
    assert.equal(seen.last.past.length, 1);
});

test('the history names who did it, and has a word for what it does not know', () => {
    const says = (entry) => toldOf({ at: 1, actor: ADA.id, client: '', asked: null, ...entry }, GRACE.id, (id) => calledIn(fixtures.ready, id));
    assert.equal(says({ event: 'groups-changed' }).text, 'The groups were changed');
    assert.match(says({ event: 'groups-changed' }).small, /, by Ada Lovelace$/);
    assert.doesNotMatch(says({ event: 'logged-in', actor: GRACE.id }).small, /, by/);
    assert.match(says({ event: 'invited', actor: null }).small, /by the operator's command$/);
    assert.match(says({ event: 'x', actor: 'id-left' }).small, /somebody who is gone$/);
    assert.deepEqual([says({ event: 'constructor' }).text, says({ event: 'application-changed', client: "$'x" }).text], ['Something else', "Asked to change the application $'x"]);
    assert.equal(says({ event: 'acted', asked: { action: 'opened', target: ALAN.id } }).text, 'Asked to open the account of Alan Turing');
});

test('every event and act of the host has words', async () => {
    const { readFileSync } = await import('node:fs');
    const source = readFileSync(new URL('../../ident-host/src/api/accounts.rs', import.meta.url), 'utf8');
    for (const [name, words] of [['AuditEvent', EVENTS], ['AdminAction', ACTIONS]]) {
        const named = [...source.matchAll(new RegExp(`${name}::[^=]*=>\\s*\\{?\\s*"([a-z-]+)"`, 'g'))].map((one) => one[1]);
        assert.ok(named.length > 5, name);
        for (const one of named) assert.ok(one === 'acted' || Object.hasOwn(words, one), one);
    }
});

const gather = async ({ seen, presses }, act, ...all) => {
    presses.choose(all.map(({ id }) => id));
    presses.gather(act);
    return seen.last.many;
};
const ends = ({ last }) => last.many.all.map(({ is, says }) => [is, says]);

test('an act on many is one request for each, with what became of them', async (t) => {
    const one = await page(t);
    await gather(one, 'groups', ADA, GRACE, EMMY);
    await one.presses.start();
    assert.deepEqual(one.writes(), [], 'no group is chosen yet');
    one.presses.change({ groups: ['guests'] });
    await one.presses.start();
    assert.deepEqual(one.writes(), [ADA, GRACE, EMMY].map((who) => `PUT ${at(who, '/groups')} ${JSON.stringify({ from: who.groups, groups: [...who.groups, 'guests'].sort() })}`));
    assert.deepEqual([ends(one.seen), one.seen.last.many.is, one.person(EMMY.id).groups], [[['done', ''], ['done', ''], ['done', '']], 'over', ['guests']]);
    one.presses.close();
    assert.deepEqual([one.seen.last.many, one.seen.last.chosen], [null, []]);
});

test('the own account, an administrator and who has not joined are left out where it would not do', async (t) => {
    const one = await page(t);
    await gather(one, 'off', ADA, GRACE, MARY);
    await one.presses.start();
    assert.deepEqual([ends(one.seen), one.writes()], [[['left', LEFT.own], ['done', ''], ['done', 'Was off already.']], [`POST ${at(GRACE, '/disable')} {}`]]);
    one.presses.close();
    await gather(one, 'out', ADA, ALAN, EMMY);
    await one.presses.start();
    assert.deepEqual(ends(one.seen), [['left', LEFT.own], ['left', LEFT.pending], ['done', '']]);
    one.presses.close();
    await gather(one, 'day', ADA, EMMY);
    await one.presses.start();
    assert.equal(one.seen.last.many.is, 'asking', 'no day is chosen yet');
    one.presses.change({ day: '2099-12-31' });
    await one.presses.start();
    assert.deepEqual([ends(one.seen)[0], ends(one.seen)[1][0], one.person(EMMY.id).end], [['left', LEFT.admin], 'done', endOf('2099-12-31')]);
});

test('one of many that is overtaken or without an answer is looked at once more', async (t) => {
    const one = await page(t);
    await gather(one, 'off', GRACE, EMMY);
    const answers = { [at(GRACE, '/disable')]: ['done'], [at(EMMY, '/disable')]: [problem('unavailable', 503)] };
    one.seen.twist = (_, path) => answers[path]?.shift();
    await one.presses.start();
    assert.deepEqual([ends(one.seen), one.writes().length], [[['done', 'Was off already.'], ['done', '']], 3]);
});

test('one of many who is gone is left out, and a session that ends stops the rest and keeps what was done', async (t) => {
    const one = await page(t);
    one.own.state.users.splice(4, 1);
    await gather(one, 'groups', EMMY, GRACE);
    one.presses.change({ groups: ['guests'] });
    one.seen.twist = once('PUT', at(EMMY, '/groups'), problem('changed', 409));
    await one.presses.start();
    assert.deepEqual(ends(one.seen), [['done', ''], ['left', LEFT.gone]]);
    one.presses.close();
    await gather(one, 'off', GRACE, MARY);
    one.seen.twist = () => ENDED;
    await one.presses.start();
    assert.deepEqual([ends(one.seen)[0], one.said()], [['not', 'Not done.'], TOLD.over]);
});

test('held accounts are opened one after the other, and who is turned off is passed over', async (t) => {
    const users = host().state.users.map((one) => (one.id === ADA.id ? one : { ...one, held: true }));
    const one = await page(t, LIST, { of: { users } });
    one.presses.gather('open');
    assert.deepEqual([one.writes(), one.seen.last.many.all.map(({ id }) => id)], [[], [GRACE.id, ALAN.id, EMMY.id]]);
    one.seen.twist = once('POST', at(ALAN, '/open'), SPENT);
    await one.presses.start();
    assert.deepEqual([ends(one.seen), one.seen.last.people.filter(({ held }) => held).map(({ id }) => id)], [[['done', ''], ['failed', TOLD.spent], ['done', '']], [ALAN.id, MARY.id]]);
    await one.presses.start();
    assert.deepEqual([ends(one.seen)[1], one.writes().length], [['done', ''], 4], 'only the one that is left');
});

test('an act on many that wants a fresh sign-in goes on with the same person after it', async (t) => {
    const one = await page(t);
    await gather(one, 'off', GRACE, EMMY);
    one.seen.twist = once('POST', at(GRACE, '/disable'), STALE);
    const pressed = one.presses.start();
    await settled();
    assert.deepEqual([one.seen.last.proof, one.seen.last.strict], ['', false]);
    await one.presses.prove({ password: 'a password', code: '123456' });
    await pressed;
    assert.deepEqual(ends(one.seen), [['done', ''], ['done', '']]);
});

test('going back from the confirmation changes nothing', async (t) => {
    const { seen, presses, person, said } = await page(t, of(GRACE));
    seen.twist = (method) => (method === 'POST' ? STALE : undefined);
    presses.ask('off');
    const pressed = presses.act();
    await settled();
    presses.no();
    await pressed;
    assert.deepEqual([said(), person(GRACE.id).standing, seen.last.proof], [TOLD.unproven, 'active', null]);
});

const EVE = { name: ' Eve Example ', username: 'eve', email: 'Eve@ID.example', groups: ['household', 'guests'], day: '2099-12-31' };
const INVITE = { at: 'invite', id: '' };

test('an invitation leads to the person, and one to copy shows its link there', async (t) => {
    const one = await page(t, INVITE);
    one.presses.fill(EVE);
    await one.presses.invite('copy');
    assert.deepEqual(one.writes(), [`POST ${U} {"username":"eve","email":"Eve@id.example","name":"Eve Example","role":"member","groups":["guests","household"],"delivery":"copy","vouched":true,"end":${endOf('2099-12-31')}}`]);
    assert.deepEqual([one.seen.last.place, one.said()], [{ at: 'person', id: 'new-1' }, 'Eve Example is invited. Give them the link below.']);
    assert.match(one.seen.last.link, /^https:\/\/id\.example\/link#new-1/);
    const mail = await page(t, INVITE);
    mail.presses.fill({ ...EVE, admin: true });
    await mail.presses.invite('mail');
    assert.match(mail.writes()[0], /"role":"admin".*"delivery":"mail","vouched":true}$/, 'an administrator has no last day');
    assert.deepEqual([mail.seen.last.link, mail.said()], ['', 'Eve Example is invited by mail.']);
});

test('one person is invited only when no list would be lost by it', async (t) => {
    const { seen, presses, writes, said } = await page(t, INVITE);
    presses.pasting(true);
    presses.paste({ text: 'Eve Two, two@id.example' });
    presses.pasting(false);
    presses.fill(EVE);
    await presses.invite('copy');
    assert.deepEqual([writes(), said(), seen.last.pasted.text, seen.last.newcomer.username], [[], WORDS.listFirst, 'Eve Two, two@id.example', 'eve']);
    presses.paste({ text: '' });
    await presses.invite('copy');
    assert.equal(seen.last.place.at, 'person');
});

test('an invitation with a fault or for somebody who is there is not sent, and what the host refuses stays typed', async (t) => {
    const { seen, presses, writes, said } = await page(t, INVITE);
    presses.fill({ username: 'E.' });
    await presses.invite('mail');
    assert.deepEqual(Object.keys(seen.last.wrong).sort(), ['in-email', 'in-name', 'in-username']);
    presses.fill({ ...EVE, username: 'grace', email: 'ada@id.example' });
    await presses.invite('mail');
    assert.deepEqual([seen.last.wrong, writes()], [{ 'in-username': 'This username is taken.', 'in-email': WORDS.taken }, []]);
    presses.fill(EVE);
    for (const [answer, says, wrong] of [[problem('taken', 409), WORDS.takenTwo, 2], [problem('full', 409), WORDS.mails, 0], [SPENT, TOLD.spent, 0], [problem('limited', 429, {}, { 'Retry-After': '60' }), 'Too many tries, and nothing is changed. Try again in 60 seconds.', 0]]) {
        seen.twist = once('POST', U, answer);
        await presses.invite('mail');
        assert.deepEqual([said(), Object.keys(seen.last.wrong).length, seen.last.newcomer.username], [says, wrong, 'eve']);
    }
});

test('an invitation whose answer or mail is lost leads to the person when the list has them, and is unsure when not', async (t) => {
    for (const [answer, delivery, want] of [['done', 'copy', WORDS.unlinked], ['unsent', 'mail', 'Eve Example is invited, but the mail may be lost. Make a link below and give it to them yourself.'], [SILENT, 'mail', WORDS.invitedUnsure]]) {
        const { own, seen, presses, said } = await page(t, INVITE);
        seen.twist = (method, path, body) => (method !== 'POST' ? undefined : answer === 'unsent' ? (own.answer(method, path, JSON.parse(body)), problem('unavailable', 503)) : answer);
        presses.fill(EVE);
        await presses.invite(delivery);
        assert.deepEqual([said(), seen.last.place.at, seen.last.newcomer.username], [want, ...(answer === SILENT ? ['invite', 'eve'] : ['person', ''])]);
    }
});

const LISTED = { groups: fixtures.ready.groups, people, lost: [{ id: 'id-kurt', username: 'kurt', person: null, read: 'missing' }] };
const faultsOf = (text) => linesOf(text, LISTED).map(({ n, username, email, groups, fault }) => [n, username, email, groups.join(' '), fault]);

test('a pasted list takes what a spreadsheet gives', () => {
    const want = (n) => [[n, 'rosalind', 'rosalind@id.example', 'household guests', '']];
    for (const text of ['Rosalind Franklin\trosalind@id.example\t\thousehold guests', 'Rosalind Franklin;rosalind@id.example;rosalind;household;guests', '"Franklin, Rosalind", rosalind@id.example, rosalind, household guests', 'Name,E-mail,Username,Groups\r\nRosalind Franklin, Rosalind@ID.example, , household guests\r\n']) {
        assert.deepEqual(faultsOf(text).map(([n, username, email, ...more]) => [n, username, email.toLowerCase(), ...more]), want(text.startsWith('Name') ? 2 : 1), text);
    }
    assert.deepEqual(faultsOf('Zo\u00eb Smith, zoe@id.example\nZoe Jones, zj@id.example').map((one) => one[1]), ['zoe', 'zoe.jones']);
});

test('each line that cannot be sent says why', () => {
    const faults = faultsOf(['New One, new@id.example', ', none@id.example', 'No Mail', 'Ada Again, ADA@id.example, other', 'Twice, new@id.example', 'Bad Name, bad@id.example, Bad!', 'Kurt Two, kurt@id.example, kurt', 'Lost, lost@id.example, , nowhere'].join('\n')).map((one) => one[4]);
    assert.deepEqual(faults.toSpliced(3, 1), ['', 'The name is missing or too long', 'This is not an email address', 'The same address as in line 1', 'This username cannot be used', 'This username is taken', 'There is no group nowhere']);
    const many = linesOf(Array.from({ length: 101 }, (_, n) => `Person ${n}, p${n}@id.example, p${n}`).join('\n'), LISTED);
    assert.deepEqual([many[99].fault, many[100].fault], ['', 'No more mail can be sent today']);
    assert.equal(without('a\n\nb\nc', [1, 4]), 'b');
});

test('a list is checked first, and then one is invited after the other', async (t) => {
    const one = await page(t, INVITE);
    one.presses.pasting(true);
    one.presses.check();
    assert.deepEqual(one.seen.last.wrong, { list: WORDS.first });
    one.presses.paste({ text: 'Eve One, eve@id.example\nGrace, grace@id.example\nEve Two, two@id.example\nEve Three, three@id.example', groups: ['guests'] });
    one.presses.check();
    assert.deepEqual([one.writes(), one.seen.last.pasted.lines.map(({ fault }) => fault !== '')], [[], [false, true, false, false]]);
    const answers = [undefined, problem('full', 409)];
    one.seen.twist = (method) => (method === 'POST' ? answers.shift() : undefined);
    await one.presses.sendAll();
    assert.deepEqual([one.writes().length, ends(one.seen)], [2, [['done', ''], ['failed', WORDS.mailsOut], ['failed', WORDS.mailsOut]]], 'the last one is not asked for');
    assert.match(one.writes()[0], /"role":"member","groups":\["guests"\],"delivery":"mail","vouched":true}$/);
    one.presses.close();
    assert.deepEqual([one.seen.last.pasted.text.split('\n').map((line) => line.split(',')[0]), one.seen.last.pasted.lines, one.said()], [['Grace', 'Eve Two', 'Eve Three'], null, '1 person is invited. The other lines are still in the field.']);
});

test('a line whose answer is lost is not invited twice', async (t) => {
    for (const answer of ['done', 'unsent']) {
        const one = await page(t, INVITE);
        one.presses.paste({ text: 'Eve One, eve@id.example' });
        one.presses.check();
        one.seen.twist = (method, path, body) => (method !== 'POST' ? undefined : answer === 'done' ? answer : (one.own.answer(method, path, JSON.parse(body)), problem('unavailable', 503)));
        await one.presses.sendAll();
        assert.deepEqual([one.writes().length, ends(one.seen)], [1, [['done', 'The mail may be lost. Look at their page.']]]);
    }
});

test('a line whose mail is lost is not invited twice when the second look has to wait', async (t) => {
    const one = await page(t, INVITE);
    one.presses.paste({ text: 'Eve One, eve@id.example' });
    one.presses.check();
    const busy = [problem('limited', 429)];
    one.seen.twist = (method, path, body) => {
        if (method === 'POST') return one.own.answer(method, path, JSON.parse(body)), problem('unavailable', 503);
        return path.startsWith('/api/v1/admin/groups') ? busy.shift() : undefined;
    };
    const sent = one.presses.sendAll();
    await settled();
    assert.deepEqual([one.seen.last.many.all[0].is, one.seen.last.many.waits], ['waits', 5]);
    await sent;
    assert.deepEqual([one.writes().length, ends(one.seen)], [1, [['done', 'The mail may be lost. Look at their page.']]]);
});

test('what is typed after a check has to be checked again', async (t) => {
    const { seen, presses } = await page(t, INVITE);
    presses.paste({ text: 'Eve, eve@id.example' });
    presses.check();
    presses.paste({ groups: ['guests'] });
    assert.deepEqual([seen.last.pasted.lines, NOTHING.lines], [null, null]);
});

const MESSAGES = { at: 'messages', id: '' };
const M = '/api/v1/admin/messages';

test('a message goes to everybody, to one, or to several groups and people', async (t) => {
    const { seen, presses, writes, said } = await page(t, MESSAGES);
    for (const [to, want] of [
        [{ to: 'everybody' }, '"everybody"'],
        [{ to: 'some', groups: ['guests'] }, '{"group":"guests"}'],
        [{ to: 'some', people: [ALAN.id] }, `{"person":"${ALAN.id}"}`],
        [{ to: 'some', groups: ['household', 'guests'], people: [GRACE.id, ALAN.id] }, `{"several":{"groups":["guests","household"],"people":["${ALAN.id}","${GRACE.id}"]}}`],
    ]) {
        presses.write({ text: '\nHello. ', ...to });
        await presses.send();
        assert.equal(writes().at(-1), `POST ${M} {"to":${want},"text":"Hello."}`);
        assert.deepEqual([said(), seen.last.message.text], ['The message is sent.', '']);
    }
    assert.equal(seen.last.messages.length, 4);
});

test('a message with a fault is not sent, and one that is refused stays typed and says why', async (t) => {
    const { seen, presses, writes, said } = await page(t, MESSAGES);
    for (const [typed, wrong] of [[{ text: ' ' }, ['m-text']], [{ text: 'x'.repeat(501) }, ['m-text']], [{ text: 'Hello', day: '2020-01-01' }, ['m-day']], [{ text: 'Hello', day: '', to: 'some' }, ['m-to']]]) {
        presses.write(typed);
        await presses.send();
        assert.deepEqual(Object.keys(seen.last.wrong), wrong);
    }
    assert.deepEqual(writes(), []);
    presses.write({ to: 'some', groups: ['lost'] });
    await presses.send();
    assert.deepEqual([said(), Object.keys(seen.last.wrong), seen.last.message.text], ['There is no such group. Make it first.', ['m-to'], 'Hello']);
    for (const [answer, says] of [[problem('full', 409), WORDS.crowded], [problem('missing', 404), WORDS.unreached], [problem('malformed', 400), WORDS.malformed]]) {
        seen.twist = once('POST', M, answer);
        await presses.send();
        assert.deepEqual([said(), seen.last.message.text], [says, 'Hello']);
    }
});

test('a message without a clear answer is said to be sent only when the list has it anew', async (t) => {
    for (const [answer, says, text] of [['done', 'The message is sent.', ''], [SILENT, WORDS.unsent, 'Hello']]) {
        const { seen, presses, said } = await page(t, MESSAGES);
        seen.twist = once('POST', M, answer);
        presses.write({ text: 'Hello', to: 'some', groups: ['guests', 'finance'] });
        await presses.send();
        assert.deepEqual([said(), seen.last.message.text], [says, text]);
    }
});

test('what is changed while a message is on its way stays and is said not to be sent, but the same message does not go twice', async (t) => {
    const LATE = `The message is sent. ${WORDS.notSent}`;
    for (const [changes, says, left] of [
        [[{ text: 'Hello again' }], LATE, { text: 'Hello again', day: '' }],
        [[{ day: '2999-01-31' }], LATE, { text: '', day: '2999-01-31' }],
        [[{ text: 'Hello again' }, { text: 'Hello ' }], 'The message is sent.', { text: '', day: '' }],
    ]) {
        const { seen, presses, writes, said } = await page(t, MESSAGES);
        presses.write({ text: 'Hello' });
        const sent = presses.send();
        for (const change of changes) presses.write(change);
        await sent;
        const { text, day } = seen.last.message;
        assert.deepEqual([writes(), said(), { text, day }], [[`POST ${M} {"to":"everybody","text":"Hello"}`], says, left]);
        await presses.send();
        assert.equal(writes().filter((one) => one.includes('"text":"Hello"')).length, 1);
    }
});

test('a message that is sent is out of the form also where the page cannot be read after it, and one that is refused stays as it was changed', async (t) => {
    for (const [method, answer, text] of [['GET', ENDED, ''], ['GET', SILENT, ''], ['POST', problem('full', 409), 'Hello again'], ['POST', SILENT, 'Hello again']]) {
        const { seen, presses } = await page(t, MESSAGES);
        seen.twist = once(method, M, answer);
        presses.write({ text: 'Hello' });
        const sent = presses.send();
        if (method === 'POST') presses.write({ text: 'Hello again' });
        await sent;
        assert.equal(seen.last.message.text, text);
    }
});

test('a message waits for what its editor still has to do', async (t) => {
    const { presses, writes } = await page(t, MESSAGES);
    presses.write({ text: 'Hello' });
    const forget = presses.settles(async () => false);
    await presses.send();
    assert.deepEqual(writes(), []);
    forget();
    await presses.send();
    assert.equal(writes().length, 1);
});

test('a message is removed after a question, and one that is gone already is removed too', async (t) => {
    for (const answer of [undefined, problem('missing', 404), 'done']) {
        const { own, seen, presses, writes, said } = await page(t, MESSAGES, { of: { messages: [{ id: 'm-1', by: ADA.id, sent: 1, to: 'everybody', text: 'Hello' }] } });
        presses.ask('remove', 'm-1');
        assert.deepEqual([writes(), questionOf(seen.last).act], [[], 'Remove']);
        if (answer?.status === 404) own.answer('DELETE', `${M}/m-1`);
        seen.twist = once('DELETE', `${M}/m-1`, answer);
        await presses.act();
        assert.deepEqual([said(), seen.last.messages], ['The message is removed.', []]);
    }
});

test('messages that could not be read are not none, and can be read again', async (t) => {
    const { seen, presses, open } = await page(t);
    seen.twist = (_, path) => (path === M ? SILENT : undefined);
    await open(MESSAGES);
    assert.equal(seen.last.messages, 'unread');
    seen.twist = () => undefined;
    await presses.again();
    assert.deepEqual(seen.last.messages, []);
});

test('the page is read again in its place, and what is typed stays', async (t) => {
    const { own, seen, presses } = await page(t, of(GRACE));
    presses.type({ groups: ['finance'] });
    own.state.users.push({ ...own.state.users[1], id: 'id-new', username: 'new', email: 'new@id.example' });
    await presses.load();
    assert.deepEqual([seen.last.people.length, seen.last.draft.groups, seen.last.place.id], [6, ['finance'], GRACE.id]);
});

test('an answer that is not the host\'s is no person and no page', () => {
    const [{ body: { users } }, { body: bob }] = JSON.parse(JSON.stringify(answered).replaceAll('@', ''));
    assert.equal(pageOf({ users }).users.length, 2);
    assert.equal(personOf(bob).ways.passkeys.length, 1);
    for (const wrong of [{ standing: undefined }, { standing: 'gone' }, { groups: [1] }, { email_proof: true }, { id: '../account' }, { codes_left: '8' }, { seen: 'now' }, { locked_until: -1 }]) assert.equal(personOf({ ...bob, ...wrong }), null);
    for (const wrong of [{}, { users: {} }, { users: [{ id: 'x' }] }, { users: [], next: 'x' }]) assert.equal(pageOf(wrong), null);
});

test('an address names a place, and the link to the content names none', () => {
    const at = (hash) => placeOf(`https://id.example/admin${hash}`);
    for (const place of [LIST, INVITE, MESSAGES, of(GRACE)]) assert.deepEqual(at(hashOf(place)), place);
    assert.deepEqual([at(''), at('#person=id-grace&find=x'), at('#main'), at('#person=../x')], [LIST, of(GRACE), null, null]);
});

test('each press above the list finds who it names, and what it found is in the address', () => {
    const now = Date.now() / 1000;
    const all = [...people, { ...GRACE, id: 'p', passkey: false, pair: true, codes: false, seen: now - 9 * 86_400 }, { ...GRACE, id: 'h', held: true }, { ...GRACE, id: 's', end: now + 86_400 }];
    const rows = listedOf({ people: all, lost: LISTED.lost });
    const fits = (kind) => rows.filter(KINDS.find(({ id }) => id === kind).fits).map(({ id }) => id);
    assert.deepEqual([fits('invited'), fits('open'), fits('no-invitation'), fits('off'), fits('admin'), fits('held')], [[ALAN.id], [ALAN.id], [], [MARY.id], [ADA.id], ['h']]);
    assert.deepEqual([fits('no-passkey'), fits('password'), fits('no-codes'), fits('soon'), fits('unseen'), fits('cut')], [['p'], ['p'], ['p'], ['s'], [EMMY.id], ['id-kurt']]);
    assert.ok(fits('week').includes('p') && !fits('week').includes(EMMY.id) && !fits('week').includes(ADA.id), 'who is not known is not called away');
    const kinds = KINDS.map(({ id }) => id);
    const hash = looked('#people', { find: 'x', show: 'held', by: 'Name', down: false }, ['Name']);
    assert.deepEqual([hash, lookIn(hash, ['Name'], false, kinds).show, lookIn('#people&show=nothing', ['Name'], false, kinds).show], ['#people&find=x&show=held', 'held', '']);
});

test('the search looks in names, addresses and groups', () => {
    const rows = listedOf({ people, lost: LISTED.lost });
    const names = (asked) => found(rows, textOf, asked).map(({ username }) => username);
    assert.deepEqual([names('hopper household'), names('mary@id'), names('guests'), names('kurt')], [['grace'], ['mary'], ['alan', 'mary'], ['kurt']]);
});

test('what is not known is said to be not known', () => {
    assert.deepEqual([seenWord(EMMY), seenWord(ADA), statusMore({ ...ALAN, invited: null })], ['Not known', 'Today', 'No open invitation known']);
    const ways = { passkeys: [], codes_left: 0, locked: Date.now() / 1000 + 600 };
    assert.match(lockedWord({ ...GRACE, ways }), /^Locked until .* after wrong tries\. A passkey still works\.$/);
    assert.deepEqual([lockedWord({ ...GRACE, ways: { ...ways, locked: 5 } }), lockedWord({ ...GRACE, ways: null }), lockedWord({ ...GRACE, ways: 'unread' })], ['', '', 'It is not known whether they are locked after wrong tries.']);
    const says = (json) => { const one = backupOf(json); return one === null ? null : backupSays(one); };
    assert.match(says({ nightly: true, last: 5, overdue: true }), /^The backup is overdue/);
    assert.deepEqual([says({ nightly: true, last: null, overdue: false }), says({ nightly: false, last: 5, overdue: false }), says({ nightly: true, last: -1, overdue: false }), says({})], ['No backup has been made with the current key yet.', 'This service makes no backups. Turn on R2 in the Cloudflare account, then deploy again.', null, null]);
});

test('somebody can enter what names one of their groups, and what is typed says what it opens and closes', () => {
    assert.deepEqual(entered(['household', 'finance'], applications).map(({ row, by }) => [row.id, by]), [['Wiki', ['household']], ['Photos', ['household']], ['Recipes', ['household']], ['Accounts', ['finance']]]);
    const shown = { ...fixtures.access, draft: { ...fixtures.access.from, groups: ['finance'] } };
    assert.equal(follow(shown), 'Opens Accounts. Closes Wiki, Photos, Recipes.');
    assert.equal(follow({ ...fixtures.account, draft: { ...fixtures.account.from, email: 'new@id.example' } }), 'They are signed out here.');
});

test('every request that changes something names the account that the page shows', async (t) => {
    const { seen, presses } = await page(t, of(GRACE));
    await presses.now('vouch');
    assert.deepEqual(seen.named, [ADA.id]);
});
