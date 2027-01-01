import assert from 'node:assert/strict';
import { test } from 'node:test';
import { fixtures, tiles } from '../fixtures/home.ts';
import { send } from '../script/api.ts';
import { hereOf, homing, seenOf, standingAt } from '../script/visited.ts';

const json = (body) => () => new Response(JSON.stringify(body));
const problem = (slug, status) => () => new Response(JSON.stringify({ type: `https://ident.rs/problem/${slug}`, title: 'A title', status }), { status });
const settled = () => new Promise((done) => setTimeout(done, 20));
const ADA = { id: 'id-ada', name: 'Ada Lovelace', username: 'ada', role: 'admin', passkeys: [], pair: true };
const user = (id, name, username, groups) => ({ id, username, email: `${username}@id.example`, email_proof: 'none', name, role: 'member', standing: 'active', groups, passkey: true, pair: false, codes: true });
const group = (name, defined = true) => ({ name, defined });
const [ME, LIST, GROUPS, SEES] = ['account', 'services', 'admin/groups', 'admin/services?groups='].map((path) => `GET /api/v1/${path}`);
const PAIR = 'POST /api/v1/step-up/pair';
const STALE = problem('step-up', 403);
const HOST = {
    [ME]: json(ADA),
    [LIST]: json({ services: tiles }),
    [GROUPS]: json({ groups: [group('family'), group('crew', false)], users: [user('id-grace', 'Grace Hopper', 'grace', ['crew', 'family'])], next: 1 }),
    [`${GROUPS}?page=1`]: json({ groups: [group('family'), group('guests')], users: [user('id-alan', 'Alan Turing', 'alan', [])] }),
    [`${SEES}crew,family`]: json({ services: tiles.slice(0, 1), write_up: 'Welcome' }),
    [SEES]: json({ services: [] }),
};
const TYPED = { password: 'correct horse battery', code: '123456' };

/** The page at `hash`, before a host that gives these answers and no other. `now` is what it shows. */
const page = async (t, hash = '', answers = {}) => {
    const host = { ...HOST, ...answers };
    const [sent, went] = [[], []];
    t.mock.method(globalThis, 'fetch', async (path, { method }) => (sent.push(`${method} ${path}`), (host[`${method} ${path}`] ?? (() => Promise.reject(new TypeError('no network'))))()));
    let now = null;
    const presses = homing({ request: send, asserted: async () => ({}), draw: (seen) => (now = seen), go: (to) => went.push(to) });
    const visit = async (to) => (presses.open(`https://id.example/${to}`), settled());
    await visit(hash);
    return { ...presses, visit, sent, went, get now() { return now; } };
};
const names = ({ of: { tiles, as } }) => (as?.one?.tiles ?? tiles).map(({ name }) => name);
const ALL = tiles.map(({ name }) => name);

test('each state that is not its content says something, and no other', () => {
    const quiet = Object.entries(fixtures).filter(([state, shown]) => seenOf(null, state, shown).told === null).map(([state]) => state);
    assert.deepEqual(quiet.sort(), ['as', 'empty', 'guide', 'list', 'prove', 'seen']);
    assert.deepEqual(seenOf(null, 'limited', fixtures.limited).told, { is: 'wrong', text: 'Too many requests. Try again in 60 seconds.' });
    assert.deepEqual(['waiting', 'reading', 'check'].map((state) => seenOf(null, state, fixtures[state]).told.is), ['done', 'working', 'wrong']);
});

test('an administrator sees the home page as a person or a group sees it, and comes back to the own', async (t) => {
    const here = await page(t);
    await here.visit('#as');
    assert.deepEqual([here.now.view, here.now.of.as.all.map(({ kind, name }) => `${kind} ${name}`), standingAt(here.now)], ['as', ['group family', 'group guests', 'person Alan Turing', 'person Grace Hopper'], '#as']);
    await here.visit('#person=id-grace');
    assert.deepEqual([here.sent.at(-1), here.now.view, names(here.now), here.now.of.as.one.name, here.now.of.as.one.texts.write_up], [`${SEES}crew,family`, 'list', ['Photos'], 'Grace Hopper', 'Welcome']);
    assert.deepEqual([here.now.of.as.one.tiles.some(({ guide }) => guide), here.now.of.reminders, here.now.mine, hereOf(here.now)], [false, [], undefined, ''], 'the guide of a service opens for those alone who see it');
    await here.visit('#person=id-alan');
    assert.deepEqual([here.sent.at(-1), here.now.view], [SEES, 'empty']);
    await here.visit('');
    assert.deepEqual([names(here.now), here.now.of.as, here.went, hereOf(here.now), standingAt(here.now)], [ALL, null, [], '#', '#']);
});

test('nobody but an administrator is shown anything of it', async (t) => {
    const here = await page(t, '#person=id-grace', { [ME]: json({ ...ADA, role: 'member' }) });
    assert.deepEqual([here.went, here.sent.filter((one) => one.includes('/admin/')), here.now.view], [['#'], [], 'none'], 'the browser leads back past it');
    t.mock.restoreAll();
    const refused = await page(t, '#as', { [GROUPS]: problem('forbidden', 403) });
    assert.deepEqual([refused.went, refused.now.of.as?.all ?? [], refused.sent.at(-1)], [['#'], [], GROUPS]);
});

test('a sign-in that is not fresh is confirmed first, over the own services, and Cancel leads back to them', async (t) => {
    const here = await page(t, '', { [GROUPS]: STALE });
    await here.visit('#as');
    assert.deepEqual([here.now.prover.pair, here.now.view, names(here.now), here.now.told], [true, 'list', ALL, null]);
    here.no();
    await settled();
    assert.deepEqual([here.now.prover, here.went], [null, ['#']], 'the question is gone before the page goes elsewhere');
    await here.visit('');
    assert.deepEqual([here.now.prover, names(here.now)], [null, ALL]);
});

test('a code that is none is marked and leaves what is typed', async (t) => {
    const here = await page(t, '#as', { [GROUPS]: STALE });
    here.prove({ ...TYPED, code: '12' });
    await settled();
    assert.deepEqual([here.now.wrong, here.now.keeps, here.now.told.text, here.sent.includes(PAIR)], ['code', true, 'Fill in the marked field.', false]);
});

test('a confirmation that was asked for before the page was left is asked for anew', async (t) => {
    const late = Promise.withResolvers();
    const groups = [() => late.promise, STALE];
    const here = await page(t, '', { [GROUPS]: () => groups.shift()() });
    await here.visit('#as');
    await here.visit('');
    late.resolve(STALE());
    await settled();
    assert.equal(here.now.prover, null);
    await here.visit('#as');
    assert.deepEqual([here.now.prover !== null, here.now.going, here.now.told], [true, false, null]);
});

test('a confirmation that is refused after the page was left is asked for anew, or says so', async (t) => {
    for (const back of [true, false]) {
        const late = Promise.withResolvers();
        const here = await page(t, '', { [GROUPS]: STALE, [PAIR]: () => late.promise });
        await here.visit('#as');
        here.prove(TYPED);
        await settled();
        assert.equal(here.sent.at(-1), PAIR);
        await here.visit('');
        if (back) await here.visit('#as');
        late.resolve(problem('refused', 403)());
        await settled();
        if (!back) await here.visit('#as');
        assert.deepEqual([here.now.prover !== null, here.now.going, here.now.told?.text], [true, false, back ? 'Something went wrong here. Try again later.' : undefined]);
        t.mock.restoreAll();
    }
});

test('a page that opens with the confirmation moves the focus on after it', async (t) => {
    const groups = [STALE, HOST[GROUPS]];
    const here = await page(t, '#as', { [GROUPS]: () => groups.shift()(), [PAIR]: () => new Response(null, { status: 204 }) });
    here.prove(TYPED);
    await settled();
    assert.deepEqual([here.now.view, here.now.prover, here.now.moved, standingAt(here.now)], ['as', null, true, '#as']);
});

test('an answer about somebody else that comes too late is not shown', async (t) => {
    const late = Promise.withResolvers();
    const here = await page(t, '', { [SEES]: () => late.promise });
    await here.visit('#person=id-alan');
    await here.visit('#person=id-grace');
    late.resolve(json({ services: [] })());
    await settled();
    assert.deepEqual([names(here.now), here.now.of.as.one.name], [['Photos'], 'Grace Hopper']);
});

test('a name of nobody is said, and a failure shows its reference and can be read again', async (t) => {
    const nobody = await page(t, '#group=nobody');
    assert.deepEqual(nobody.now.told, { is: 'wrong', text: 'No such person or group.', link: { name: 'Choose another', to: '#as' } });
    for (const status of [500, 503]) {
        t.mock.restoreAll();
        const failed = () => new Response(null, { status, headers: { 'Ident-Request': 'abcdefghijkl' } });
        const answers = [failed, HOST[GROUPS]];
        const here = await page(t, '#as', { [GROUPS]: () => answers.shift()() });
        assert.deepEqual([here.now.view, here.now.told.reference], ['again', 'abcdefghijkl'], `${status}`);
        here.again();
        await settled();
        assert.deepEqual([here.now.view, here.now.moved], ['as', true]);
    }
});

test('what is open stays in sight while the next is read, and a link to the content changes nothing', async (t) => {
    const late = Promise.withResolvers();
    const here = await page(t, '', { [`${LIST}/${tiles[0].id}`]: () => late.promise });
    const sent = here.sent.length;
    await here.visit('#main');
    assert.equal(here.sent.length, sent);
    await here.visit(`#${tiles[0].id}`);
    assert.deepEqual([here.now.view, here.now.open.name, hereOf(here.now), here.now.told.is], ['list', 'Photos', `/#${tiles[0].id}`, 'working']);
});
