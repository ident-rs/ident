import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fixtures as accounts, own } from '../fixtures/account.ts';
import { fixtures as homes, tiles } from '../fixtures/home.ts';
import { build } from '../tools/build.mjs';
import { opened, type } from './dom.mjs';

const PAGES = ['account', 'consent', 'device', 'home', 'link', 'login', 'recover', 'setup', 'sign-out'];
const out = mkdtempSync(join(tmpdir(), 'ui-plain.'));
await build(join(import.meta.dirname, '..'), out);
const html = Object.fromEntries(PAGES.map((name) => [name, readFileSync(join(out, `pages/${name}.html`), 'utf8')]));
rmSync(out, { recursive: true, force: true });

const at = (id) => document.getElementById(id);
const json = (body) => () => new Response(JSON.stringify(body));
const problem = (slug, status) => () => new Response(JSON.stringify({ type: `https://ident.rs/problem/${slug}`, title: 'A title', status }), { status });
const settled = () => new Promise((done) => setTimeout(done, 20));
const shownIn = (selector) => [...document.querySelectorAll(selector)].filter((one) => one.checkVisibility());

let nth = 0;
/** The page as the browser opens it at `hash`, before a host that gives these answers and no other. */
const loaded = async (name, { hash = '', answers = {} } = {}) => {
    const heard = [];
    const seen = { sent: [], went: [], loads: 0 };
    const tell = (type, more = {}) => { for (const [to, does] of [...heard]) if (to === type) does({ type, persisted: false, preventDefault() { seen.kept = true; }, ...more }); };
    const location = Object.assign(new URL(`https://id.example/${name}${hash}`), { replace(to) { seen.went.push(to); if (to.startsWith('#')) this.hash = to; }, assign: (to) => seen.went.push(to), reload: () => seen.loads++ });
    Object.assign(globalThis, {
        addEventListener: (...one) => heard.push(one),
        removeEventListener: (type, does) => heard.splice(0, heard.length, ...heard.filter((one) => one[0] !== type || one[1] !== does)),
        scrollTo() {},
        ResizeObserver: class { observe() {} },
        history: { state: null, pushState(state) { this.state = state; }, replaceState(state) { this.state = state; }, back() { this.state = null; } },
        location,
        fetch: async (path, { method }) => {
            seen.sent.push(`${method} ${path}`);
            return (answers[`${method} ${path}`] ?? (() => Promise.reject(new TypeError('no network'))))();
        },
    });
    opened(html[name]);
    const { show } = await import(`../script/${name}.ts?${nth++}`);
    await settled();
    const visit = async (to) => {
        location.hash = to;
        tell('hashchange');
        await settled();
    };
    return { show, seen, tell, visit };
};

test('a page that the browser kept is loaded again in every view', async () => {
    for (const name of PAGES) {
        const { fixtures } = await import(`../fixtures/${name}.ts`);
        const { show, seen, tell } = await loaded(name);
        for (const [n, [state, shown]] of Object.entries(fixtures).entries()) {
            show(state, shown);
            tell('pageshow');
            assert.equal(seen.loads, n, `${name}: ${state}, opened and not kept`);
            tell('pageshow', { persisted: true });
            assert.equal(seen.loads, n + 1, `${name}: ${state}`);
        }
    }
});

test('a page that is left with recovery codes, a key or a link in sight keeps none of them', async () => {
    for (const name of ['account', 'link', 'recover', 'setup']) {
        const { fixtures } = await import(`../fixtures/${name}.ts`);
        const { show, seen, tell } = await loaded(name);
        show('codes', fixtures.codes);
        assert.match(at('list').textContent, /AAAAAA/, name);
        tell('beforeunload');
        assert.equal(seen.kept, true, `${name} asks before it drops the codes`);
        seen.kept = false;
        tell('pagehide', { persisted: true });
        tell('beforeunload');
        assert.deepEqual([at('list').textContent, seen.kept], ['', false], `${name} loads again without a question`);
        show('key', fixtures.key);
        assert.notEqual(at('key').textContent, '');
        tell('pagehide', { persisted: true });
        assert.equal(at('key').textContent, '', name);
    }
});

test('no id stands twice in a page', () => {
    for (const name of PAGES) {
        const ids = [...html[name].matchAll(/ id="([^"]+)"/g)].map((m) => m[1]);
        assert.deepEqual(ids.filter((id, n) => ids.indexOf(id) !== n), [], name);
    }
});

test('an act that wants a fresh sign-in shows the part that every page has for it in the place of its question', async () => {
    const { show } = await loaded('account');
    const parts = () => ['question', 'answers', 'renaming', 'proof-heading', 'prove-pair'].filter((id) => at(id).checkVisibility());
    show('ask', accounts.ask);
    assert.deepEqual(parts(), ['question', 'answers']);
    show('prove', accounts.prove);
    assert.deepEqual([parts(), document.activeElement.id], [['proof-heading', 'prove-pair'], 'own-password']);
    show('prove', { ...accounts.prove, own: { ...own, pair: false } });
    assert.deepEqual(parts(), ['proof-heading']);
    const renames = { ...accounts.check.asked, proof: false };
    show('ask', { ...accounts.ask, asked: renames });
    assert.deepEqual(parts(), ['question', 'answers', 'renaming']);
});

const OWN = { id: own.id, username: own.username, email: own.email, name: own.name, role: 'admin', passkeys: own.passkeys, pair: true, codes_left: 8, codes_made: 1_790_000_000 };
const ACCOUNT = { 'GET /api/v1/account': json(OWN), 'GET /api/v1/account/sessions': json({ sessions: own.sessions.map(({ passkey, ...one }) => ({ ...one, ...(passkey && { passkey }) })) }), 'GET /api/v1/account/consents': json({ consents: [] }) };
const escape = () => document.activeElement.dispatchEvent({ type: 'keydown', key: 'Escape' });
const standing = () => [at('over').open, at('passkeys-heading').checkVisibility()];

test('a question opens over the account, and Cancel and Escape close it and give the focus back', async () => {
    const { seen } = await loaded('account', { answers: ACCOUNT });
    const sent = seen.sent.length;
    for (const closed of [() => at('keep').click(), escape]) {
        const remove = shownIn('#passkeys [data-does="remove"]')[1];
        remove.focus();
        remove.click();
        await settled();
        assert.deepEqual([standing(), at('over').getAttribute('aria-label'), document.activeElement.textContent], [[true, true], 'Remove the passkey Key in the drawer?', 'Remove the passkey Key in the drawer?']);
        closed();
        await settled();
        const { does, id } = document.activeElement.dataset;
        assert.deepEqual([standing(), does, id, seen.sent.length], [[false, true], 'remove', own.passkeys[1].id, sent]);
    }
});

test('what runs is not closed away, and says so in the question', async () => {
    const late = Promise.withResolvers();
    await loaded('account', { answers: { ...ACCOUNT, 'DELETE /api/v1/account/pair': () => late.promise } });
    at('unpair').click();
    await settled();
    at('yes').click();
    await settled();
    escape();
    at('keep').click();
    assert.deepEqual([standing(), shownIn('#over [data-says]').map((one) => one.textContent).join(''), at('status').textContent], [[true, true], 'Working.', '']);
    late.resolve(new Response(null, { status: 204 }));
    await settled();
    assert.deepEqual([standing(), at('status').textContent, document.activeElement.id], [[false, true], 'Password removed.', 'unpair']);
});

test('what is shown only once stays at Escape, also where the browser closes the dialog by itself', async () => {
    const { show } = await loaded('account', { answers: ACCOUNT });
    for (const [state, id, done] of [['key', 'key', 'no-key'], ['device', 'link', 'handed'], ['codes', 'list', 'kept']]) {
        show(state, accounts[state]);
        const text = at(id).textContent;
        assert.notEqual(text, '', state);
        escape();
        assert.equal(at('over').dispatchEvent({ type: 'cancel' }), false, state);
        at('over').close();
        at('over').dispatchEvent({ type: 'close' });
        await settled();
        assert.deepEqual([standing(), at(id).textContent], [[true, true], text], state);
        at(done).click();
        await settled();
        assert.deepEqual([standing(), at(id).textContent], [[false, true], ''], state);
    }
});

test('Cancel beside the own name leaves it as it is', async () => {
    const { show, seen } = await loaded('account');
    show('ready', accounts.ready);
    at('rename').click();
    type(at('name'), 'Somebody');
    seen.sent.length = 0;
    shownIn('#naming button').find((one) => one.textContent === 'Cancel').click();
    assert.deepEqual([seen.sent, at('named').checkVisibility(), at('naming').checkVisibility(), document.activeElement.id], [[], true, false, 'rename']);
});

const names = () => shownIn('#sections .name').map((one) => one.textContent);

test('a service is looked for by its name, its description and its section, and a section without one goes', async () => {
    const { show } = await loaded('home');
    show('list', homes.list);
    const all = names();
    const found = (text) => (type(at('find'), text), [names(), shownIn('#sections h2').map((one) => one.textContent), at('matches').children.filter((one) => !one.hidden).map((one) => one.textContent).join('')]);
    assert.deepEqual(found('BACKUP phone'), [['Photos'], ['Library'], '1 of 12 services']);
    assert.deepEqual(found('household rec'), [['Recipes'], ['Household'], '1 of 12 services']);
    assert.deepEqual(found('teapot'), [[], [], 'No service matches.']);
    assert.deepEqual(found(' '), [all, ['Library', 'Household', 'Other services'], '']);
});

test('ten services are not looked through, and what was looked for does not stay', async () => {
    const { show } = await loaded('home');
    const of = (n) => ({ ...homes.list, tiles: homes.list.tiles.slice(0, n) });
    show('list', of(11));
    assert.equal(at('find').checkVisibility(), true);
    type(at('find'), 'photos');
    show('list', of(10));
    assert.deepEqual([at('find').checkVisibility(), names().length], [false, 10]);
});

const ADA = { id: 'id-ada', name: 'Ada Lovelace', username: 'ada', role: 'admin', passkeys: [], pair: true };
const user = (id, name, username, groups) => ({ id, username, email: `${username}@id.example`, email_proof: 'none', name, role: 'member', standing: 'active', groups, passkey: true, pair: false, codes: true });
const group = (name, defined = true) => ({ name, defined });
const [ME, LIST, GROUPS, SEES] = ['account', 'services', 'admin/groups', 'admin/services?groups='].map((path) => `GET /api/v1/${path}`);
const HOST = {
    [ME]: json(ADA),
    [LIST]: json({ services: tiles }),
    [GROUPS]: json({ groups: [group('family'), group('crew', false)], users: [user('id-grace', 'Grace Hopper', 'grace', ['crew', 'family'])], next: 1 }),
    [`${GROUPS}?page=1`]: json({ groups: [group('family'), group('guests')], users: [user('id-alan', 'Alan Turing', 'alan', [])] }),
    [`${SEES}crew,family`]: json({ services: tiles.slice(0, 1), write_up: 'Welcome' }),
    [SEES]: json({ services: [] }),
};

test('an administrator sees the home page as a person or a group sees it, and comes back to the own', async () => {
    const { seen, visit } = await loaded('home', { answers: HOST });
    assert.deepEqual(shownIn('#home a[href="#as"]').length, 1);
    await visit('#as');
    const links = () => shownIn('#as-list a').map((one) => [one.textContent, one.getAttribute('href')]);
    assert.deepEqual(links(), [['family', '#group=family'], ['guests', '#group=guests'], ['Alan Turing', '#person=id-alan'], ['Grace Hopper', '#person=id-grace']]);
    type(at('as-find'), 'GRACE');
    assert.deepEqual(links(), [['Grace Hopper', '#person=id-grace']]);
    await visit('#person=id-grace');
    assert.deepEqual([seen.sent.at(-1), names(), at('text').textContent.startsWith('Welcome'), at('seen-by').textContent.startsWith('As Grace Hopper sees it')], [`${SEES}crew,family`, ['Photos'], true, true]);
    assert.deepEqual([shownIn('#sections a[href^="#"]'), shownIn('#reminders > div')], [[], []], 'the guide of a service opens for those alone who see it');
    await visit('#person=id-alan');
    assert.deepEqual([seen.sent.at(-1), names(), shownIn('[data-part="empty"] p').map((one) => one.textContent)], [SEES, [], ['Nothing here for you yet.']]);
    await visit('');
    assert.deepEqual([names().length, at('seen-by').checkVisibility(), seen.went], [tiles.length, false, []]);
});

test('nobody but an administrator is shown anything of it', async () => {
    const { seen, visit } = await loaded('home', { hash: '#person=id-grace', answers: { ...HOST, [ME]: json({ ...ADA, role: 'member' }) } });
    assert.deepEqual([location.hash, seen.went, seen.sent.filter((one) => one.includes('/admin/'))], ['', ['#'], []], 'the browser leads back past it');
    await visit('');
    assert.deepEqual([names().length, shownIn('#home a[href="#as"]')], [tiles.length, []]);
    const refused = await loaded('home', { hash: '#as', answers: { ...HOST, [GROUPS]: problem('forbidden', 403) } });
    assert.deepEqual([location.hash, shownIn('#as-list a'), refused.seen.sent.at(-1)], ['', [], GROUPS]);
});

test('a sign-in that is not fresh is confirmed first, and Cancel leads back to the own services', async () => {
    const { visit } = await loaded('home', { answers: { ...HOST, [GROUPS]: problem('step-up', 403) } });
    await visit('#as');
    assert.deepEqual([at('proof-heading').checkVisibility(), at('prove-pair').checkVisibility(), document.activeElement.id], [true, true, 'own-password']);
    assert.deepEqual([at('over').open, names().length], [true, tiles.length], 'over the own services');
    escape();
    await settled();
    assert.equal(location.hash, '');
    await visit('');
    assert.deepEqual([at('proof-heading').checkVisibility(), names().length], [false, tiles.length]);
});

const STALE = problem('step-up', 403);
const PAIR = 'POST /api/v1/step-up/pair';
const typed = () => {
    type(at('own-password'), 'correct horse battery');
    type(at('own-code'), '123456');
    at('prove-pair').querySelector('button').click();
};
const asks = () => [at('proof-heading').checkVisibility(), at('prove-pair').querySelector('button').getAttribute('aria-disabled'), at('over').querySelector('[data-says]').textContent];

test('a confirmation that was asked for before the page was left is asked for anew', async () => {
    const late = Promise.withResolvers();
    const groups = [() => late.promise, STALE];
    const { visit } = await loaded('home', { answers: { ...HOST, [GROUPS]: () => groups.shift()() } });
    await visit('#as');
    await visit('');
    late.resolve(STALE());
    await settled();
    await visit('#as');
    assert.deepEqual(asks(), [true, 'false', '']);
});

test('a confirmation that is refused after the page was left is asked for anew, or says so', async () => {
    for (const back of [true, false]) {
        const late = Promise.withResolvers();
        const { seen, visit } = await loaded('home', { answers: { ...HOST, [GROUPS]: STALE, [PAIR]: () => late.promise } });
        await visit('#as');
        typed();
        await settled();
        assert.equal(seen.sent.at(-1), PAIR);
        await visit('');
        if (back) await visit('#as');
        late.resolve(problem('refused', 403)());
        await settled();
        if (!back) await visit('#as');
        assert.deepEqual(asks(), [true, 'false', back ? 'Something went wrong here. Try again later.Reference: ' : '']);
    }
});

test('a page that opens with the confirmation moves the focus on after it', async () => {
    const groups = [STALE, HOST[GROUPS], HOST[`${GROUPS}?page=1`]];
    await loaded('home', { hash: '#as', answers: { ...HOST, [GROUPS]: () => groups.shift()(), [PAIR]: () => new Response(null, { status: 204 }) } });
    typed();
    await settled();
    assert.deepEqual([at('as-list').checkVisibility(), document.activeElement.id], [true, 'as-heading']);
});

test('what was looked for among the own services does not narrow those of somebody else', async () => {
    const { visit } = await loaded('home', { answers: { ...HOST, [LIST]: json({ services: homes.list.tiles }), [SEES]: json({ services: homes.list.tiles }) } });
    type(at('find'), 'teapot');
    assert.deepEqual(names(), []);
    await visit('#person=id-alan');
    assert.deepEqual([at('find').value, names().length, at('matches').textContent === '' || at('matches').children.every((one) => one.hidden)], ['', homes.list.tiles.length, true]);
});

test('an answer about somebody else that comes too late is not shown', async () => {
    const late = Promise.withResolvers();
    const { visit } = await loaded('home', { answers: { ...HOST, [SEES]: () => late.promise } });
    await visit('#person=id-alan');
    await visit('#person=id-grace');
    late.resolve(json({ services: [] })());
    await settled();
    assert.deepEqual([names(), at('seen-by').textContent.startsWith('As Grace Hopper')], [['Photos'], true]);
    const gone = Promise.withResolvers();
    const other = await loaded('home', { answers: { ...HOST, [SEES]: () => gone.promise } });
    await other.visit('#person=id-alan');
    await other.visit('');
    gone.resolve(json({ services: [] })());
    await settled();
    assert.deepEqual([names().length, at('seen-by').checkVisibility()], [tiles.length, false]);
});

test('a name of nobody is said, and a failure shows its reference', async () => {
    await loaded('home', { hash: '#group=nobody', answers: HOST });
    assert.match(at('alert').textContent, /^No such person or group/);
    for (const status of [500, 503]) {
        await loaded('home', { hash: '#as', answers: { ...HOST, [GROUPS]: () => new Response(null, { status, headers: { 'Ident-Request': 'abcdefghijkl' } }) } });
        assert.match(at('alert').textContent, /Reference: abcdefghijkl$/, `${status}`);
    }
});
