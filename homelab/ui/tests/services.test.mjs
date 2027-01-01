import assert from 'node:assert/strict';
import { test } from 'node:test';
import { me } from '../fixtures/admin.ts';
import { LOGO } from '../fixtures/home.ts';
import { rows, service as full } from '../fixtures/services.ts';
import { send } from '../script/api.ts';
import { arranged, bodyOf, changed, completed, EMPTY, faults, groupsOf, hashOf, hasRoom, headingsOf, isFree, LIST, listOf, lostIn, namedIn, NEW, orderOf, PAGE, placeOf, same, tidy, wholeOf } from '../script/form.ts';
import { options } from '../script/group.ts';
import { spotOf } from '../script/listed.ts';
import { bare } from '../script/logo.ts';
import { looked, lookIn, turnedBy } from '../script/look.ts';
import { crowded, differences, follow, goingWith, hidden, isTyped, isUnsaved, manyFollow, movedTo, picturesIn, savedAs, unseenOf, WORDS } from '../script/served.ts';
import { serving } from '../script/serving.ts';
import { remindersOf } from '../script/tiles.ts';
import { limited, TOLD } from '../script/told.ts';
import { answered, host } from './services-host.mjs';

const service = { ...full, write_up: full.write_up.replace(/^!\[.*\n\n/m, '') };
const S = '/api/v1/admin/services';
const [PHOTOS, BOOKS] = rows;
const HERE = { at: 'service', id: PHOTOS.id };
const THERE = { at: 'service', id: BOOKS.id };
const ONE = `${S}/${PHOTOS.id}`;
const [GET, PUT, POST, ORDER] = [`GET ${ONE}`, `PUT ${ONE}`, `POST ${S}`, `PUT ${S}`];
const typed = { ...service, name: 'Family photos ' };
const sent = tidy(typed);
const theirs = { ...service, description: 'Changed elsewhere' };
const SAVED = 'Family photos is saved.';

const json = (body) => () => new Response(JSON.stringify(body));
const gone = () => new Response(null, { status: 204 });
const problem = (slug, status, headers) => () => new Response(JSON.stringify({ type: `https://ident.rs/problem/${slug}`, title: 'A title', status }), { status, headers });
const silent = () => Promise.reject(new TypeError('no network'));
const CHANGED = problem('changed', 409);
const listed = (version, services = rows, texts = {}) => json({ version, services, ...texts });
const whole = (version, of = service) => json({ version, service: of });
/** What the page asks for besides the services: who is signed in, the groups with their people, and what the home page reminds of. */
const BESIDE = /^GET \/api\/v1\/(?:account|admin\/groups.*|services)$/;
const settled = () => new Promise((done) => setTimeout(done, 20));

/** The page before a host that gives these answers, or else what one with services of its own says. */
const page = async (t, answers = {}, place = HERE, own = null) => {
    const beside = own ?? host();
    const written = { [`GET ${S}`]: listed(4), [GET]: whole(4), 'POST /api/v1/login/passkey/start': json({}), 'POST /api/v1/step-up/passkey': json({}) };
    const given = { ...(own === null && written), ...answers };
    const seen = { all: [], sent: [], named: new Set(), said: [], went: [], hashes: [], last: null, renewed: 0 };
    t.mock.method(globalThis, 'fetch', async (path, { method, headers, body }) => {
        const ask = `${method} ${path}`;
        if (method !== 'GET') seen.named.add(headers['Ident-Account']);
        seen.all.push(ask);
        if (!BESIDE.test(ask)) seen.sent.push([ask, body].filter(Boolean).join(' '));
        const next = given[ask];
        await new Promise(setImmediate);
        if (next !== undefined) return (Array.isArray(next) ? (next.length > 1 ? next.shift() : next[0]) : next)();
        if (own === null && !BESIDE.test(ask)) return gone();
        const { status, body: text } = beside.answer(method, path, body && JSON.parse(body));
        return new Response(text === undefined ? null : JSON.stringify(text), { status });
    });
    const draw = (shown) => {
        if (shown.said !== null && shown.said !== seen.last?.said && shown.said.is !== 'working') seen.said.push(shown.said.text);
        seen.last = shown;
    };
    const presses = serving({ request: send, asserted: async () => ({ made: 'assertion' }), draw, go: (to) => seen.went.push(to), at: (hash) => seen.hashes.push(hash), renewed: () => seen.renewed++ });
    const open = async (to) => (presses.open(`https://id.example/services${hashOf(to)}`), settled());
    presses.open(`https://id.example/services${hashOf(place)}`);
    await presses.load();
    const from = seen.sent.length;
    const remove = async () => (presses.ask('remove'), presses.act());
    return { ...presses, open, remove, seen, own, since: () => seen.sent.slice(from), says: () => seen.last.said?.text ?? null, typing: () => isTyped(seen.last) };
};
const body = (version, of) => JSON.stringify({ version, service: of });
const READ = [`GET ${S}`, GET];

test('the list and the service that the address names are read', async (t) => {
    const { seen, says, typing } = await page(t);
    assert.deepEqual([seen.sent, says()], [READ, null]);
    assert.deepEqual([seen.last.rows, seen.last.draft, seen.last.held, typing()], [rows, service, 'done', false]);
    assert.ok(seen.last.groups.some(({ name }) => name === 'household') && seen.last.people.length > 0);
});

test('who has no session goes to the sign-in, and who is no administrator asks for no list', async (t) => {
    const out = await page(t, { 'GET /api/v1/account': problem('anonymous', 403) });
    assert.deepEqual([out.seen.last.is, out.seen.went, out.seen.sent], ['signed-out', ['/login'], []]);
    const other = await page(t, { 'GET /api/v1/account': json({ id: me.id, name: me.name, username: me.username, role: 'member', passkeys: [], pair: true }) });
    assert.deepEqual([other.seen.sent, other.seen.last.is, other.seen.last.me.id], [[], 'forbidden', me.id]);
});

test('a service is saved once, against the version it was read at', async (t) => {
    const { type, save, seen, since, says, typing } = await page(t, { [`GET ${S}`]: [listed(3), listed(5)], [GET]: [whole(4), whole(5, sent)] });
    await save();
    assert.deepEqual([since(), says()], [[], WORDS.unchanged]);
    type(typed);
    assert.equal(typing(), true);
    await Promise.all([save(), save()]);
    assert.deepEqual([since(), says(), [...seen.named], seen.renewed], [[`${PUT} ${body(4, sent)}`, ...READ], SAVED, [me.id], 1]);
    assert.deepEqual([seen.last.draft, typing()], [sent, false]);
    type({ heading: 'Pictures' });
    await save();
    assert.ok(since().at(3).startsWith(`${PUT} {"version":5,`));
});

test('what is typed while a service is saved stays, and is not saved', async (t) => {
    const { type, save, seen, says, typing } = await page(t, { [GET]: [whole(4), whole(5, sent)] });
    type(typed);
    const saving = save();
    await new Promise(setImmediate);
    type({ heading: 'Later' });
    await saving;
    assert.deepEqual([says(), seen.last.draft.heading, typing(), seen.last.theirs], [SAVED, 'Later', true, null]);
});

test('a new service names no version while none was ever made, and then stands at its place', async (t) => {
    const { type, save, seen, since, says, typing } = await page(t, { [`GET ${S}`]: [json({ services: [] }), listed(1, [PHOTOS])], [POST]: json({ id: PHOTOS.id }) }, NEW);
    type(service);
    await save();
    assert.deepEqual([since(), says()], [[`${POST} ${JSON.stringify({ service: tidy(service) })}`, ...READ], 'Photos is added.']);
    assert.deepEqual([seen.last.place, typing(), seen.hashes], [HERE, false, [hashOf(HERE)]]);
});

test('a change that was overtaken keeps what is typed, shows the other one, and nothing is sent again before one of them is chosen', async (t) => {
    const { type, save, keep, seen, since, says, typing } = await page(t, { [`GET ${S}`]: [listed(4), listed(7)], [GET]: [whole(4), whole(7, theirs), whole(8, { ...sent, description: theirs.description })], [PUT]: [CHANGED, gone] });
    type(typed);
    await save();
    assert.deepEqual([since(), says(), seen.last.met], [[`${PUT} ${body(4, sent)}`, ...READ], null, 1]);
    assert.deepEqual([seen.last.draft, typing(), seen.last.theirs], [typed, true, theirs]);
    await save();
    assert.deepEqual([since().length, seen.last.met, seen.last.theirs], [3, 2, theirs]);
    keep();
    assert.deepEqual([seen.last.draft.name, seen.last.draft.description, seen.last.over.took.filter(({ by }) => by === 'theirs').map(({ name }) => name)], [typed.name, theirs.description, ['Description']]);
    await save();
    assert.deepEqual([since()[3], says(), seen.last.theirs, seen.last.over], [`${PUT} ${body(7, { ...sent, description: theirs.description })}`, SAVED, null, null]);
});

test('the one who changed a service or a text of the home page is named', async (t) => {
    const cases = [
        [THERE, { act: 'service-changed', on: { kind: 'service', id: BOOKS.id, name: 'Books' } }, { name: 'Ours' }, (own) => { own.state.services[1].description = 'Theirs'; own.state.version += 2; }],
        [PAGE, { act: 'services-ordered', on: { kind: 'services' } }, { write_up: 'Ours' }, (own) => { own.state.texts.write_up = 'Theirs'; own.state.version += 2; }],
    ];
    for (const [place, act, more, change] of cases) {
        const own = host();
        const { type, save, seen } = await page(t, {}, place, own);
        type(more);
        change(own);
        own.log(act);
        own.log({ act: 'service-added', on: { kind: 'service', id: 'another' }, who: { kind: 'administrator', id: 'id-mary', username: 'mary' } });
        await save();
        assert.deepEqual([seen.last.theirs !== null, seen.last.by], [true, { name: 'Grace Hopper' }], place.at);
    }
});

test('nobody is named where one changed a text of the home page and another moved a service', async (t) => {
    const own = host();
    const { type, save, seen } = await page(t, {}, PAGE, own);
    type({ write_up: 'Ours' });
    own.state.texts.write_up = 'Theirs';
    own.state.version += 2;
    const on = { kind: 'services' };
    own.log({ act: 'services-ordered', on });
    own.log({ act: 'services-ordered', on, who: { kind: 'administrator', id: 'id-mary', username: 'mary' } });
    await save();
    assert.deepEqual([seen.last.theirs !== null, seen.last.by], [true, null]);
});

test('the other change can be taken in place of what is typed', async (t) => {
    const { type, save, discard, seen, typing } = await page(t, { [GET]: [whole(4), whole(7, theirs)], [PUT]: CHANGED });
    type(typed);
    await save();
    discard();
    assert.deepEqual([seen.last.draft, typing(), seen.last.theirs], [theirs, false, null]);
});

test('undo gives what is saved now, also where somebody else has saved it', async (t) => {
    const { type, save, undo, seen, since, typing } = await page(t, { [GET]: [whole(4), whole(7, theirs)], [PUT]: [CHANGED, gone] });
    type(typed);
    undo();
    assert.deepEqual([seen.last.draft, typing()], [service, false]);
    type(typed);
    await save();
    undo();
    assert.deepEqual([seen.last.draft, typing(), seen.last.theirs], [theirs, false, null]);
    type({ name: 'Mine' });
    await save();
    assert.equal(since().filter((one) => one.startsWith(PUT)).at(-1), `${PUT} ${body(7, tidy({ ...theirs, name: 'Mine' }))}`);
});

test('each field that two changed is named, also where only a picture is another', async (t) => {
    const { type, seen } = await page(t);
    const [app, ...apps] = service.apps;
    type({ groups: ['guests'] });
    const all = differences(seen.last, { ...service, groups: [], banner: PLAN.id, apps: [{ ...app, logo: PHOTO.id }, ...apps] });
    assert.deepEqual(all.map(({ name, by }) => [name, by]), [['Who sees it', 'both'], ['Banner', 'theirs'], ['Apps', 'theirs']]);
    assert.deepEqual([all[0].theirs[0].text, all[1].theirs[0].picture, all[2].theirs[0].picture, all[2].theirs[0].only], ['Nobody', PLAN.id, PHOTO.id, true]);
});

test('a change overtaken by one of another service goes on by itself, once', async (t) => {
    const other = () => ({ [`GET ${S}`]: [listed(4), listed(7), listed(9)], [GET]: [whole(4), whole(7), whole(9)] });
    const saved = await page(t, { ...other(), [PUT]: [CHANGED, gone] });
    saved.type(typed);
    await saved.save();
    assert.deepEqual([saved.since().slice(0, 4), saved.seen.said], [[`${PUT} ${body(4, sent)}`, ...READ, `${PUT} ${body(7, sent)}`], [SAVED]]);
    const again = await page(t, { ...other(), [PUT]: CHANGED });
    again.type(typed);
    await again.save();
    assert.equal(again.since().filter((one) => one.startsWith(PUT)).length, 2);
    assert.deepEqual([again.says(), again.seen.last.draft, again.seen.last.theirs], [TOLD.changed, typed, null]);
    const added = await page(t, { ...other(), [POST]: [CHANGED, json({ id: 'new' })], [`GET ${S}/new`]: whole(9, sent) }, NEW);
    added.type(typed);
    await added.save();
    assert.deepEqual([added.since().slice(0, 3), added.says()], [[`${POST} ${body(4, sent)}`, `GET ${S}`, `${POST} ${body(7, sent)}`], 'Family photos is added.']);
    const marked = [{ ...PHOTOS, logo: 'anotherlogoanotherlogo' }, ...rows.slice(1)];
    const logo = await page(t, { ...other(), [`GET ${S}`]: [listed(4), listed(7, marked)], [MARK]: [CHANGED, gone] });
    await logo.logo(Promise.resolve(PICTURE));
    await logo.save();
    assert.deepEqual([logo.says(), logo.since().filter((one) => one.startsWith(MARK)).length], [TOLD.changed, 1], 'the logo of now is another');
});

test('what cannot be read after an overtaken change is not saved over', async (t) => {
    const { type, save, load, seen, since, says } = await page(t, { [GET]: [whole(4), problem('busy', 503), whole(7, theirs)], [PUT]: CHANGED });
    type(typed);
    await save();
    assert.deepEqual([says(), seen.last.said.again, seen.last.draft], [WORDS.undone, true, typed]);
    await load();
    assert.deepEqual([says(), seen.last.met, seen.last.draft, seen.last.theirs], [null, 1, typed, theirs]);
    assert.equal(since().filter((one) => one.startsWith('PUT')).length, 1);
});

test('what is typed for a service that somebody removed becomes a new one', async (t) => {
    const { type, save, seen, since, says, typing } = await page(t, { [`GET ${S}`]: [listed(4), listed(7, [BOOKS])], [GET]: [whole(4), problem('missing', 404)], [PUT]: CHANGED, [POST]: json({ id: BOOKS.id }), [`GET ${S}/${BOOKS.id}`]: whole(8, sent) });
    type(typed);
    await save();
    assert.deepEqual([says(), seen.last.place, seen.last.draft, typing(), seen.hashes], [WORDS.orphaned, NEW, typed, true, ['#new']]);
    await save();
    assert.equal(since()[3], `${POST} ${body(7, sent)}`);
});

test('a place is left at once with nothing typed, and with something typed only on purpose', async (t) => {
    const { type, open, close, act, seen, since, says, typing } = await page(t, { [`GET ${S}/${BOOKS.id}`]: whole(4) });
    type(typed);
    await open(THERE);
    assert.deepEqual([since(), seen.last.place, seen.last.asks, seen.hashes], [[], HERE, { act: 'leave' }, [hashOf(HERE)]]);
    close();
    assert.deepEqual([seen.last.asks, seen.last.draft], [null, typed]);
    await open(THERE);
    await act();
    assert.deepEqual([seen.last.place, typing(), seen.last.draft, seen.hashes.at(-1)], [THERE, false, service, hashOf(THERE)]);
    await open(LIST);
    assert.deepEqual([seen.last.place, says()], [LIST, null]);
});

const put = (heading, at, ...ids) => ({ does: 'put', ids, heading, at });
const names = (all) => orderOf(all).map(({ heading, services }) => [heading, services.map((id) => all.find((one) => one.id === id).name).join(' ')]);

test('services and sections move, and an empty section is gone', () => {
    const [LIBRARY, HOUSE, REST] = [['Library', 'Photos Books Media'], ['Household', 'Shared Files Calendar Recipes'], ['', 'Router']];
    const id = (name) => rows.find((one) => one.name === name).id;
    for (const [change, want] of [
        [put('Library', 1, PHOTOS.id), [['Library', 'Books Photos Media'], HOUSE, REST]],
        [put('Library', 0, PHOTOS.id), [LIBRARY, HOUSE, REST]],
        [put('Household', 1, PHOTOS.id), [['Library', 'Books Media'], ['Household', 'Shared Files Photos Calendar Recipes'], REST]],
        [put('Library', 99, id('Router')), [['Library', 'Photos Books Media Router'], HOUSE]],
        [put('Fun', 0, id('Media'), id('Recipes')), [['Library', 'Photos Books'], ['Household', 'Shared Files Calendar'], REST, ['Fun', 'Media Recipes']]],
        [{ does: 'shift', heading: 'Library', at: 1 }, [HOUSE, LIBRARY, REST]],
        [{ does: 'shift', heading: '', at: 0 }, [REST, LIBRARY, HOUSE]],
        [{ does: 'rename', heading: 'Library', to: 'Reading' }, [['Reading', LIBRARY[1]], HOUSE, REST]],
    ]) assert.deepEqual(names(arranged(rows, change)), want);
    assert.deepEqual(names(arranged([PHOTOS, rows[6], BOOKS], { does: 'shift', heading: 'Library', at: 1 })), [REST, ['Library', 'Photos Books']]);
    assert.deepEqual(['Fun', 'Library', '', 'x'.repeat(65)].map((typed) => isFree(typed, rows)), [true, false, false, false]);
});

const UNWRITTEN = { write_up: '', sections: [] };
const order = (version, all, texts = UNWRITTEN) => `${ORDER} ${JSON.stringify({ version, ...bodyOf({ rows: all, texts }) })}`;

test('a move is one request with all sections, and none when nothing moves', async (t) => {
    const turned = arranged(rows, put('Library', 1, PHOTOS.id));
    const { arrange, seen, since } = await page(t, { [`GET ${S}`]: [listed(4), listed(5, turned)] }, LIST);
    await arrange(put('Library', 0, PHOTOS.id));
    const moving = arrange(put('Library', 1, PHOTOS.id));
    assert.deepEqual(seen.last.rows, turned, 'at once');
    await moving;
    assert.deepEqual([since(), seen.said], [[order(4, turned), `GET ${S}`], [movedTo('Photos', 'Library', 2, 3)]]);
    await arrange({ does: 'shift', heading: 'Library', at: 1 });
    await arrange({ does: 'rename', heading: 'Library', to: 'Reading' });
    assert.deepEqual(seen.said.slice(1), ['Library: 2 of 3.', 'Reading is saved.']);
});

test('a move that is refused is taken back', async (t) => {
    const { arrange, seen, since, says } = await page(t, { [ORDER]: [CHANGED, problem('busy', 503)] }, LIST);
    await arrange(put('Library', 1, PHOTOS.id));
    assert.deepEqual([says(), since().length, seen.last.rows], [WORDS.unmoved, 2, rows]);
    await arrange(put('Library', 1, PHOTOS.id));
    assert.deepEqual([says(), since().length, seen.last.rows], [TOLD.busy, 3, rows]);
});

test('moves that are pressed while one runs add up, and go in one request after it', async (t) => {
    const up = (at) => put('Library', at, rows[2].id);
    const [once, twice] = [arranged(rows, up(1)), arranged(rows, up(0))];
    const both = arranged(twice, { does: 'rename', heading: 'Library', to: 'Reading' });
    const { arrange, seen, since, says } = await page(t, { [`GET ${S}`]: [listed(4), listed(5, once), listed(6, both)] }, LIST);
    const moving = arrange(up(1));
    await arrange(up(0));
    await arrange({ does: 'rename', heading: 'Library', to: 'Reading' });
    assert.deepEqual([seen.last.rows, seen.last.sections], [both, headingsOf(rows)]);
    await moving;
    assert.deepEqual([since(), says(), seen.last.rows], [[order(4, once), `GET ${S}`, order(5, both), `GET ${S}`], 'Reading is saved.', both]);
    const other = await page(t, { [ORDER]: problem('busy', 503) }, LIST);
    const refused = other.arrange(up(1));
    await other.arrange(up(0));
    await refused;
    assert.deepEqual([other.since().length, other.says(), other.seen.last.rows], [1, TOLD.busy, rows]);
});

test('the form for a section opens and closes while a move is saved, and what it sends follows', async (t) => {
    const { arrange, ask, close, seen, own } = await page(t, {}, LIST, host());
    const moving = arrange(put('Library', 1, PHOTOS.id));
    ask('make', PHOTOS.id);
    assert.deepEqual(seen.last.asks, { act: 'make', ids: [PHOTOS.id] });
    close();
    assert.equal(seen.last.asks, null);
    ask('rename', 'Library');
    await arrange({ does: 'rename', heading: 'Library', to: 'Reading' });
    await moving;
    assert.deepEqual([seen.last.asks, own.service('Photos').heading], [null, 'Reading']);
});

test('a change from the form for a section that is not done opens it again with what was typed', async (t) => {
    const named = { does: 'rename', heading: 'Library', to: 'Reading' };
    const { arrange, ask, close, seen, since } = await page(t, { [ORDER]: problem('busy', 503) }, LIST);
    ask('rename', 'Library');
    await arrange(named);
    assert.deepEqual([seen.last.asks, seen.last.said, seen.last.rows], [{ act: 'rename', heading: 'Library', typed: 'Reading', wrong: TOLD.busy }, null, rows]);
    close();
    ask('make');
    const moving = arrange(put('Fun', 0, PHOTOS.id, BOOKS.id));
    assert.equal(seen.last.asks, null);
    await moving;
    assert.deepEqual(seen.last.asks, { act: 'make', ids: [PHOTOS.id, BOOKS.id], typed: 'Fun', wrong: TOLD.busy });
    close();
    await arrange(put('Library', 1, PHOTOS.id));
    assert.deepEqual([seen.last.asks, since().length], [null, 3], 'a move has no form');
    const away = await page(t, { [ORDER]: silent, [`GET ${S}`]: [listed(4), silent] }, LIST);
    away.ask('rename', 'Library');
    await away.arrange(named);
    assert.deepEqual([away.seen.last.asks.typed, away.seen.last.asks.wrong, away.says()], ['Reading', TOLD.undecided, TOLD.undecided]);
    const there = arranged(rows, named);
    const stale = await page(t, { [`GET ${S}`]: [listed(4), silent] }, LIST);
    stale.ask('rename', 'Library');
    await stale.arrange(named);
    assert.deepEqual([stale.seen.last.asks, stale.says(), stale.seen.last.rows], [null, TOLD.stale, there], 'it is done');
});

test('a move without an answer is done when the list reads as it was sent, and is no change of somebody else', async (t) => {
    const there = arranged(rows, put('Household', 0, PHOTOS.id));
    const moved = whole(5, { ...service, heading: 'Household' });
    for (const [lists, reads, want] of [
        [[listed(4), listed(5, there)], [whole(4), moved], movedTo('Photos', 'Household', 1, 4)],
        [[listed(4), silent, listed(5, there)], [whole(4), moved], TOLD.undecided],
        [[listed(4), listed(5, there)], [whole(4), silent, moved], TOLD.stale],
    ]) {
        const { arrange, type, load, seen, says } = await page(t, { [ORDER]: silent, [`GET ${S}`]: lists, [GET]: reads });
        type(typed);
        await arrange(put('Household', 0, PHOTOS.id));
        assert.equal(says(), want);
        if (seen.last.said.again) await load();
        assert.deepEqual([seen.last.draft, seen.last.theirs, seen.last.rows], [{ ...typed, heading: 'Household' }, null, there], want);
    }
});

test('the form follows its service into another section, and what is typed stays', async (t) => {
    const moved = { ...service, heading: 'Household' };
    const there = arranged(rows, put('Household', 0, PHOTOS.id));
    const lists = [listed(4), listed(5, there), listed(6, arranged(there, { does: 'rename', heading: 'Household', to: 'Home' }))];
    const { arrange, type, save, seen, since } = await page(t, { [`GET ${S}`]: lists, [GET]: [whole(4), whole(5, moved), whole(6, { ...moved, heading: 'Home' })] });
    type(typed);
    await arrange(put('Household', 0, PHOTOS.id));
    assert.deepEqual([seen.last.draft, seen.last.theirs], [{ ...typed, heading: 'Household' }, null]);
    await arrange({ does: 'rename', heading: 'Household', to: 'Home' });
    assert.deepEqual([seen.last.draft, seen.last.theirs], [{ ...typed, heading: 'Home' }, null]);
    await save();
    assert.ok(since().includes(`${PUT} ${body(6, { ...sent, heading: 'Home' })}`));
});

test('a move beside something typed does not make its version old', async (t) => {
    const { type, arrange, save, seen, since } = await page(t, { [`GET ${S}`]: [listed(4), listed(5)], [GET]: [whole(4), whole(5)] });
    type(typed);
    await arrange(put('Library', 2, BOOKS.id));
    assert.deepEqual([seen.last.draft, seen.last.theirs], [typed, null]);
    await save();
    assert.equal(since()[3], `${PUT} ${body(5, sent)}`);
});

const ORDERED = [['Library', ['a', 'b', 'c']], ['Household', ['d']]];
test('what is dragged goes where it is let go, before or after what it is over', () => {
    for (const [moved, over, below, want] of [
        [{ id: 'a' }, { heading: 'Library', id: 'c' }, false, { heading: 'Library', at: 1 }],
        [{ id: 'a' }, { heading: 'Library', id: 'c' }, true, { heading: 'Library', at: 2 }],
        [{ id: 'a' }, { heading: 'Household', id: 'd' }, true, { heading: 'Household', at: 1 }],
        [{ id: 'd' }, { heading: 'Library' }, true, { heading: 'Library', at: 0 }],
        [{ id: 'a' }, { heading: 'Library', id: 'a' }, true, null],
        [{ heading: 'Library' }, { heading: 'Household' }, true, { heading: 'Household', at: 1 }],
        [{ heading: 'Library' }, { heading: 'Household' }, false, { heading: 'Household', at: 0 }],
        [{ heading: 'Library' }, { heading: 'Library' }, true, null],
    ]) assert.deepEqual(spotOf(ORDERED, moved, over, below), want, JSON.stringify([moved, over, below]));
});

test('the third press on a header gives the arranged order back, and only where there is one', () => {
    const heads = ['Name', 'Section'];
    const pressed = (arranged, ...all) => all.reduce((look, head) => ({ ...look, ...turnedBy(look, head, arranged) }), lookIn('#services', heads, arranged));
    assert.deepEqual([pressed(true), pressed(true, 'Name'), pressed(true, 'Name', 'Name'), pressed(true, 'Name', 'Name', 'Name')].map(({ by, down }) => [by, down]), [['', false], ['Name', false], ['Name', true], ['', false]]);
    assert.deepEqual(pressed(true, 'Name', 'Name', 'Section').by, 'Section');
    assert.deepEqual([pressed(false), pressed(false, 'Section', 'Section', 'Section')].map(({ by, down }) => [by, down]), [['Name', false], ['Section', false]]);
    assert.deepEqual([looked('#services', pressed(true, 'Name'), heads, true), looked('#services', pressed(true), heads, true), looked('#services', pressed(false), heads)], ['#services&sort=name', '#services', '#services']);
    assert.equal(lookIn('#services&sort=-section', heads, true).by, 'Section');
});

const MARK = `PUT ${ONE}/logo`;
const PICTURE = { png: 'iVBORw0', url: 'blob:1' };

test('a logo is sent with the save, after the service and against the version that gave', async (t) => {
    const { logo, type, save, seen, since, says, typing } = await page(t, { [`GET ${S}`]: [listed(4), listed(5), listed(6)], [GET]: [whole(4), whole(5, sent), whole(6, sent)] });
    type(typed);
    await logo(Promise.resolve(PICTURE));
    assert.deepEqual([since(), seen.last.logo], [[], PICTURE]);
    await save();
    assert.deepEqual([since(), says()], [[`${PUT} ${body(4, sent)}`, GET, `${MARK} {"version":5,"logo":"iVBORw0"}`, ...READ], SAVED]);
    assert.deepEqual([seen.last.logo, typing(), [...seen.named]], [null, false, [me.id]]);
    await logo('');
    assert.deepEqual([seen.last.logo, since().length], ['', 5]);
    await save();
    assert.deepEqual([since().slice(5), seen.last.logo], [[`${MARK} {"version":6,"logo":""}`, ...READ], null]);
    await save();
    assert.equal(says(), WORDS.unchanged);
});

test('a logo that is chosen for a new service goes along to its place', async (t) => {
    const { logo, type, save, seen, since, says, typing } = await page(t, { [POST]: json({ id: PHOTOS.id }), [MARK]: [problem('busy', 503), gone] }, NEW);
    type(service);
    await logo(Promise.resolve(PICTURE));
    await save();
    assert.deepEqual([says(), seen.last.place, seen.last.logo, typing()], [WORDS.unpictured, HERE, PICTURE, false]);
    await save();
    assert.deepEqual([since().filter((one) => /^(POST|PUT)/.test(one)), says(), seen.last.logo], [[`${POST} ${body(4, tidy(service))}`, `${MARK} {"version":4,"logo":"iVBORw0"}`, `${MARK} {"version":4,"logo":"iVBORw0"}`], 'Photos is saved.', null]);
});

test('a logo that is chosen is left only on purpose, and stays when it could not be saved', async (t) => {
    const { logo, save, open, close, seen, since, says } = await page(t, { [MARK]: [CHANGED, CHANGED, problem('anonymous', 403)] });
    await logo(Promise.resolve(null));
    assert.deepEqual([says(), seen.last.logo], [WORDS.file, null]);
    await save();
    assert.deepEqual([since(), says()], [[], WORDS.unchanged]);
    await logo(Promise.resolve(PICTURE));
    await open(THERE);
    assert.deepEqual([seen.last.asks, seen.last.place], [{ act: 'leave' }, HERE]);
    close();
    await save();
    assert.deepEqual([says(), seen.last.logo], [TOLD.changed, PICTURE]);
    await save();
    assert.deepEqual([says(), seen.last.logo], [TOLD.over, PICTURE]);
    await logo(null);
    await open(THERE);
    assert.deepEqual([seen.last.logo, seen.last.place], [null, THERE]);
    const away = await page(t, { [`GET ${S}`]: [listed(4), listed(7, [BOOKS])], [GET]: [whole(4), problem('missing', 404)], [MARK]: CHANGED });
    await away.logo(Promise.resolve(PICTURE));
    await away.save();
    assert.deepEqual([away.says(), away.seen.last.place, away.seen.last.draft, away.seen.last.logo], [WORDS.orphaned, NEW, service, PICTURE]);
});

test('of two files the one chosen last is the logo, however long the first takes', async (t) => {
    const later = { png: 'bGF0ZXI', url: 'blob:2' };
    const { logo, save, open, seen, since, says } = await page(t);
    const slow = () => {
        const { promise, resolve } = Promise.withResolvers();
        const chosen = logo(promise);
        return () => (resolve(later), chosen);
    };
    const first = slow();
    await logo(Promise.resolve(PICTURE));
    await first();
    assert.equal(seen.last.logo, PICTURE);
    const second = slow();
    await logo(null);
    await second();
    assert.equal(seen.last.logo, null);
    await logo(Promise.resolve(PICTURE));
    const third = slow();
    const saving = save();
    await third();
    await saving;
    assert.deepEqual([since().filter((one) => one.startsWith(MARK)), says(), seen.last.logo], [[`${MARK} {"version":4,"logo":"bGF0ZXI"}`], 'Photos is saved.', null], 'a save waits for it');
    const fourth = slow();
    await open(THERE);
    await fourth();
    assert.deepEqual([seen.last.place, seen.last.logo], [THERE, null]);
});

test('who saves a service for no group, or for groups they are not in, is told that they do not see it', async (t) => {
    const { seen } = await page(t);
    const own = seen.last.people.find(({ id }) => id === me.id).groups;
    for (const [groups, want] of [[['strangers'], / You do not see it: you are in none of its groups\.$/], [['strangers', own[0]], /^Photos is saved\.$/], [[], / Nobody sees it, since it is in no group\.$/]]) {
        const { type, save, says } = await page(t, {}, { ...HERE });
        type({ name: 'Photos', description: 'Another', groups });
        await save();
        assert.match(says(), want);
    }
    assert.equal(savedAs('saved', { ...service, groups: ['strangers'] }, { me, people: [] }), 'Photos is saved.', 'nothing is claimed of somebody who could not be read');
});

test('an address gets the https:// that was not typed, and no other is changed', () => {
    for (const [from, to] of [['photos.example', 'https://photos.example'], [' photos.example:8443/a ', 'https://photos.example:8443/a'], ['https.example', 'https://https.example']]) assert.equal(completed(from), to);
    for (const same of ['', ' ', 'https://photos.example', 'http://photos.example', 'https:/photos.example', 'ftp://photos.example']) assert.equal(completed(same), same);
});

const DRAW = `PUT ${ONE}/picture`;
const made = (letter) => ({ id: letter.repeat(22), pieces: [letter], at: `blob:${letter}`, width: 3, height: 2 });
const [PLAN, PHOTO] = [made('p'), made('q')];
const held = ({ id, width, height }) => ({ id, width, height });
const naming = (...all) => ({ ...service, write_up: all.map(({ id }) => `![Plan](picture:${id})`).join('\n') });
const pictured = (version, of, ...all) => json({ version, service: of, pictures: all.map(held) });

test('pictures are sent after the text that names them, each against the version before it', async (t) => {
    const both = tidy(naming(PLAN, PHOTO));
    const { picture, type, save, seen, since, says, typing } = await page(t, { [GET]: [whole(4), whole(5, both), pictured(6, both, PLAN), pictured(7, both, PLAN, PHOTO)] });
    for (const one of [PLAN, PHOTO, made('r')]) await picture(Promise.resolve(one));
    assert.equal(typing(), false);
    type(both);
    assert.equal(picturesIn(seen.last)[PLAN.id], PLAN);
    await save();
    assert.deepEqual(since(), [`${PUT} ${body(4, both)}`, GET, `${DRAW} {"version":5,"picture":["p"]}`, GET, `${DRAW} {"version":6,"picture":["q"]}`, ...READ]);
    assert.deepEqual([says(), typing(), seen.last.theirs], ['Photos is saved.', false, null]);
});

test('a new service takes its pictures with it', async (t) => {
    const of = naming(PLAN);
    const { picture, type, save, since, says, typing } = await page(t, { [POST]: json({ id: PHOTOS.id }), [GET]: [whole(5, of), pictured(6, of, PLAN)] }, NEW);
    await picture(Promise.resolve(PLAN));
    type(of);
    await save();
    assert.deepEqual(since(), [`${POST} ${body(4, tidy(of))}`, GET, `${DRAW} {"version":5,"picture":["p"]}`, ...READ]);
    assert.deepEqual([says(), typing()], ['Photos is added.', false]);
});

test('a picture that did not arrive is still to be saved, and is sent alone then', async (t) => {
    const of = naming(PLAN);
    const { picture, type, save, since, says, typing } = await page(t, { [GET]: [whole(4), whole(5, of), pictured(6, of, PLAN)], [DRAW]: [problem('busy', 503), silent] });
    await picture(Promise.resolve(PLAN));
    type(of);
    await save();
    assert.deepEqual([says(), typing()], [WORDS.unpictured, true]);
    await save();
    assert.deepEqual([says(), typing(), since().filter((one) => one.startsWith(`${PUT} `)).length], ['Photos is saved.', false, 1]);
});

test('a text that arrived without an answer has its pictures sent too', async (t) => {
    const of = naming(PLAN);
    const { picture, type, save, since, says, typing } = await page(t, { [PUT]: silent, [GET]: [whole(4), whole(5, of), pictured(6, of, PLAN)] });
    await picture(Promise.resolve(PLAN));
    type(of);
    await save();
    assert.deepEqual(since(), [`${PUT} ${body(4, tidy(of))}`, ...READ, `${DRAW} {"version":5,"picture":["p"]}`, ...READ]);
    assert.deepEqual([says(), typing()], ['Photos is saved.', false]);
});

test('a write-up that names a picture somebody else took out is not saved', async (t) => {
    const of = naming(PLAN);
    const { type, save, keep, seen, since, says, typing } = await page(t, { [GET]: [pictured(4, of, PLAN), whole(5)], [PUT]: CHANGED });
    type({ write_up: `${of.write_up}\nMore.` });
    await save();
    assert.ok(seen.last.theirs !== null);
    keep();
    await save();
    assert.deepEqual([says(), Object.keys(seen.last.wrong), typing(), since().filter((one) => one.startsWith(PUT)).length], [WORDS.lost, ['write-up'], true, 1]);
});

test('a picture drawn while a new service is added goes along to its place', async (t) => {
    const { picture, type, save, seen } = await page(t, { [POST]: json({ id: PHOTOS.id }) }, NEW);
    type(service);
    const late = Promise.withResolvers();
    const drawing = picture(late.promise);
    await save();
    late.resolve(PLAN);
    assert.equal(await drawing, PLAN);
    assert.deepEqual([seen.last.place, picturesIn(seen.last)[PLAN.id]], [HERE, PLAN]);
});

test('a change of somebody else ends the sending of pictures', async (t) => {
    const of = naming(PLAN);
    const { picture, type, save, seen, since, says } = await page(t, { [GET]: [whole(4), whole(6, theirs)] });
    await picture(Promise.resolve(PLAN));
    type(of);
    await save();
    assert.deepEqual([says(), seen.last.met, seen.last.draft, seen.last.theirs, since().length], [null, 1, of, theirs, 2]);
});

test('a file that is no picture gives none, and one drawn for a service that is left is dropped', async (t) => {
    const { picture, image, open, seen, says } = await page(t);
    assert.equal(await picture(Promise.resolve(null)), null);
    await image(null, Promise.resolve(null));
    assert.deepEqual([says(), seen.last.draft.banner], [WORDS.file, undefined]);
    const [late, later] = [Promise.withResolvers(), Promise.withResolvers()];
    const [drawing, banner] = [picture(late.promise), image(null, later.promise)];
    await open(THERE);
    late.resolve(PLAN);
    later.resolve(PHOTO);
    await banner;
    assert.deepEqual([await drawing, seen.last.fresh, seen.last.draft.banner], [undefined, {}, undefined]);
});

test('a service has at most 12 pictures, each counted once wherever it stands', async (t) => {
    const all = Array.from({ length: 12 }, (_, i) => made('abcdefghijkl'[i]));
    const of = { ...naming(...all.slice(1)), banner: all[0].id, apps: service.apps.map((app) => ({ ...app, logo: all[1].id })) };
    const { picture, type, save, since, says, typing } = await page(t);
    for (const one of [...all, PLAN]) await picture(Promise.resolve(one));
    assert.equal(namedIn(of).length, 12);
    type({ ...of, apps: of.apps.map((app, i) => (i === 0 ? { ...app, logo: PLAN.id } : app)) });
    await save();
    assert.deepEqual([since(), says(), typing()], [[], crowded(1), true]);
});

test('a banner and the logos of apps stay through a save and another order, and are sent after it', async (t) => {
    const of = { ...service, banner: PLAN.id, apps: service.apps.map((app, i) => (i === 0 ? { ...app, logo: PHOTO.id } : app)) };
    const turned = tidy({ ...of, name: 'Family photos', apps: of.apps.toReversed() });
    const kept = await page(t, { [GET]: [pictured(4, of, PLAN, PHOTO), pictured(5, turned, PLAN, PHOTO)] });
    assert.deepEqual(kept.seen.last.draft, of);
    kept.type(turned);
    await kept.save();
    assert.deepEqual([kept.since(), kept.says()], [[`${PUT} ${body(4, turned)}`, ...READ], SAVED]);
    assert.deepEqual([JSON.parse(kept.since()[0].slice(PUT.length)).service.banner, turned.apps.at(-1).logo], [PLAN.id, PHOTO.id]);
    const drawn = await page(t, { [GET]: [whole(4), whole(5, of), pictured(6, of, PLAN), pictured(7, of, PLAN, PHOTO)] });
    const [card] = drawn.seen.last.cards;
    await Promise.all([drawn.image(null, Promise.resolve(PLAN)), drawn.image(card, Promise.resolve(PHOTO))]);
    assert.deepEqual(drawn.seen.last.draft, of);
    await drawn.save();
    assert.deepEqual([drawn.since().filter((one) => one.startsWith(DRAW)).length, drawn.says(), drawn.typing()], [2, 'Photos is saved.', false]);
    const lost = await page(t, { [GET]: whole(4, of) });
    lost.type({ name: 'Family photos' });
    await lost.save();
    assert.deepEqual([lost.since(), lost.says(), Object.keys(lost.seen.last.wrong)], [[], WORDS.lost, ['banner', 'app-0-logo']]);
});

test('a logo that is still drawn finds its app in another order, and none that is gone', async (t) => {
    const { image, moveApp, removeApp, addApp, app, seen, says } = await page(t);
    const names = () => seen.last.draft.apps.map(({ name, logo }) => `${name}${logo === undefined ? '' : ' with logo'}`);
    const [first, second] = names();
    const late = [Promise.withResolvers(), Promise.withResolvers()];
    const drawing = [image(seen.last.cards[0], late[0].promise), image(seen.last.cards[1], late[1].promise)];
    moveApp(0, 1);
    assert.equal(says(), `${first}: 2 of ${names().length}.`);
    removeApp(0);
    late[0].resolve(PLAN);
    late[1].resolve(PHOTO);
    await Promise.all(drawing);
    assert.deepEqual([names()[0], names().some((one) => one.startsWith(second))], [`${first} with logo`, false]);
    for (let n = 0; n < 12; n++) addApp();
    assert.deepEqual([seen.last.draft.apps.length, new Set(seen.last.cards).size], [8, 8]);
    app(7, { name: 'New', devices: ['mac'] });
    assert.deepEqual([seen.last.draft.apps[7].name, seen.last.draft.apps[6].name], ['New', '']);
});

const TEXTS = { write_up: 'Welcome.', sections: [{ heading: 'Library', write_up: 'To read.' }, { heading: '', write_up: 'The rest.' }] };
const LIBRARY = { at: 'section', id: 'Library' };
const written = (write_up) => ({ ...EMPTY, write_up });
const ROUTER = rows[6];

test('each change of the sections says every text, and a renamed section keeps its own', async (t) => {
    const named = { does: 'rename', heading: 'Library', to: 'Reading' };
    const after = changed({ rows, texts: TEXTS }, named);
    assert.deepEqual(after.texts.sections[0], { heading: 'Reading', write_up: 'To read.' });
    const { arrange, since, says } = await page(t, { [`GET ${S}`]: [listed(4, rows, TEXTS), listed(5, after.rows, after.texts)] }, LIST);
    await arrange(named);
    assert.deepEqual([since()[0], says()], [order(4, after.rows, after.texts), 'Reading is saved.']);
    const { write_up, sections } = JSON.parse(since()[0].slice(ORDER.length));
    assert.deepEqual([write_up, sections.map((one) => one.write_up)], ['Welcome.', ['To read.', '', 'The rest.']]);
});

test('the last service leaves a section with a text only after a yes', async (t) => {
    const move = put('Library', 0, ROUTER.id);
    const { arrange, close, act, seen, since } = await page(t, { [`GET ${S}`]: listed(4, rows, TEXTS) }, LIST);
    await arrange(put('Library', 1, PHOTOS.id));
    assert.equal(since().length, 2, 'others stay in it');
    await arrange(move);
    assert.deepEqual([since().length, seen.last.asks], [2, { act: 'losing', headings: [''] }]);
    close();
    assert.deepEqual([seen.last.rows, seen.last.asks, since().length], [rows, null, 2]);
    await arrange(move);
    await act();
    assert.deepEqual([since()[2], seen.last.asks], [order(4, arranged(rows, move), { ...TEXTS, sections: TEXTS.sections.slice(0, 1) }), null]);
});

const alone = { ...service, heading: 'Alone' };
const single = [{ ...PHOTOS, heading: 'Alone' }, ...rows.slice(1)];
const ITS = { write_up: '', sections: [{ heading: 'Alone', write_up: 'Mine.' }] };

test('a save or a removal that takes the text of a section along asks first', async (t) => {
    const { type, save, act, ask, close, seen, since, says, typing } = await page(t, { [`GET ${S}`]: listed(4, single, ITS), [GET]: whole(4, alone) });
    type({ name: 'P' });
    await save();
    assert.equal(says(), 'P is saved.', 'the heading is the same');
    const from = since().length;
    type(service);
    await save();
    assert.deepEqual([since().length, seen.last.asks, seen.last.draft], [from, { act: 'losing', headings: ['Alone'] }, service]);
    close();
    assert.deepEqual([seen.last.draft, typing()], [service, true]);
    await save();
    await act();
    assert.equal(since()[from], `${PUT} ${body(4, tidy(service))}`);
    ask('remove');
    assert.equal(goingWith(seen.last), 'Alone');
});

test('a text that somebody gives a section meanwhile is not taken along without a word', async (t) => {
    const one = await page(t, { [`GET ${S}`]: [listed(4, single), listed(5, single, ITS)], [GET]: [whole(4, alone), whole(5, alone)], [PUT]: CHANGED });
    one.type(service);
    await one.save();
    assert.deepEqual([one.says(), one.since().filter((sent) => sent.startsWith(PUT)).length], [TOLD.changed, 1]);
    await one.save();
    assert.equal(one.seen.last.asks.act, 'losing');
    for (const act of ['save', 'remove']) {
        const { type, since, says, ...presses } = await page(t, { [`GET ${S}`]: [listed(4, single), listed(5, single, ITS)], [GET]: whole(5, alone) });
        if (act === 'save') type(service);
        await presses[act]();
        assert.deepEqual([says(), since()], [TOLD.changed, READ], act);
    }
});

test('the text of the page and of a section are saved with all the others as they are now', async (t) => {
    const now = { ...TEXTS, write_up: 'Hello.' };
    const { type, save, open, seen, since, says, typing } = await page(t, { [`GET ${S}`]: [listed(4, rows, TEXTS), listed(5, rows, now)], [ORDER]: [CHANGED, gone] }, LIBRARY);
    assert.deepEqual([seen.last.draft, typing()], [written('To read.'), false]);
    type(written('To borrow.'));
    await save();
    assert.deepEqual([since()[2], says()], [order(5, rows, { ...now, sections: [{ heading: 'Library', write_up: 'To borrow.' }, TEXTS.sections[1]] }), 'The text of Library is saved.']);
    const all = await page(t, { [`GET ${S}`]: json({ services: [] }) }, PAGE);
    all.type(written('Hello.'));
    await all.save();
    assert.deepEqual([all.since()[0], all.says()], [`${ORDER} {"write_up":"Hello.","sections":[]}`, 'The text of the home page is saved.']);
    type(written('x'.repeat(2001)));
    await save();
    assert.deepEqual([says(), Object.keys(seen.last.wrong)], [TOLD.check, ['write-up']]);
    await open(LIST);
    assert.deepEqual(seen.last.asks, { act: 'leave' });
    all.type(written('\u{1f4f7}'.repeat(8000)));
    await all.save();
    assert.equal(all.says(), WORDS.wordy);
});

test('two who write one text at once: the second is told, and keeps what is typed', async (t) => {
    const theirs = { ...TEXTS, sections: [{ heading: 'Library', write_up: 'Theirs.' }] };
    const { type, save, keep, seen, since } = await page(t, { [`GET ${S}`]: [listed(4, rows, TEXTS), listed(5, rows, theirs)], [ORDER]: [CHANGED, gone] }, LIBRARY);
    type(written('Mine.'));
    await save();
    assert.deepEqual([seen.last.draft.write_up, seen.last.theirs.write_up, since().length, differences(seen.last, seen.last.theirs).map(({ name }) => name)], ['Mine.', 'Theirs.', 2, ['Text']]);
    keep();
    await save();
    assert.ok(since()[2].includes('"write_up":"Mine."'));
    const away = await page(t, { [`GET ${S}`]: [listed(4, rows, TEXTS), listed(5, rows.slice(3))], [ORDER]: CHANGED }, LIBRARY);
    away.type(written('Mine.'));
    await away.save();
    assert.deepEqual([away.says(), away.seen.last.draft.write_up, away.seen.last.place], [WORDS.adrift, 'Mine.', LIBRARY]);
    await away.save();
    assert.equal(away.since().length, 2, 'there is no section to save it for');
});

test('a text that is typed follows its section into another name, and goes with it only after a yes', async (t) => {
    const named = { does: 'rename', heading: 'Library', to: 'Reading & more' };
    const after = changed({ rows, texts: TEXTS }, named);
    const to = { at: 'section', id: named.to };
    const { type, arrange, seen, typing } = await page(t, { [`GET ${S}`]: [listed(4, rows, TEXTS), listed(5, after.rows, after.texts)] }, LIBRARY);
    type(written('Mine.'));
    await arrange(named);
    assert.deepEqual([seen.last.place, seen.last.draft.write_up, typing(), seen.last.theirs, seen.hashes], [to, 'Mine.', true, null, [hashOf(to)]]);
    await arrange(put('Household', 0, ...rows.slice(0, 3).map(({ id }) => id)));
    assert.equal(seen.last.asks.act, 'losing');
});

test('what is typed while the last service leaves its section stays in sight', async (t) => {
    const move = put('Library', 0, ROUTER.id);
    for (const texts of [UNWRITTEN, { ...UNWRITTEN, sections: [{ heading: '', write_up: 'Mine.' }] }]) {
        const after = arranged(rows, move);
        const { type, arrange, act, seen, since, says, typing } = await page(t, { [`GET ${S}`]: [listed(4, rows, texts), listed(5, after)] }, { at: 'section', id: '' });
        if (texts !== UNWRITTEN) await arrange(move);
        const moving = texts === UNWRITTEN ? arrange(move) : act();
        type(written('Typed on.'));
        await moving;
        assert.deepEqual([since()[0], says(), seen.last.draft.write_up, typing()], [order(4, after), WORDS.adrift, 'Typed on.', true]);
        assert.deepEqual(seen.last.rows, after);
    }
});

test('a no to the question takes back only the changes that would take a text along', async (t) => {
    const [first, down, away, up] = [put('Library', 1, PHOTOS.id), put('Library', 2, PHOTOS.id), put('Library', 0, ROUTER.id), put('Household', 0, rows[4].id)];
    const [one, both] = [arranged(rows, first), [down, up].reduce(arranged, arranged(rows, first))];
    const { arrange, close, seen, since } = await page(t, { [`GET ${S}`]: [listed(4, rows, TEXTS), listed(5, one, TEXTS), listed(6, both, TEXTS)] }, LIST);
    const moving = arrange(first);
    for (const change of [down, away, up]) void arrange(change);
    await moving;
    assert.deepEqual([seen.last.asks, since().length], [{ act: 'losing', headings: [''] }, 2]);
    close();
    await settled();
    assert.deepEqual([since()[2], seen.last.rows, seen.last.asks], [order(5, both, TEXTS), both, null]);
});

test('a text of a section goes only when nothing stands in it, and all of them have room', () => {
    assert.deepEqual([lostIn({ rows, texts: TEXTS }), lostIn({ rows: rows.slice(3), texts: TEXTS })], [[], ['Library']]);
    const page = { write_up: 'x'.repeat(8000), sections: [] };
    assert.deepEqual([page, { ...page, write_up: '\u{1f4f7}'.repeat(8000) }].map(hasRoom), [true, false]);
});

test('a PNG is sent without what a browser adds to it', () => {
    const png = new Uint8Array(Buffer.from(LOGO, 'base64'));
    // sRGB of one byte, after the header (PNG 11.3.2.5)
    const more = Buffer.concat([png.subarray(0, 33), Buffer.from([0, 0, 0, 1, 0x73, 0x52, 0x47, 0x42, 0, 0xae, 0xce, 0x1c, 0xe9]), png.subarray(33)]);
    for (const one of [png, new Uint8Array(more)]) assert.deepEqual(Buffer.concat(bare(one)), Buffer.from(png));
});

test('a removal takes a question and its act, and an overtaken one takes both again', async (t) => {
    const { ask, close, act, remove, seen, since, says } = await page(t, { [`GET ${S}`]: [listed(4), listed(6), listed(7, rows.slice(1))], [GET]: [whole(4), whole(6, theirs)], [`DELETE ${ONE}?version=4`]: CHANGED });
    ask('remove');
    close();
    ask('remove');
    assert.deepEqual([since(), seen.last.asks], [[], { act: 'remove' }]);
    await act();
    assert.deepEqual([says(), seen.last.asks, since().filter((one) => one.startsWith('DELETE')).length], [TOLD.changed, null, 1]);
    await remove();
    assert.deepEqual([since().slice(-2), says()], [[`DELETE ${ONE}?version=6`, `GET ${S}`], 'Photos is removed.']);
    assert.deepEqual([seen.last.place, seen.last.rows, seen.hashes], [LIST, rows.slice(1), ['#services']]);
});

test('a save that wants a fresh sign-in goes on after the passkey, and going back loses nothing', async (t) => {
    const STALE = problem('step-up', 403);
    const { type, save, prove, no, seen, since, says } = await page(t, { [PUT]: [STALE, STALE, gone], [GET]: [whole(4), whole(5, sent)] });
    type(typed);
    const pressed = save();
    await settled();
    no();
    await pressed;
    assert.deepEqual([says(), seen.last.draft], [TOLD.unproven, typed]);
    const again = save();
    await settled();
    await prove();
    await again;
    const change = `${PUT} ${body(4, sent)}`;
    assert.deepEqual(since().slice(1), [change, 'POST /api/v1/login/passkey/start {}', 'POST /api/v1/step-up/passkey {"made":"assertion"}', change, ...READ]);
    assert.equal(says(), SAVED);
});

test('a session that ended keeps what is typed, and shows nothing else', async (t) => {
    const { type, save, seen, says } = await page(t, { [PUT]: [problem('anonymous', 403), gone], [GET]: [whole(4), whole(5, sent)] });
    type(typed);
    await save();
    assert.deepEqual([says(), seen.last.draft], [TOLD.over, typed]);
    await save();
    assert.equal(says(), SAVED);
    const { arrange, seen: other } = await page(t, { [ORDER]: problem('anonymous', 403) });
    await arrange(put('Library', 1, PHOTOS.id));
    assert.deepEqual([other.last.is, other.last.rows], ['signed-out', []]);
});

for (const [what, answer, want, again] of [
    ['malformed', problem('malformed', 400), WORDS.malformed, false],
    ['too much', problem('too-large', 413), WORDS.large, false],
    ['a limit', problem('limited', 429, { 'Retry-After': '60' }), limited('60'), false],
    ['another fault', problem('server', 500), TOLD.failed, true],
    ['nothing', silent, TOLD.unsure, true],
]) {
    test(`a save answered with ${what} says so, and keeps what is typed`, async (t) => {
        const { type, save, seen, since, says, typing } = await page(t, { [PUT]: answer });
        type(typed);
        await save();
        assert.deepEqual([says(), since().slice(1), seen.last.draft, typing()], [want, again ? READ : [], typed, true]);
    });
}

test('a save without an answer is done when the service reads as it was sent', async (t) => {
    const { type, save, seen, says, typing } = await page(t, { [PUT]: silent, [GET]: [whole(4), whole(5, sent)] });
    type(typed);
    await save();
    assert.deepEqual([says(), typing()], [SAVED, false]);
    type({ heading: 'Later' });
    assert.deepEqual([typing(), seen.last.theirs], [true, null]);
});

test('a save without an answer is nobody else\'s change when it is read later', async (t) => {
    for (const press of ['load', 'save']) {
        const { type, seen, says, typing, ...presses } = await page(t, { [PUT]: [silent, CHANGED], [GET]: [whole(4), silent, whole(5, sent)] });
        type(typed);
        await presses.save();
        assert.deepEqual([says(), seen.last.said.again], [TOLD.undecided, true]);
        type({ heading: 'Later' });
        await presses[press]();
        assert.deepEqual([says(), seen.last.draft.heading, typing(), seen.last.theirs], [WORDS.landed, 'Later', true, null], press);
    }
});

test('a save that turns up later is not said to have taken the logo along', async (t) => {
    const { logo, type, save, load, seen, since, says, typing } = await page(t, { [PUT]: silent, [GET]: [whole(4), silent, whole(5, sent)] });
    type(typed);
    await logo(Promise.resolve(PICTURE));
    await save();
    assert.equal(says(), TOLD.undecided);
    await load();
    assert.deepEqual([says(), typing(), seen.last.logo], [WORDS.unpictured, false, PICTURE]);
    await save();
    assert.deepEqual([since().filter((one) => one.startsWith(MARK)), says(), seen.last.logo], [[`${MARK} {"version":5,"logo":"iVBORw0"}`], SAVED, null]);
});

test('an earlier save that turns up does not make a refused one saved', async (t) => {
    const { type, save, load, seen, says, typing } = await page(t, { [PUT]: [silent, CHANGED, CHANGED], [GET]: [whole(4), silent, silent, whole(5, sent)] });
    type(typed);
    await save();
    type({ groups: ['guests'] });
    await save();
    assert.equal(says(), WORDS.undone);
    await load();
    assert.deepEqual([says(), typing(), seen.last.draft.groups], [WORDS.landed, true, ['guests']]);
});

test('a removal without an answer is done when the service is missing then, and what was typed is not offered again', async (t) => {
    const missing = problem('missing', 404);
    for (const reads of [[whole(4), missing], [whole(4), silent, missing]]) {
        const { type, remove, load, seen, says, typing } = await page(t, { [`DELETE ${ONE}?version=4`]: silent, [GET]: reads });
        type(typed);
        await remove();
        if (seen.last.said.again) await load();
        assert.deepEqual([says(), seen.last.place, typing()], ['Photos is removed.', LIST, false]);
    }
});

test('a name beside the service counts as typed until it is added or dropped, and a save takes it along', async (t) => {
    for (const typing of [({ naming }) => naming('choir'), ({ section }) => section(null)]) {
        const { open, act, seen, ...presses } = await page(t);
        typing(presses);
        await open(LIST);
        assert.deepEqual([seen.last.asks, seen.last.place], [{ act: 'leave' }, HERE]);
        await act();
        assert.deepEqual([isUnsaved(seen.last), seen.last.place], [false, LIST]);
    }
    const { naming, section, save, since, says, seen } = await page(t);
    naming('Brass Band');
    section(null);
    await save();
    assert.deepEqual([since(), says(), Object.keys(seen.last.wrong)], [[], TOLD.check, ['new-group', 'heading']]);
    naming('choir');
    section('Household');
    await save();
    assert.deepEqual(JSON.parse(since()[0].slice(PUT.length)).service.groups, ['choir', 'household']);
});

test('a service that is read late takes no word from what was said meanwhile', async (t) => {
    const late = Promise.withResolvers();
    const { open, arrange, seen, says } = await page(t, { [`GET ${S}/${BOOKS.id}`]: [() => late.promise, whole(5)], [ORDER]: CHANGED }, LIST);
    await open(THERE);
    await arrange(put('Library', 1, PHOTOS.id));
    late.resolve(whole(4)());
    await settled();
    assert.deepEqual([says(), seen.last.draft], [WORDS.unmoved, service]);
});

test('a confirmation that ends at the list leaves nothing reading', async (t) => {
    const { open, prove, seen } = await page(t, { [`GET ${S}/${BOOKS.id}`]: [problem('step-up', 403), whole(4)] }, LIST);
    await open(THERE);
    await open(LIST);
    await prove();
    await settled();
    assert.deepEqual([seen.last.is, seen.last.place, seen.last.held, seen.last.working], ['ready', LIST, 'done', false]);
});

test('a session that ends during the confirmation is said, and keeps what is typed', async (t) => {
    const ends = { [PUT]: problem('step-up', 403), [ORDER]: problem('step-up', 403), 'POST /api/v1/step-up/passkey': problem('anonymous', 403) };
    for (const act of ['save', 'arrange']) {
        const { type, prove, seen, says, typing, ...presses } = await page(t, ends);
        if (act === 'save') type(typed);
        const pressed = presses[act](put('Library', 1, PHOTOS.id));
        await settled();
        await prove();
        await pressed;
        assert.deepEqual(act === 'save' ? [says(), typing()] : [seen.last.is, typing()], act === 'save' ? [TOLD.over, true] : ['signed-out', false], act);
    }
});

test('a new service without an answer, and one too many, are not called added', async (t) => {
    for (const [answer, want] of [[silent, WORDS.unsureNew], [problem('full', 409), WORDS.full]]) {
        const { type, save, seen, says } = await page(t, { [POST]: answer }, NEW);
        type(typed);
        await save();
        assert.deepEqual([says(), seen.last.place, seen.last.draft], [want, NEW, typed]);
    }
});

test('a change that is done says so when the list cannot be read after it', async (t) => {
    const { type, save, says, typing } = await page(t, { [`GET ${S}`]: [listed(4), silent] });
    type(typed);
    await save();
    assert.deepEqual([says(), typing()], [TOLD.stale, false]);
});

test('each field the host would refuse is marked, and nothing is sent', async (t) => {
    const app = { name: 'App', devices: ['mac'], link: 'https://apps.example', recommended: false };
    const { type, save, seen, since, says } = await page(t, {}, NEW);
    type({ ...EMPTY, apps: [app, { ...app, name: ' ', devices: [], link: 'http://apps.example' }] });
    await save();
    assert.deepEqual([since(), says(), Object.keys(seen.last.wrong)], [[], TOLD.check, ['name', 'address', 'app-1-name', 'app-1-link', 'app-1-devices']]);
    assert.ok(Object.values(seen.last.wrong).every((rule) => rule !== ''));
    const of = (change) => faults({ ...service, ...change });
    assert.deepEqual(of({ name: '\u{1f4f7}'.repeat(64), description: 'x'.repeat(300), write_up: `a\n\t${'x'.repeat(7997)}` }), []);
    assert.deepEqual(of({ name: 'x'.repeat(65), heading: 'x'.repeat(65), description: 'x'.repeat(301), groups: ['Guests'], write_up: 'x'.repeat(8001) }), ['name', 'description', 'heading', 'group', 'write-up']);
    assert.deepEqual([of({ address: `https://a.example/${'x'.repeat(1000)}`, write_up: '\u{1f4f7}'.repeat(8000) }), of({ write_up: 'a\u0007' }), of({ name: 'a\tb' })], [['write-up'], ['write-up'], ['name']]);
    for (const right of ['https://notes.example.org', 'https://notes.example.org:8443/a%20b?c=d#/room/e', 'https://[::1]/', `https://a.example/${'x'.repeat(1006)}`, 'https://a.example/@me']) assert.deepEqual(of({ address: right }), [], right);
    for (const wrong of ['', 'https://', 'https:///a', 'http://a.example', 'javascript:alert(1)', '//a.example', 'https:a.example', 'https://good.example@evil.example/', 'https://@a.example', 'https://a.example/ b', 'https://a.example/é', 'https://a.example\\b', `https://a.example/${'x'.repeat(1007)}`]) assert.deepEqual(of({ address: wrong }), ['address'], wrong);
});

test('a marked field that is changed is marked no more', async (t) => {
    const { type, app, save, seen } = await page(t, {}, NEW);
    type({ ...service, name: '', address: '', apps: [{ name: '', devices: [], link: 'https://apps.example', recommended: false }] });
    await save();
    const wrong = () => Object.keys(seen.last.wrong);
    assert.deepEqual(wrong(), ['name', 'address', 'app-0-name', 'app-0-devices']);
    type({ description: 'More' });
    assert.equal(wrong().length, 4);
    type({ name: 'P' });
    app(0, { devices: ['mac'] });
    assert.deepEqual(wrong(), ['address', 'app-0-name']);
});

test('a service is one with blanks around its lines, and none when the host does not give one', () => {
    assert.ok(same(service, { ...service, name: ' Photos', groups: [...service.groups].reverse() }));
    assert.ok(!same(service, { ...service, write_up: `${service.write_up} ` }));
    assert.deepEqual(wholeOf({ version: 4, since: 7, service }), { version: 4, since: 7, service, pictures: [] });
    assert.equal(wholeOf({ version: 4, service, pictures: [{ id: '../x', width: 1, height: 1 }] }), null);
    for (const wrong of [{ address: 'javascript:alert(1)' }, { groups: [1] }, { apps: [{ name: 'a' }] }, { write_up: undefined }]) assert.equal(wholeOf({ version: 4, service: { ...service, ...wrong } }), null);
});

test('an address names a place, and the link to the content names none', () => {
    for (const place of [LIST, NEW, HERE, PAGE, LIBRARY, { at: 'section', id: '' }, { at: 'section', id: 'A & b/#%' }]) assert.deepEqual(placeOf(`https://id.example/services${hashOf(place)}`), place);
    assert.deepEqual(placeOf('https://id.example/services'), LIST);
    for (const hash of ['#main', '#section=%', '#service=', '#service=../a', `#${PHOTOS.id}`]) assert.equal(placeOf(`https://id.example/services${hash}`), null);
});

test('the headings and the groups in use are offered once', () => {
    assert.deepEqual([headingsOf(rows), groupsOf(rows)], [['Library', 'Household'], ['guests', 'household', 'network-keepers']]);
});

test('the link of an app gets the https:// that was not typed, as an address does', async (t) => {
    const { app, save, since } = await page(t);
    app(0, { link: 'apps.example' });
    await save();
    assert.equal(JSON.parse(since()[0].slice(PUT.length)).service.apps[0].link, 'https://apps.example');
});

test('a text is asked to finish before it is saved, and one that cannot holds the save back', async (t) => {
    const { type, save, settles, since } = await page(t);
    type(typed);
    const forget = settles(async () => false);
    await save();
    assert.deepEqual(since(), []);
    forget();
    settles(async () => (type({ description: 'Finished' }), true));
    await save();
    assert.equal(JSON.parse(since()[0].slice(PUT.length)).service.description, 'Finished');
});

test('a service in no group is named until somebody says that nobody shall see it, and after a removal of its groups again', async (t) => {
    const own = host();
    const radio = own.state.services.find(({ groups }) => groups.length === 0);
    const { hide, type, save, seen, says } = await page(t, {}, { at: 'service', id: radio.id }, own);
    const unseen = () => unseenOf(seen.last).map(({ name }) => name);
    assert.ok(unseen().includes(radio.name) && unseen().length > 1);
    await hide();
    assert.deepEqual([says(), unseen().includes(radio.name), own.state.meant], [hidden(radio.name), false, [radio.id]]);
    type({ groups: ['household'] });
    await save();
    type({ groups: [] });
    await save();
    await settled();
    assert.ok(unseen().includes(radio.name));
});

test('a word that nobody shall see it, whose answer is lost, is read again', async (t) => {
    const own = host();
    const radio = own.state.services.find(({ groups }) => groups.length === 0);
    const lost = () => (own.state.meant.push(radio.id), silent());
    const { hide, seen, says } = await page(t, { [`POST ${S}/${radio.id}/nobody`]: lost }, { at: 'service', id: radio.id }, own);
    await hide();
    await settled();
    assert.deepEqual([says(), seen.last.unseen.includes(radio.id)], [TOLD.unsure, false]);
});

test('nobody is said to see a service that somebody gave a group meanwhile', async (t) => {
    const own = host();
    const radio = own.state.services.find(({ groups }) => groups.length === 0);
    const { hide, seen, says } = await page(t, {}, { at: 'service', id: radio.id }, own);
    Object.assign(own.state.services.find(({ id }) => id === radio.id), { groups: ['guests'] });
    own.state.version++;
    await hide();
    assert.deepEqual([says(), own.state.meant, seen.last.draft.groups], [TOLD.changed, [], ['guests']]);
});

test('a services page without the reminders still works, and then offers the word for each service in no group', async (t) => {
    const { seen } = await page(t, { 'GET /api/v1/services': silent });
    assert.deepEqual([seen.last.is, seen.last.unseen, unseenOf(seen.last)], ['ready', null, []]);
});

test('a group is put to all that is chosen, each with the rest of it as it is now', async (t) => {
    const own = host();
    const [photos, books] = own.state.services;
    const before = structuredClone(photos);
    const { choose, gather, change, start, close, seen } = await page(t, {}, LIST, own);
    choose([photos.id, books.id]);
    gather();
    change({ how: 'add', groups: ['guests'] });
    assert.equal(manyFollow(seen.last, seen.last.many).endsWith('can see more of them.') || manyFollow(seen.last, seen.last.many).startsWith('Nobody'), true);
    Object.assign(own.state.services[1], { description: 'Changed meanwhile' });
    await start();
    const { id: _, logo: __, groups, ...rest } = own.service('Photos');
    const { id: ___, logo: ____, groups: had, ...was } = before;
    assert.deepEqual([groups, rest], [[...new Set([...had, 'guests'])].sort(), was]);
    assert.deepEqual([own.service('Books').description, own.service('Books').groups.includes('guests')], ['Changed meanwhile', true]);
    assert.deepEqual([seen.last.many.is, seen.last.many.all.map(({ is }) => is), seen.renewed], ['over', ['done', 'done'], 1]);
    close();
    assert.deepEqual([seen.last.many, seen.last.chosen], [null, []]);
});

test('the last group that goes from one of many is said, one that is gone is left out, and a change meanwhile is tried once more', async (t) => {
    const own = host();
    const [, books, media] = own.state.services;
    books.groups = ['household'];
    media.groups = ['guests', 'household'];
    let met = 0;
    const answer = own.answer;
    own.answer = (method, path, body) => {
        if (method === 'PUT' && path.endsWith(media.id) && met++ === 0) own.state.version++;
        return answer(method, path, body);
    };
    const { choose, gather, change, start, seen } = await page(t, {}, LIST, own);
    choose([books.id, media.id, PHOTOS.id]);
    gather();
    change({ how: 'remove', groups: ['household'] });
    own.state.services.shift();
    await start();
    assert.deepEqual(seen.last.many.all.map(({ id, is, says }) => [id, is, says]).sort(), [[PHOTOS.id, 'left', WORDS.gone], [books.id, 'done', WORDS.nobodyNow], [media.id, 'done', '']].sort());
    assert.deepEqual([met, own.service('Media').groups], [2, ['guests']]);
});

test('the groups to pick are those of the host, with what a service has besides', async (t) => {
    const { seen, type } = await page(t);
    type({ groups: ['lost', 'household'] });
    const all = options(seen.last, seen.last.draft.groups, ['lost']);
    assert.ok(all.some(({ id }) => id === 'choir') && all.some(({ id }) => id === 'lost'));
    type({ groups: [] });
    assert.match(follow(seen.last), /do(?:es)? not see it any more\.$/);
});

test('the host of these tests answers as the real one', () => {
    const own = host({ version: null, services: [], texts: { write_up: '', sections: [] } }, ['readers']);
    const ids = {};
    const real = (text) => JSON.parse(text.replace(/@(\w+)/g, (_, name) => ids[name]));
    for (const { ask, on, with: given, status, body } of answered) {
        const [method, ...rest] = ask.split(' ');
        const [id, part] = rest[0]?.startsWith('@') ? [ids[rest[0].slice(1)], rest[1]] : [];
        const now = own.state.version;
        const version = on === undefined ? now : -1;
        const path = rest[0] === 'home' ? '/api/v1/services' : `${S}${id === undefined ? '' : `/${id}`}${part === undefined ? '' : `/${part}`}${method === 'DELETE' ? `?version=${version}` : ''}`;
        const got = own.answer(method, path, given === undefined ? (method === 'POST' ? {} : undefined) : { ...(version !== null && { version }), ...real(JSON.stringify(given)) });
        if (method === 'POST' && got.body?.id) ids[given.service.name.toLowerCase()] = got.body.id;
        const said = got.body && { ...got.body, ...(got.body.version !== undefined && { version: 1 }) };
        assert.deepEqual({ status: got.status, body: said }, { status, body: body && real(JSON.stringify(body)) }, ask);
    }
});

test('the page reads what the real host answers', () => {
    const answersTo = (ask) => answered.filter((one) => one.ask === ask && one.status === 200).map(({ body }) => JSON.parse(JSON.stringify(body).replaceAll('@notes', 'n'.repeat(22)).replaceAll('@wiki', 'w'.repeat(22))));
    assert.deepEqual(answersTo('GET').map((body) => listOf(body)?.rows.map(({ name, groups }) => [name, groups.length])), [[], [['Notes', 1], ['Wiki', 0]], [['Wiki', 0], ['Notes', 2]], [['Notes', 2]]]);
    assert.deepEqual(answersTo('GET @notes').map((body) => wholeOf(body).pictures.length), [0, 1]);
    assert.deepEqual(answersTo('GET home').map((body) => remindersOf(body).map(({ kind }) => kind)), [['one-passkey', 'unseen-services'], ['one-passkey'], ['one-passkey', 'unseen-services'], ['one-passkey']]);
});
