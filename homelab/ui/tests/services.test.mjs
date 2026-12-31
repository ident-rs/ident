import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { me } from '../fixtures/admin.ts';
import { LOGO } from '../fixtures/home.ts';
import { fixtures, rows, service as full } from '../fixtures/services.ts';
import { send } from '../script/api.ts';
import { editing } from '../script/edit.ts';
import { arranged, bodyOf, changed, completed, EMPTY, faults, groupsOf, hashOf, hasRoom, headingsOf, isFree, LIST, lostIn, namedIn, NEW, PAGE, placeOf, orderOf, same, tidy, wholeOf } from '../script/form.ts';
import { bare } from '../script/logo.ts';

const service = { ...full, write_up: full.write_up.replace(/^!\[.*\n\n/m, '') };
const S = '/api/v1/admin/services';
const [PHOTOS, BOOKS] = rows;
const HERE = { at: 'service', id: PHOTOS.id };
const THERE = { at: 'service', id: BOOKS.id };
const ONE = `${S}/${PHOTOS.id}`;
const [GET, PUT, POST, ORDER] = [`GET ${ONE}`, `PUT ${ONE}`, `POST ${S}`, `PUT ${S}`];
const OWN = { id: me.id, name: me.name, username: me.username, role: 'admin', groups: ['household', 'finance'], passkeys: [{ id: 'k', label: 'Phone', added: 1 }], pair: true };
const typed = { ...service, name: 'Family photos ' };
const sent = tidy(typed);
const theirs = { ...service, description: 'Changed elsewhere' };

const json = (body) => () => new Response(JSON.stringify(body));
const gone = () => new Response(null, { status: 204 });
const problem = (slug, status, headers) => () => new Response(JSON.stringify({ type: `https://ident.rs/problem/${slug}`, title: 'A title', status }), { status, headers });
const silent = () => Promise.reject(new TypeError('no network'));
const CHANGED = problem('changed', 409);
const listed = (version, services = rows, texts = {}) => json({ version, services, ...texts });
const whole = (version, of = service) => json({ version, service: of });

const page = async (t, answers = {}, place = HERE) => {
    const host = { 'GET /api/v1/account': json(OWN), [`GET ${S}`]: listed(4), [GET]: whole(4), 'POST /api/v1/login/passkey/start': json({}), 'POST /api/v1/step-up/passkey': json({}), ...answers };
    const seen = { sent: [], named: new Set(), shown: [], went: [], hashes: [], last: null };
    t.mock.method(globalThis, 'fetch', async (path, { method, headers, body }) => {
        if (method !== 'GET') seen.named.add(headers['Ident-Account']);
        seen.sent.push([method, path, body].filter(Boolean).join(' '));
        const next = host[`${method} ${path}`] ?? gone;
        await new Promise(setImmediate);
        return (Array.isArray(next) ? (next.length > 1 ? next.shift() : next[0]) : next)();
    });
    const presses = editing({
        request: send,
        asserted: async () => ({ made: 'assertion' }),
        show: (state, shown) => (seen.shown.push([state, ...Object.values(shown.fields).filter(Boolean)].join(' ')), (seen.last = shown)),
        draw: (shown) => (seen.last = shown),
        go: (to) => seen.went.push(to),
        at: (hash) => seen.hashes.push(hash),
    });
    await presses.open(place);
    await presses.load();
    const [from, first] = [seen.sent.length, seen.shown.length];
    return { ...presses, seen, since: () => ({ sent: seen.sent.slice(from), shown: seen.shown.slice(first) }) };
};
const settled = () => new Promise((done) => setTimeout(done, 20));
const body = (version, of) => JSON.stringify({ version, service: of });
const READ = [`GET ${S}`, GET];

test('the list and the service that the address names are read', async (t) => {
    const { seen } = await page(t);
    assert.deepEqual([seen.sent, seen.shown], [['GET /api/v1/account', ...READ], ['loading', 'loading', 'ready', 'reading', 'ready']]);
    assert.deepEqual([seen.last.rows, seen.last.draft, seen.last.typed], [rows, service, false]);
});

test('who has no session goes to the sign-in, and who is no administrator asks for no list', async (t) => {
    const out = await page(t, { 'GET /api/v1/account': problem('anonymous', 403) });
    assert.deepEqual([out.seen.shown.at(-1), out.seen.went], ['signed-out', ['/login']]);
    const other = await page(t, { 'GET /api/v1/account': json({ ...OWN, role: 'member' }) });
    assert.deepEqual([other.seen.sent, other.seen.shown.at(-1)], [['GET /api/v1/account'], 'forbidden']);
    assert.deepEqual(other.seen.last.me, { ...me, admin: false }, 'still signed in');
});

test('a service is saved once, against the version it was read at', async (t) => {
    const { type, save, seen, since } = await page(t, { [`GET ${S}`]: [listed(3), listed(5)], [GET]: [whole(4), whole(5, sent)] });
    await save();
    assert.deepEqual(since(), { sent: [], shown: ['unchanged'] });
    type(typed);
    assert.equal(seen.last.typed, true);
    await Promise.all([save(), save()]);
    assert.deepEqual([since(), [...seen.named]], [{ sent: [`${PUT} ${body(4, sent)}`, ...READ], shown: ['unchanged', 'working', 'saved Family photos'] }, [me.id]]);
    assert.deepEqual([seen.last.draft, seen.last.typed], [sent, false]);
    type({ ...sent, heading: 'Pictures' });
    await save();
    assert.ok(since().sent.at(3).startsWith(`${PUT} {"version":5,`));
});

test('what is typed while a service is saved stays, and is not saved', async (t) => {
    const { type, save, seen } = await page(t, { [GET]: [whole(4), whole(5, sent)] });
    type(typed);
    const saving = save();
    type({ ...typed, heading: 'Later' });
    await saving;
    assert.deepEqual([seen.shown.at(-1), seen.last.draft.heading, seen.last.typed, seen.last.theirs], ['saved Family photos', 'Later', true, null]);
});

test('a new service names no version while none was ever made, and then stands at its place', async (t) => {
    const { type, save, seen, since } = await page(t, { [`GET ${S}`]: [json({ services: [] }), listed(1, [PHOTOS])], [POST]: json({ id: PHOTOS.id }) }, NEW);
    type(service);
    await save();
    assert.deepEqual([since().sent, seen.shown.at(-1)], [[`${POST} ${JSON.stringify({ service: tidy(service) })}`, ...READ], 'added Photos']);
    const all = await page(t, { [POST]: json({ id: PHOTOS.id }) }, NEW);
    all.type({ ...service, groups: [] });
    await all.save();
    assert.equal(all.seen.shown.at(-1), 'added Photos');
    assert.deepEqual([seen.last.place, seen.last.typed, seen.hashes], [HERE, false, [hashOf(HERE)]]);
});

test('a change that was overtaken keeps what is typed, shows the other one, and is sent again only by another press', async (t) => {
    const { type, save, seen, since } = await page(t, { [`GET ${S}`]: [listed(4), listed(7)], [GET]: [whole(4), whole(7, theirs), whole(8, sent)], [PUT]: [CHANGED, gone] });
    type(typed);
    await save();
    assert.deepEqual([since().sent, seen.shown.at(-1)], [[`${PUT} ${body(4, sent)}`, ...READ], 'changed']);
    assert.deepEqual([seen.last.draft, seen.last.typed, seen.last.theirs], [typed, true, theirs]);
    await save();
    assert.deepEqual([since().sent[3], seen.shown.at(-1), seen.last.theirs], [`${PUT} ${body(7, sent)}`, 'saved Family photos', null]);
});

test('the other change can be taken in place of what is typed', async (t) => {
    const { type, save, take, seen } = await page(t, { [GET]: [whole(4), whole(7, theirs)], [PUT]: CHANGED });
    type(typed);
    await save();
    take();
    assert.deepEqual([seen.last.draft, seen.last.typed, seen.last.theirs], [theirs, false, null]);
});

test('a change of another service alone shows nothing beside what is typed', async (t) => {
    const { type, save, seen } = await page(t, { [GET]: [whole(4), whole(7)], [PUT]: CHANGED });
    type(typed);
    await save();
    assert.deepEqual([seen.shown.at(-1), seen.last.draft, seen.last.theirs], ['changed', typed, null]);
});

test('a change overtaken by one of another service goes on by itself, once', async (t) => {
    const other = () => ({ [`GET ${S}`]: [listed(4), listed(7), listed(9)], [GET]: [whole(4), whole(7), whole(9)] });
    const saved = await page(t, { ...other(), [PUT]: [CHANGED, gone] });
    saved.type(typed);
    await saved.save();
    assert.deepEqual(saved.since().sent.slice(0, 4), [`${PUT} ${body(4, sent)}`, ...READ, `${PUT} ${body(7, sent)}`]);
    assert.deepEqual(saved.since().shown, ['working', 'saved Family photos']);
    const again = await page(t, { ...other(), [PUT]: CHANGED });
    again.type(typed);
    await again.save();
    assert.equal(again.since().sent.filter((one) => one.startsWith(PUT)).length, 2);
    assert.deepEqual([again.seen.shown.at(-1), again.seen.last.draft, again.seen.last.theirs], ['changed', typed, null]);
    const added = await page(t, { ...other(), [POST]: [CHANGED, json({ id: 'new' })], [`GET ${S}/new`]: whole(9, sent) }, NEW);
    added.type(typed);
    await added.save();
    assert.deepEqual([added.since().sent.slice(0, 3), added.seen.shown.at(-1)], [[`${POST} ${body(4, sent)}`, `GET ${S}`, `${POST} ${body(7, sent)}`], 'added Family photos']);
    const marked = [{ ...PHOTOS, logo: 'anotherlogoanotherlogo' }, ...rows.slice(1)];
    const logo = await page(t, { ...other(), [`GET ${S}`]: [listed(4), listed(7, marked)], [MARK]: [CHANGED, gone] });
    await logo.choose(Promise.resolve(PICTURE));
    await logo.save();
    assert.deepEqual([logo.seen.shown.at(-1), logo.since().sent.filter((one) => one.startsWith(MARK)).length], ['changed', 1], 'the logo of now is another');
});
test('what cannot be read after an overtaken change is not saved over', async (t) => {
    const { type, save, again, seen, since } = await page(t, { [GET]: [whole(4), problem('busy', 503), whole(7, theirs)], [PUT]: CHANGED });
    type(typed);
    await save();
    assert.deepEqual([seen.shown.at(-1), seen.last.draft], ['changed-unread', typed]);
    await again();
    assert.deepEqual([seen.shown.at(-1), seen.last.draft, seen.last.theirs], ['changed', typed, theirs]);
    assert.equal(since().sent.filter((one) => one.startsWith('PUT')).length, 1);
});

test('what is typed for a service that somebody removed becomes a new one', async (t) => {
    const { type, save, seen, since } = await page(t, { [`GET ${S}`]: [listed(4), listed(7, [BOOKS])], [GET]: [whole(4), problem('missing', 404)], [PUT]: CHANGED, [POST]: json({ id: BOOKS.id }), [`GET ${S}/${BOOKS.id}`]: whole(8, sent) });
    type(typed);
    await save();
    assert.deepEqual([seen.shown.at(-1), seen.last.place, seen.last.draft, seen.last.typed, seen.hashes], ['orphaned', NEW, typed, true, ['#new']]);
    await save();
    assert.equal(since().sent[3], `${POST} ${body(7, sent)}`);
});

test('a place is left at once with nothing typed, and with something typed only on purpose', async (t) => {
    const { type, open, keep, leave, seen, since } = await page(t, { [`GET ${S}/${BOOKS.id}`]: whole(4) });
    type(typed);
    await open(THERE);
    assert.deepEqual([since(), seen.last.place, seen.last.leaving, seen.hashes], [{ sent: [], shown: ['leave'] }, HERE, true, [hashOf(HERE)]]);
    keep();
    assert.deepEqual([seen.last.leaving, seen.last.draft], [false, typed]);
    await open(THERE);
    await leave();
    assert.deepEqual([seen.last.place, seen.last.typed, seen.last.draft, seen.hashes.at(-1)], [THERE, false, service, hashOf(THERE)]);
    await open(LIST);
    assert.deepEqual([seen.last.place, seen.shown.at(-1)], [LIST, 'ready']);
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
    assert.deepEqual(since(), { sent: [order(4, turned), `GET ${S}`], shown: ['ready', 'working', 'moved service Photos Library 2 3'] });
    await arrange({ does: 'shift', heading: 'Library', at: 1 });
    await arrange({ does: 'rename', heading: 'Library', to: 'Reading' });
    assert.deepEqual(seen.shown.filter((one) => /^(moved|saved)/.test(one)).slice(1), ['moved section Library 2 3', 'saved Reading']);
});

test('a move that is refused is taken back', async (t) => {
    const { arrange, seen, since } = await page(t, { [ORDER]: [CHANGED, problem('busy', 503)] }, LIST);
    await arrange(put('Library', 1, PHOTOS.id));
    assert.deepEqual([seen.shown.at(-1), since().sent.length, seen.last.rows], ['unmoved', 2, rows]);
    await arrange(put('Library', 1, PHOTOS.id));
    assert.deepEqual([seen.shown.at(-1), since().sent.length, seen.last.rows], ['busy', 3, rows]);
});

test('moves that are pressed while one runs add up, and go in one request after it', async (t) => {
    const up = (at) => put('Library', at, rows[2].id);
    const [once, twice] = [arranged(rows, up(1)), arranged(rows, up(0))];
    const both = arranged(twice, { does: 'rename', heading: 'Library', to: 'Reading' });
    const { arrange, seen, since } = await page(t, { [`GET ${S}`]: [listed(4), listed(5, once), listed(6, both)] }, LIST);
    const moving = arrange(up(1));
    await arrange(up(0));
    await arrange({ does: 'rename', heading: 'Library', to: 'Reading' });
    assert.deepEqual([seen.last.rows, seen.last.sections], [both, headingsOf(rows)]);
    await moving;
    assert.deepEqual([since().sent, seen.shown.at(-1), seen.last.rows], [[order(4, once), `GET ${S}`, order(5, both), `GET ${S}`], 'saved Reading', both]);
    const other = await page(t, { [ORDER]: problem('busy', 503) }, LIST);
    const refused = other.arrange(up(1));
    await other.arrange(up(0));
    await refused;
    assert.deepEqual([other.since().sent.length, other.seen.shown.at(-1), other.seen.last.rows], [1, 'busy', rows]);
});

test('a move without an answer is done when the list reads as it was sent, and is no change of somebody else', async (t) => {
    const there = arranged(rows, put('Household', 0, PHOTOS.id));
    const moved = whole(5, { ...service, heading: 'Household' });
    for (const [lists, reads, want] of [
        [[listed(4), listed(5, there)], [whole(4), moved], 'moved service Photos Household 1 4'],
        [[listed(4), silent, listed(5, there)], [whole(4), moved], 'unreachable'],
        [[listed(4), listed(5, there)], [whole(4), silent, moved], 'stale'],
    ]) {
        const { arrange, type, again, seen } = await page(t, { [ORDER]: silent, [`GET ${S}`]: lists, [GET]: reads });
        type(typed);
        await arrange(put('Household', 0, PHOTOS.id));
        assert.equal(seen.shown.at(-1), want);
        if (!want.startsWith('moved')) await again();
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
    assert.ok(since().sent.includes(`${PUT} ${body(6, { ...sent, heading: 'Home' })}`));
});

test('the groups of the people are read once, with how many are in each', async (t) => {
    const U = '/api/v1/admin/users';
    const person = (id, groups) => ({ id, username: id, email: `${id}@example.org`, email_proof: 'none', name: id, role: 'member', standing: 'active', groups, passkey: false, pair: true, codes: false });
    const users = (next, last = 'missing') => json({ users: [person('a', ['school', 'constructor']), person('b', ['school']), { id: 'c', username: 'c', fault: last }], ...next });
    const { people, seen, since } = await page(t, { [`GET ${U}`]: users() });
    await Promise.all([people(), people()]);
    await people();
    assert.deepEqual([seen.last.members, seen.last.counted, since()], [{ school: 2, constructor: 1 }, true, { sent: [`GET ${U}`], shown: [] }]);
    const more = await page(t, { [`GET ${U}`]: users({ next: 1 }) });
    await more.people();
    assert.deepEqual([more.seen.last.members.school, more.seen.last.counted], [2, false]);
    const none = await page(t, { [`GET ${U}`]: users({}, 'unread') });
    await none.people();
    assert.deepEqual([none.seen.last.members, none.since().shown], [{}, []]);
});

test('a move beside something typed does not make its version old', async (t) => {
    const { type, arrange, save, seen, since } = await page(t, { [`GET ${S}`]: [listed(4), listed(5)], [GET]: [whole(4), whole(5)] });
    type(typed);
    await arrange(put('Library', 2, BOOKS.id));
    assert.deepEqual([seen.last.draft, seen.last.theirs], [typed, null]);
    await save();
    assert.equal(since().sent[3], `${PUT} ${body(5, sent)}`);
});

const MARK = `PUT ${ONE}/logo`;
const PICTURE = { png: 'iVBORw0', url: 'blob:1' };

test('a logo is sent with the save, after the service and against the version that gave', async (t) => {
    const { choose, type, save, seen, since } = await page(t, { [`GET ${S}`]: [listed(4), listed(5), listed(6)], [GET]: [whole(4), whole(5, sent), whole(6, sent)] });
    type(typed);
    await choose(Promise.resolve(PICTURE));
    assert.deepEqual([since().sent, seen.last.logo], [[], PICTURE]);
    await save();
    assert.deepEqual([since().sent, seen.shown.at(-1)], [[`${PUT} ${body(4, sent)}`, GET, `${MARK} {"version":5,"logo":"iVBORw0"}`, ...READ], 'saved Family photos']);
    assert.deepEqual([seen.last.logo, seen.last.typed, [...seen.named]], [null, false, [me.id]]);
    await choose('');
    assert.deepEqual([seen.last.logo, since().sent.length], ['', 5]);
    await save();
    assert.deepEqual([since().sent.slice(5), seen.last.logo], [[`${MARK} {"version":6,"logo":""}`, ...READ], null]);
    await save();
    assert.equal(seen.shown.at(-1), 'unchanged');
});

test('a logo that is chosen for a new service goes along to its place', async (t) => {
    const { choose, type, save, seen, since } = await page(t, { [POST]: json({ id: PHOTOS.id }), [MARK]: [problem('busy', 503), gone] }, NEW);
    type(service);
    await choose(Promise.resolve(PICTURE));
    await save();
    assert.deepEqual([seen.shown.at(-1), seen.last.place, seen.last.logo, seen.last.typed], ['unpictured', HERE, PICTURE, false]);
    await save();
    assert.deepEqual([since().sent.filter((one) => /^(POST|PUT)/.test(one)), seen.shown.at(-1), seen.last.logo], [[`${POST} ${body(4, tidy(service))}`, `${MARK} {"version":4,"logo":"iVBORw0"}`, `${MARK} {"version":4,"logo":"iVBORw0"}`], 'saved Photos', null]);
});

test('a logo that is chosen is left only on purpose, and stays when it could not be saved', async (t) => {
    const { choose, save, open, keep, seen, since } = await page(t, { [MARK]: [CHANGED, CHANGED, problem('anonymous', 403)] });
    assert.equal(await choose(Promise.resolve(null)), false);
    await save();
    assert.deepEqual([since().sent, seen.shown.at(-1), seen.last.logo], [[], 'unchanged', null]);
    await choose(Promise.resolve(PICTURE));
    await open(THERE);
    assert.deepEqual([seen.shown.at(-1), seen.last.place], ['leave', HERE]);
    keep();
    await save();
    assert.deepEqual([seen.shown.at(-1), seen.last.logo], ['changed', PICTURE]);
    await save();
    assert.deepEqual([seen.shown.at(-1), seen.last.logo], ['over', PICTURE]);
    await choose(null);
    await open(THERE);
    assert.deepEqual([seen.last.logo, seen.last.place], [null, THERE]);
    const away = await page(t, { [`GET ${S}`]: [listed(4), listed(7, [BOOKS])], [GET]: [whole(4), problem('missing', 404)], [MARK]: CHANGED });
    await away.choose(Promise.resolve(PICTURE));
    await away.save();
    assert.deepEqual([away.seen.shown.at(-1), away.seen.last.place, away.seen.last.draft, away.seen.last.logo], ['orphaned', NEW, service, PICTURE]);
});

test('of two files the one chosen last is the logo, however long the first takes', async (t) => {
    const later = { png: 'bGF0ZXI', url: 'blob:2' };
    const { choose, save, open, seen, since } = await page(t);
    const slow = () => {
        const { promise, resolve } = Promise.withResolvers();
        const chosen = choose(promise);
        return () => (resolve(later), chosen);
    };
    const first = slow();
    await choose(Promise.resolve(PICTURE));
    await first();
    assert.equal(seen.last.logo, PICTURE);
    const second = slow();
    await choose(null);
    await second();
    assert.equal(seen.last.logo, null);
    await choose(Promise.resolve(PICTURE));
    const third = slow();
    const saving = save();
    await third();
    await saving;
    assert.deepEqual([since().sent.filter((one) => one.startsWith(MARK)), seen.shown.at(-1), seen.last.logo], [[PICTURE, later].map(({ png }) => `${MARK} {"version":4,"logo":"${png}"}`), 'saved Photos', null]);
    const fourth = slow();
    await open(THERE);
    await fourth();
    assert.deepEqual([seen.last.place, seen.last.logo], [THERE, null]);
});

test('who saves a service for groups they are not in is told that they do not see it', async (t) => {
    for (const [groups, want] of [[['guests'], 'saved Photos no'], [['guests', 'finance'], 'saved Photos'], [[], 'saved Photos']]) {
        const { type, save, seen } = await page(t);
        type({ ...service, groups });
        await save();
        assert.equal(seen.shown.at(-1), want);
    }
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
    const { picture, type, save, seen, since } = await page(t, { [GET]: [whole(4), whole(5, both), pictured(6, both, PLAN), pictured(7, both, PLAN, PHOTO)] });
    for (const one of [PLAN, PHOTO, made('r')]) await picture(Promise.resolve(one));
    assert.equal(seen.last.typed, false);
    type(both);
    assert.equal(seen.last.pictures[PLAN.id], PLAN);
    await save();
    assert.deepEqual(since().sent, [`${PUT} ${body(4, both)}`, GET, `${DRAW} {"version":5,"picture":["p"]}`, GET, `${DRAW} {"version":6,"picture":["q"]}`, ...READ]);
    assert.deepEqual([seen.shown.at(-1), seen.last.typed, seen.last.theirs], ['saved Photos', false, null]);
});

test('a new service takes its pictures with it', async (t) => {
    const of = naming(PLAN);
    const { picture, type, save, seen, since } = await page(t, { [POST]: json({ id: PHOTOS.id }), [GET]: [whole(5, of), pictured(6, of, PLAN)] }, NEW);
    await picture(Promise.resolve(PLAN));
    type(of);
    await save();
    assert.deepEqual(since().sent, [`${POST} ${body(4, tidy(of))}`, GET, `${DRAW} {"version":5,"picture":["p"]}`, ...READ]);
    assert.deepEqual([seen.shown.at(-1), seen.last.typed], ['added Photos', false]);
});

test('a picture that did not arrive is still to be saved, and is sent alone then', async (t) => {
    const of = naming(PLAN);
    const { picture, type, save, seen, since } = await page(t, { [GET]: [whole(4), whole(5, of), pictured(6, of, PLAN)], [DRAW]: [problem('busy', 503), silent] });
    await picture(Promise.resolve(PLAN));
    type(of);
    await save();
    assert.deepEqual([seen.shown.at(-1), seen.last.typed], ['unpictured', true]);
    await save();
    assert.deepEqual([seen.shown.at(-1), seen.last.typed, since().sent.filter((one) => one.startsWith(PUT + ' ')).length], ['saved Photos', false, 1]);
});

test('a text that arrived without an answer has its pictures sent too', async (t) => {
    const of = naming(PLAN);
    const { picture, type, save, seen, since } = await page(t, { [PUT]: silent, [GET]: [whole(4), whole(5, of), pictured(6, of, PLAN)] });
    await picture(Promise.resolve(PLAN));
    type(of);
    await save();
    assert.deepEqual(since().sent, [`${PUT} ${body(4, tidy(of))}`, ...READ, `${DRAW} {"version":5,"picture":["p"]}`, ...READ]);
    assert.deepEqual([seen.shown.at(-1), seen.last.typed], ['saved Photos', false]);
});

test('a write-up that names a picture somebody else took out is not saved', async (t) => {
    const of = naming(PLAN);
    const { type, save, seen, since } = await page(t, { [GET]: [pictured(4, of, PLAN), whole(5)], [PUT]: CHANGED });
    type({ ...of, heading: 'Later' });
    await save();
    assert.equal(seen.shown.at(-1), 'changed');
    await save();
    assert.deepEqual([seen.shown.at(-1), seen.last.typed, since().sent.filter((one) => one.startsWith(PUT)).length], ['lost-picture write-up', true, 1]);
});

test('a picture drawn while a new service is added goes along to its place', async (t) => {
    const { picture, type, save, seen } = await page(t, { [POST]: json({ id: PHOTOS.id }) }, NEW);
    type(service);
    const late = Promise.withResolvers();
    const drawing = picture(late.promise);
    const saving = save();
    type(service, true);
    await saving;
    late.resolve(PLAN);
    assert.equal(await drawing, PLAN);
    assert.deepEqual([seen.last.place, seen.last.loose, seen.last.typed], [HERE, true, true]);
});

test('a change of somebody else ends the sending of pictures', async (t) => {
    const of = naming(PLAN);
    const { picture, type, save, seen, since } = await page(t, { [GET]: [whole(4), whole(6, theirs)] });
    await picture(Promise.resolve(PLAN));
    type(of);
    await save();
    assert.deepEqual([seen.shown.at(-1), seen.last.draft, seen.last.theirs, since().sent.length], ['changed', of, theirs, 2]);
});

test('a file that is no picture gives none, and one drawn for a service that is left is dropped', async (t) => {
    const { picture, open, seen } = await page(t);
    assert.equal(await picture(Promise.resolve(null)), null);
    const late = Promise.withResolvers();
    const drawing = picture(late.promise);
    await open(THERE);
    late.resolve(PLAN);
    assert.deepEqual([await drawing, seen.last.pictures], [undefined, {}]);
});

test('a service has at most 12 pictures, each counted once wherever it stands', async (t) => {
    const all = Array.from({ length: 12 }, (_, i) => made('abcdefghijkl'[i]));
    const of = { ...naming(...all.slice(1)), banner: all[0].id, apps: service.apps.map((app) => ({ ...app, logo: all[1].id })) };
    const { picture, type, save, seen, since } = await page(t);
    for (const one of [...all, PLAN]) await picture(Promise.resolve(one));
    assert.equal(namedIn(of).length, 12);
    type({ ...of, apps: of.apps.map((app, i) => (i === 0 ? { ...app, logo: PLAN.id } : app)) });
    await save();
    assert.deepEqual(since(), { sent: [], shown: ['crowded 1'] });
    assert.equal(seen.last.typed, true);
});

test('a banner and the logos of apps stay through a save and another order, and are sent after it', async (t) => {
    const of = { ...service, banner: PLAN.id, apps: service.apps.map((app, i) => (i === 0 ? { ...app, logo: PHOTO.id } : app)) };
    const turned = tidy({ ...of, name: 'Family photos', apps: of.apps.toReversed() });
    const kept = await page(t, { [GET]: [pictured(4, of, PLAN, PHOTO), pictured(5, turned, PLAN, PHOTO)] });
    assert.deepEqual(kept.seen.last.draft, of);
    kept.type(turned);
    await kept.save();
    assert.deepEqual([kept.since().sent, kept.seen.shown.at(-1)], [[`${PUT} ${body(4, turned)}`, ...READ], 'saved Family photos']);
    assert.deepEqual([JSON.parse(kept.since().sent[0].slice(PUT.length)).service.banner, turned.apps.at(-1).logo], [PLAN.id, PHOTO.id]);
    const drawn = await page(t, { [GET]: [whole(4), whole(5, of), pictured(6, of, PLAN), pictured(7, of, PLAN, PHOTO)] });
    for (const one of [PLAN, PHOTO]) await drawn.picture(Promise.resolve(one));
    drawn.type(of);
    await drawn.save();
    assert.deepEqual([drawn.since().sent.filter((one) => one.startsWith(DRAW)).length, drawn.seen.shown.at(-1), drawn.seen.last.typed], [2, 'saved Photos', false]);
    const lost = await page(t, { [GET]: whole(4, of) });
    lost.type({ ...of, name: 'Family photos' });
    await lost.save();
    assert.deepEqual(lost.since(), { sent: [], shown: ['lost-picture banner app-0-logo'] });
});

const TEXTS = { write_up: 'Welcome.', sections: [{ heading: 'Library', write_up: 'To read.' }, { heading: '', write_up: 'The rest.' }] };
const LIBRARY = { at: 'section', id: 'Library' };
const written = (write_up) => ({ ...EMPTY, write_up });
const ROUTER = rows[6];

test('each change of the sections says every text, and a renamed section keeps its own', async (t) => {
    const named = { does: 'rename', heading: 'Library', to: 'Reading' };
    const after = changed({ rows, texts: TEXTS }, named);
    assert.deepEqual(after.texts.sections[0], { heading: 'Reading', write_up: 'To read.' });
    const { arrange, seen, since } = await page(t, { [`GET ${S}`]: [listed(4, rows, TEXTS), listed(5, after.rows, after.texts)] }, LIST);
    await arrange(named);
    assert.deepEqual([since().sent[0], seen.shown.at(-1)], [order(4, after.rows, after.texts), 'saved Reading']);
    const { write_up, sections } = JSON.parse(since().sent[0].slice(ORDER.length));
    assert.deepEqual([write_up, sections.map((one) => one.write_up)], ['Welcome.', ['To read.', '', 'The rest.']]);
});

test('the last service leaves a section with a text only after a yes', async (t) => {
    const move = put('Library', 0, ROUTER.id);
    const { arrange, keep, anyway, seen, since } = await page(t, { [`GET ${S}`]: listed(4, rows, TEXTS) }, LIST);
    await arrange(put('Library', 1, PHOTOS.id));
    assert.equal(since().sent.length, 2, 'others stay in it');
    await arrange(move);
    assert.deepEqual([since().sent.length, seen.shown.at(-1), seen.last.losing], [2, 'losing', ['']]);
    keep();
    assert.deepEqual([seen.last.rows, seen.last.losing, since().sent.length], [rows, [], 2]);
    await arrange(move);
    await anyway();
    assert.deepEqual([since().sent[2], seen.last.losing], [order(4, arranged(rows, move), { ...TEXTS, sections: TEXTS.sections.slice(0, 1) }), []]);
});

const alone = { ...service, heading: 'Alone' };
const single = [{ ...PHOTOS, heading: 'Alone' }, ...rows.slice(1)];
const ITS = { write_up: '', sections: [{ heading: 'Alone', write_up: 'Mine.' }] };

test('a save or a removal that takes the text of a section along asks first', async (t) => {
    const { type, save, anyway, remove, keep, seen, since } = await page(t, { [`GET ${S}`]: listed(4, single, ITS), [GET]: whole(4, alone) });
    type({ ...alone, name: 'P' });
    await save();
    assert.equal(seen.shown.at(-1), 'saved P', 'the heading is the same');
    const from = since().sent.length;
    type(service);
    await save();
    assert.deepEqual([since().sent.length, seen.shown.at(-1), seen.last.losing, seen.last.draft], [from, 'losing', ['Alone'], service]);
    keep();
    assert.deepEqual([seen.last.draft, seen.last.typed], [service, true]);
    await save();
    await anyway();
    assert.equal(since().sent[from], `${PUT} ${body(4, tidy(service))}`);
    await remove();
    assert.equal(seen.last.last, 'Alone');
});

test('a text that somebody gives a section meanwhile is not taken along without a word', async (t) => {
    const one = await page(t, { [`GET ${S}`]: [listed(4, single), listed(5, single, ITS)], [GET]: [whole(4, alone), whole(5, alone)], [PUT]: CHANGED });
    one.type(service);
    await one.save();
    assert.deepEqual([one.seen.shown.at(-1), one.since().sent.filter((sent) => sent.startsWith(PUT)).length], ['changed', 1]);
    await one.save();
    assert.equal(one.seen.shown.at(-1), 'losing');
    for (const act of ['save', 'remove']) {
        const { type, seen, since, ...presses } = await page(t, { [`GET ${S}`]: [listed(4, single), listed(5, single, ITS)], [GET]: whole(5, alone) });
        if (act === 'save') type(service);
        else await presses.remove();
        await presses[act]();
        assert.deepEqual([seen.shown.at(-1), since().sent], ['changed', READ], act);
    }
});

test('the text of the page and of a section are saved with all the others as they are now', async (t) => {
    const now = { ...TEXTS, write_up: 'Hello.' };
    const { type, save, open, seen, since } = await page(t, { [`GET ${S}`]: [listed(4, rows, TEXTS), listed(5, rows, now)], [ORDER]: [CHANGED, gone] }, LIBRARY);
    assert.deepEqual([seen.last.draft, seen.last.typed], [written('To read.'), false]);
    type(written('To borrow.'));
    await save();
    assert.deepEqual([since().sent[2], seen.shown.at(-1)], [order(5, rows, { ...now, sections: [{ heading: 'Library', write_up: 'To borrow.' }, TEXTS.sections[1]] }), 'written section Library']);
    const all = await page(t, { [`GET ${S}`]: json({ services: [] }) }, PAGE);
    all.type(written('Hello.'));
    await all.save();
    assert.equal(all.since().sent[0], `${ORDER} {"write_up":"Hello.","sections":[]}`);
    type(written('x'.repeat(2001)));
    await save();
    assert.equal(seen.shown.at(-1), 'check write-up');
    await open(LIST);
    assert.equal(seen.shown.at(-1), 'leave');
});

test('two who write one text at once: the second is told, and keeps what is typed', async (t) => {
    const theirs = { ...TEXTS, sections: [{ heading: 'Library', write_up: 'Theirs.' }] };
    const { type, save, seen, since } = await page(t, { [`GET ${S}`]: [listed(4, rows, TEXTS), listed(5, rows, theirs)], [ORDER]: [CHANGED, gone] }, LIBRARY);
    type(written('Mine.'));
    await save();
    assert.deepEqual([seen.shown.at(-1), seen.last.draft.write_up, seen.last.theirs.write_up, since().sent.length], ['changed', 'Mine.', 'Theirs.', 2]);
    await save();
    assert.ok(since().sent[2].includes('"write_up":"Mine."'));
    const away = await page(t, { [`GET ${S}`]: [listed(4, rows, TEXTS), listed(5, rows.slice(3))], [ORDER]: CHANGED }, LIBRARY);
    away.type(written('Mine.'));
    await away.save();
    assert.deepEqual([away.seen.shown.at(-1), away.seen.last.draft.write_up, away.seen.last.place], ['adrift', 'Mine.', LIBRARY]);
    await away.save();
    assert.equal(away.since().sent.length, 2, 'there is no section to save it for');
});

test('a text that is typed follows its section into another name, and goes with it only after a yes', async (t) => {
    const named = { does: 'rename', heading: 'Library', to: 'Reading & more' };
    const after = changed({ rows, texts: TEXTS }, named);
    const to = { at: 'section', id: named.to };
    const { type, arrange, seen } = await page(t, { [`GET ${S}`]: [listed(4, rows, TEXTS), listed(5, after.rows, after.texts)] }, LIBRARY);
    type(written('Mine.'));
    await arrange(named);
    assert.deepEqual([seen.last.place, seen.last.draft.write_up, seen.last.typed, seen.last.theirs, seen.hashes], [to, 'Mine.', true, null, [hashOf(to)]]);
    await arrange(put('Household', 0, ...rows.slice(0, 3).map(({ id }) => id)));
    assert.equal(seen.shown.at(-1), 'losing');
});

test('what is typed while the last service leaves its section stays in sight', async (t) => {
    const move = put('Library', 0, ROUTER.id);
    for (const texts of [UNWRITTEN, { ...UNWRITTEN, sections: [{ heading: '', write_up: 'Mine.' }] }]) {
        const after = arranged(rows, move);
        const { type, arrange, anyway, seen, since } = await page(t, { [`GET ${S}`]: [listed(4, rows, texts), listed(5, after)] }, { at: 'section', id: '' });
        if (texts !== UNWRITTEN) await arrange(move);
        const moving = texts === UNWRITTEN ? arrange(move) : anyway();
        type(written('Typed on.'));
        await moving;
        assert.deepEqual([since().sent[0], seen.shown.at(-1), seen.last.draft.write_up, seen.last.typed], [order(4, after), 'adrift', 'Typed on.', true]);
        assert.deepEqual(seen.last.rows, after);
    }
});

test('a no to the question takes back only the changes that would take a text along', async (t) => {
    const [first, down, away, up] = [put('Library', 1, PHOTOS.id), put('Library', 2, PHOTOS.id), put('Library', 0, ROUTER.id), put('Household', 0, rows[4].id)];
    const [one, both] = [arranged(rows, first), [down, up].reduce(arranged, arranged(rows, first))];
    const { arrange, keep, seen, since } = await page(t, { [`GET ${S}`]: [listed(4, rows, TEXTS), listed(5, one, TEXTS), listed(6, both, TEXTS)] }, LIST);
    const moving = arrange(first);
    for (const change of [down, away, up]) void arrange(change);
    await moving;
    assert.deepEqual([seen.shown.at(-1), seen.last.losing, since().sent.length], ['losing', [''], 2]);
    await keep();
    assert.deepEqual([since().sent[2], seen.last.rows, seen.last.losing], [order(5, both, TEXTS), both, []]);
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

test('a removal takes a second press, and an overtaken one takes both again', async (t) => {
    const { remove, keep, seen, since } = await page(t, { [`GET ${S}`]: [listed(4), listed(6), listed(7, rows.slice(1))], [GET]: [whole(4), whole(6, theirs)], [`DELETE ${ONE}?version=4`]: CHANGED });
    await remove();
    keep();
    await remove();
    assert.deepEqual([since(), seen.last.sure], [{ sent: [], shown: ['sure', 'ready', 'sure'] }, true]);
    await remove();
    assert.deepEqual([seen.shown.at(-1), seen.last.sure], ['changed', false]);
    await remove();
    await remove();
    assert.deepEqual([since().sent.slice(-2), seen.shown.at(-1)], [[`DELETE ${ONE}?version=6`, `GET ${S}`], 'removed Photos']);
    assert.deepEqual([seen.last.place, seen.last.rows, seen.hashes], [LIST, rows.slice(1), ['#services']]);
});

test('a save that wants a fresh sign-in goes on after the passkey, and going back loses nothing', async (t) => {
    const STALE = problem('step-up', 403);
    const { type, save, prove, no, seen, since } = await page(t, { [PUT]: [STALE, STALE, gone], [GET]: [whole(4), whole(5, sent)] });
    type(typed);
    const pressed = save();
    await settled();
    no();
    await pressed;
    assert.deepEqual([seen.shown.at(-1), seen.last.draft], ['unproven', typed]);
    const again = save();
    await settled();
    await prove();
    await again;
    const change = `${PUT} ${body(4, sent)}`;
    assert.deepEqual(since().sent.slice(1), [change, 'POST /api/v1/login/passkey/start {}', 'POST /api/v1/step-up/passkey {"made":"assertion"}', change, ...READ]);
    assert.equal(seen.shown.at(-1), 'saved Family photos');
});

test('a session that ended keeps what is typed, and shows nothing else', async (t) => {
    const { type, save, seen } = await page(t, { [PUT]: [problem('anonymous', 403), gone], [GET]: [whole(4), whole(5, sent)] });
    type(typed);
    await save();
    assert.deepEqual([seen.shown.at(-1), seen.last.draft], ['over', typed]);
    await save();
    assert.equal(seen.shown.at(-1), 'saved Family photos');
    const { arrange, seen: other } = await page(t, { [ORDER]: problem('anonymous', 403) });
    await arrange(put('Library', 1, PHOTOS.id));
    assert.deepEqual([other.shown.at(-1), other.last.rows, other.last.listed], ['signed-out', [], false]);
});

for (const [what, answer, want, again] of [
    ['malformed', problem('malformed', 400), 'malformed', false],
    ['a limit', problem('limited', 429, { 'Retry-After': '60' }), 'limited 60', false],
    ['another fault', problem('server', 500), 'failed', true],
    ['nothing', silent, 'unsure', true],
]) {
    test(`a save answered with ${what} is shown as ${want.split(' ')[0]}, and keeps what is typed`, async (t) => {
        const { type, save, seen, since } = await page(t, { [PUT]: answer });
        type(typed);
        await save();
        assert.deepEqual([seen.shown.at(-1), since().sent.slice(1), seen.last.draft, seen.last.typed], [want, again ? READ : [], typed, true]);
    });
}

test('a save without an answer is done when the service reads as it was sent', async (t) => {
    const { type, save, seen } = await page(t, { [PUT]: silent, [GET]: [whole(4), whole(5, sent)] });
    type(typed);
    await save();
    assert.deepEqual([seen.shown.at(-1), seen.last.typed], ['saved Family photos', false]);
    type({ ...typed, heading: 'Later' });
    assert.deepEqual([seen.last.typed, seen.last.theirs], [true, null]);
});

test('a save without an answer is nobody else\'s change when it is read later', async (t) => {
    const answers = () => ({ [PUT]: [silent, CHANGED], [GET]: [whole(4), silent, whole(5, sent)] });
    for (const press of ['again', 'save']) {
        const { type, save, seen, ...presses } = await page(t, answers());
        type(typed);
        await save();
        assert.equal(seen.shown.at(-1), 'unreachable');
        type({ ...typed, heading: 'Later' });
        await { ...presses, save }[press]();
        assert.deepEqual([seen.shown.at(-1), seen.last.draft.heading, seen.last.typed, seen.last.theirs], ['landed', 'Later', true, null], press);
    }
});

test('a save that turns up later is not said to have taken the logo along', async (t) => {
    const { choose, type, save, again, seen, since } = await page(t, { [PUT]: silent, [GET]: [whole(4), silent, whole(5, sent)] });
    type(typed);
    await choose(Promise.resolve(PICTURE));
    await save();
    assert.equal(seen.shown.at(-1), 'unreachable');
    await again();
    assert.deepEqual([seen.shown.at(-1), seen.last.typed, seen.last.logo], ['unpictured', false, PICTURE]);
    await save();
    assert.deepEqual([since().sent.filter((one) => one.startsWith(MARK)), seen.shown.at(-1), seen.last.logo], [[`${MARK} {"version":5,"logo":"iVBORw0"}`], 'saved Family photos', null]);
});

test('an earlier save that turns up does not make a refused one saved', async (t) => {
    const { type, save, again, seen } = await page(t, { [PUT]: [silent, CHANGED, CHANGED], [GET]: [whole(4), silent, silent, whole(5, sent)] });
    type(typed);
    await save();
    type({ ...typed, groups: ['guests'] });
    await save();
    assert.equal(seen.shown.at(-1), 'changed-unread');
    await again();
    assert.deepEqual([seen.shown.at(-1), seen.last.typed, seen.last.draft.groups], ['landed', true, ['guests']]);
});

test('a removal without an answer is done when the service is missing then, and what was typed is not offered again', async (t) => {
    const missing = problem('missing', 404);
    for (const reads of [[whole(4), missing], [whole(4), silent, missing]]) {
        const { type, remove, again, seen } = await page(t, { [`DELETE ${ONE}?version=4`]: silent, [GET]: reads });
        type(typed);
        await remove();
        await remove();
        if (seen.shown.at(-1) === 'unreachable') await again();
        assert.deepEqual([seen.shown.at(-1), seen.last.place, seen.last.typed], ['removed Photos', LIST, false]);
    }
});

test('a text beside the service counts as typed until it is added or dropped', async (t) => {
    const { type, open, leave, seen } = await page(t);
    type(service, true);
    await open(LIST);
    assert.deepEqual([seen.shown.at(-1), seen.last.typed, seen.last.place], ['leave', true, HERE]);
    await leave();
    assert.deepEqual([seen.last.typed, seen.last.place], [false, LIST]);
});

test('a service that is read late takes no word from what was said meanwhile', async (t) => {
    const late = Promise.withResolvers();
    const { open, arrange, seen } = await page(t, { [`GET ${S}/${BOOKS.id}`]: [() => late.promise, whole(5)], [ORDER]: CHANGED }, LIST);
    const opened = open(THERE);
    await arrange(put('Library', 1, PHOTOS.id));
    late.resolve(whole(4)());
    await opened;
    assert.deepEqual([seen.shown.at(-1), seen.last.draft], ['unmoved', service]);
});

test('a confirmation that ends at the list leaves nothing reading', async (t) => {
    const { open, prove, seen } = await page(t, { [`GET ${S}/${BOOKS.id}`]: [problem('step-up', 403), whole(4)] }, LIST);
    const opened = open(THERE);
    await settled();
    await open(LIST);
    await prove();
    await opened;
    assert.deepEqual([seen.shown.at(-1), seen.last.place], ['ready', LIST]);
});

test('a session that ends during the confirmation is said, and keeps what is typed', async (t) => {
    const ends = { [PUT]: problem('step-up', 403), [ORDER]: problem('step-up', 403), 'POST /api/v1/step-up/passkey': problem('anonymous', 403) };
    for (const [act, want] of [['save', 'over'], ['arrange', 'signed-out']]) {
        const { type, prove, seen, ...presses } = await page(t, ends);
        if (act === 'save') type(typed);
        const pressed = presses[act](put('Library', 1, PHOTOS.id));
        await settled();
        await prove();
        await pressed;
        assert.deepEqual([seen.shown.at(-1), seen.last.typed], [want, act === 'save'], act);
    }
});

test('a new service without an answer, and one too many, are not called added', async (t) => {
    for (const [answer, want] of [[silent, 'unsure-new'], [problem('full', 409), 'full']]) {
        const { type, save, seen } = await page(t, { [POST]: answer }, NEW);
        type(typed);
        await save();
        assert.deepEqual([seen.shown.at(-1), seen.last.place, seen.last.draft], [want, NEW, typed]);
    }
});

test('a change that is done says so when the list cannot be read after it', async (t) => {
    const { type, save, seen } = await page(t, { [`GET ${S}`]: [listed(4), silent] });
    type(typed);
    await save();
    assert.deepEqual([seen.shown.at(-1), seen.last.typed], ['stale', false]);
});

test('each field the host would refuse is marked, and nothing is sent', async (t) => {
    const app = { name: 'App', devices: ['mac'], link: 'https://apps.example', recommended: false };
    const { type, save, since } = await page(t, {}, NEW);
    type({ ...EMPTY, apps: [app, { ...app, name: ' ', devices: [], link: 'apps.example' }] });
    await save();
    assert.deepEqual(since(), { sent: [], shown: ['check name address app-1-name app-1-link app-1-devices'] });
    const of = (change) => faults({ ...service, ...change });
    assert.deepEqual(of({ name: '\u{1f4f7}'.repeat(64), description: 'x'.repeat(300), write_up: `a\n\t${'x'.repeat(7997)}` }), []);
    assert.deepEqual(of({ name: 'x'.repeat(65), heading: 'x'.repeat(65), description: 'x'.repeat(301), groups: ['Guests'], write_up: 'x'.repeat(8001) }), ['name', 'description', 'heading', 'group', 'write-up']);
    assert.deepEqual([of({ address: `https://a.example/${'x'.repeat(1000)}`, write_up: '\u{1f4f7}'.repeat(8000) }), of({ write_up: 'a\u0007' }), of({ name: 'a\tb' })], [['write-up'], ['write-up'], ['name']]);
    for (const right of ['https://notes.example.org', 'https://notes.example.org:8443/a%20b?c=d#/room/e', 'https://[::1]/', `https://a.example/${'x'.repeat(1006)}`, 'https://a.example/@me']) assert.deepEqual(of({ address: right }), [], right);
    for (const wrong of ['', 'https://', 'https:///a', 'http://a.example', 'javascript:alert(1)', '//a.example', 'https:a.example', 'https://good.example@evil.example/', 'https://@a.example', 'https://a.example/ b', 'https://a.example/é', 'https://a.example\\b', `https://a.example/${'x'.repeat(1007)}`]) assert.deepEqual(of({ address: wrong }), ['address'], wrong);
});

test('a marked field that is changed is marked no more, and the text about it goes', async (t) => {
    const app = { name: '', devices: [], link: 'https://apps.example', recommended: false };
    const { type, save, seen, since } = await page(t, {}, NEW);
    const wrong = { ...service, name: '', address: '', apps: [app] };
    type(wrong);
    await save();
    type({ ...wrong, description: 'More' });
    type({ ...wrong, name: 'P' });
    type({ ...wrong, name: 'P', apps: [{ ...app, devices: ['mac'] }] });
    assert.deepEqual([since().shown, seen.last.draft.name], [['check name address app-0-name app-0-devices', 'ready address app-0-name app-0-devices', 'ready address app-0-name'], 'P']);
});

test('a service is one with blanks around its lines, and none when the host does not give one', () => {
    assert.ok(same(service, { ...service, name: ' Photos', groups: [...service.groups].reverse() }));
    assert.ok(!same(service, { ...service, write_up: `${service.write_up} ` }));
    assert.deepEqual(wholeOf({ version: 4, service }), { version: 4, service, pictures: [] });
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

test('the page has a text for each state that says something, and no script writes HTML', () => {
    const read = (file) => readFileSync(join(import.meta.dirname, '..', file), 'utf8');
    const said = [...(read('pages/services.html') + read('parts/proof.html')).matchAll(/<template id="say-([a-z-]+)">/g)].map((m) => m[1]);
    assert.deepEqual(said.sort(), ['unread-file', ...Object.keys(fixtures).filter((state) => !['ready', 'prove', 'sure', 'leave', 'losing'].includes(state))].sort());
    for (const name of ['services', 'edit', 'form', 'logo', 'picture', 'picks', 'confirm', 'write', 'marks']) assert.doesNotMatch(read(`script/${name}.ts`), /innerHTML|outerHTML|insertAdjacentHTML|DOMParser|document\.write/);
});
