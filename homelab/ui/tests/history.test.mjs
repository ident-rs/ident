import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { entries as some, fixtures } from '../fixtures/history.ts';
import { send } from '../script/api.ts';
import { ALL, hashOf, historyOf, isWhole, pageOf, pathOf } from '../script/log.ts';
import { actOptions, byOf, filterIn, filterWord, othersOf, personOptions, sheetOf, shortOf, thingAt, thingOptions, titleOf, WORDS } from '../script/logged.ts';
import { logging } from '../script/logging.ts';
import { TOLD } from '../script/told.ts';
import { answered, host } from './history-host.mjs';

const problem = (kind, status, more = {}) => ({ status, body: { type: `https://ident.rs/problem/${kind}`, ...more } });
const HISTORY = '/api/v1/admin/history';

const page = async (t, { hash = '', ...of } = {}) => {
    const own = host(of);
    const seen = { sent: [], hash, last: null, saved: [], twist: () => undefined };
    t.mock.method(globalThis, 'fetch', async (path, { method, body }) => {
        seen.sent.push(`${method} ${path}`);
        await new Promise(setImmediate);
        const { status, body: text, headers } = (await seen.twist(method, path)) ?? own.answer(method, path, body && JSON.parse(body));
        return new Response(text === undefined ? null : JSON.stringify(text), { status, headers });
    });
    const presses = logging({ request: send, asserted: async () => ({}), draw: (shown) => (seen.last = shown), go: () => {}, at: (to) => (seen.hash = to), copy: async () => {}, save: (...file) => seen.saved.push(file) });
    presses.open(`https://id.example/history${hash}`);
    await presses.load();
    const settled = async () => { while (seen.last.lines === 'reading' || seen.last.one === 'reading' || seen.last.working) await new Promise(setImmediate); };
    return { own, seen, presses, settled, asked: () => seen.sent.filter((one) => one.startsWith(`GET ${HISTORY}`)).map((one) => one.slice(4 + HISTORY.length)), numbers: () => seen.last.lines.map(({ number }) => number) };
};
/** As many entries as this, all alike but for those at some numbers. */
const long = (count, at = {}) => Array.from({ length: count }, (_, n) => count - 1 - n).map((number) => ({ number, at: 1_798_000_000 + number, act: 'exported', who: { kind: 'administrator', id: 'id-ada', username: 'ada' }, on: { kind: 'deployment' }, end: { at: 1, how: 'done' }, ...at[number] }));

test('the log is there from its newest entry on, and goes on where the answer said', async (t) => {
    const { seen, presses, asked, numbers } = await page(t, { entries: long(7), most: 3 });
    assert.deepEqual([numbers(), seen.last.older], [[6, 5, 4], 4]);
    await presses.older();
    await presses.older();
    assert.deepEqual([numbers(), seen.last.older], [[6, 5, 4, 3, 2, 1, 0], null]);
    assert.deepEqual(asked(), ['', '?before=4', '?before=1']);
});

test('an answer without an entry is not the end as long as it says where to go on', async (t) => {
    const { seen, asked, numbers } = await page(t, { hash: '#history&act=disabled', entries: long(30, { 2: { act: 'disabled' }, 25: { lost: 'missing', on: undefined } }), loads: 10 });
    assert.deepEqual(asked(), ['?act=disabled', '?act=disabled&before=20', '?act=disabled&before=10']);
    assert.deepEqual([numbers(), seen.last.older], [[25, 2], null]);
});

test('a log that is longer than the host answers in a minute is read on after the time it says', async (t) => {
    const { seen, presses, numbers } = await page(t, { entries: long(4), most: 2 });
    const steps = [{ ...problem('limited', 429), headers: { 'Retry-After': '0' } }];
    seen.twist = (_, path) => (path.includes('before') ? steps.shift() : undefined);
    t.mock.method(globalThis, 'setTimeout', (go) => setImmediate(go));
    await presses.older();
    assert.deepEqual([steps.length, numbers()], [0, [3, 2, 1, 0]]);
});

test('the filter stands in the address, asks the host, and the last one that is chosen counts', async (t) => {
    const { seen, presses, asked, settled } = await page(t, { hash: '#history&kind=group&thing=choir' });
    assert.deepEqual(asked(), ['?kind=group&thing=choir']);
    assert.match(filterWord(seen.last), /^Groups, choir$/);
    presses.narrow({ kind: 'person' });
    presses.narrow({ act: 'groups-changed' });
    await settled();
    assert.equal(seen.hash, '#history&kind=person&act=groups-changed');
    assert.equal(asked().at(-1), '?kind=person&act=groups-changed');
    assert.deepEqual(seen.last.lines.flatMap(({ entry }) => entry?.act ?? []), ['groups-changed']);
    presses.narrow(ALL);
    await settled();
    assert.deepEqual([seen.hash, asked().at(-1), seen.last.lines.length], ['#history&', '', some.length]);
});

test('a reading that a later one overtook changes nothing, however late it answers', async (t) => {
    const { seen, presses, own, settled } = await page(t);
    const { promise, resolve } = Promise.withResolvers();
    seen.twist = (method, path) => (path.endsWith('kind=group') ? promise.then(() => own.answer(method, path)) : undefined);
    presses.narrow({ kind: 'group' });
    presses.narrow({ kind: 'person' });
    await settled();
    const { lines } = seen.last;
    resolve();
    for (let n = 0; n < 9; n++) await new Promise(setImmediate);
    assert.equal(seen.last.lines, lines);
});

test('a day is asked from its first second to its last one, and not while it is half typed', async (t) => {
    const { seen, presses, asked, settled } = await page(t);
    const n = asked().length;
    for (const from of ['?', '0002-12-01', '0202-12-01']) presses.narrow({ from });
    assert.deepEqual([asked().length, seen.last.days.from, filterWord(seen.last)], [n, '0202-12-01', '']);
    presses.narrow({ from: '2026-12-01', until: '2026-12-01' });
    await settled();
    const day = new Date(2026, 11, 1).getTime() / 1000;
    assert.equal(asked().at(-1), `?from=${day}&until=${day + 86_399}`);
    assert.ok(seen.last.lines.every((line) => !('entry' in line)));
    assert.deepEqual(['', '2026-02-01', '2026-02-', '?', '0202-12-01'].map(isWhole), [true, true, false, false, false]);
});

test('while a day is half typed, the list, the older entries, the file and the words keep to the last whole one', async (t) => {
    const { seen, presses, asked, settled } = await page(t, { hash: '#history&from=2026-12-01', entries: long(5), most: 2 });
    const [from] = asked();
    assert.match(from, /^\?from=\d+$/);
    const word = filterWord(seen.last);
    assert.match(word, /^from .*2026/);
    for (const day of ['?', '0002-12-01']) {
        presses.narrow({ from: day });
        assert.deepEqual([seen.last.days.from, seen.last.filter.from, filterWord(seen.last)], [day, '2026-12-01', word]);
        await presses.older();
        await presses.sheet();
    }
    presses.narrow({ act: 'exported' });
    await settled();
    assert.ok(asked().every((one) => one.includes(from.slice(1))), asked().join(' '));
    assert.deepEqual([seen.hash, seen.last.days.from], ['#history&act=exported&from=2026-12-01', '0002-12-01']);
    presses.narrow({ from: '' });
    await settled();
    assert.deepEqual([asked().at(-1), seen.last.days.from], ['?act=exported', '']);
});

test('every act of the host has words, and no other can be chosen', () => {
    const source = readFileSync(new URL('../../ident-host/src/audit.rs', import.meta.url), 'utf8');
    const acts = /enum Act \{([^}]*)\}/.exec(source)[1].match(/\w+/g).map((name) => name.replace(/\B[A-Z]/g, '-$&').toLowerCase());
    assert.deepEqual(actOptions({ filter: ALL }).slice(1).map(({ id }) => id).sort(), acts.sort());
});

test('an address gives its filter and its entry, and nothing that the host would refuse', () => {
    const of = (hash) => filterIn(`https://id.example/history${hash}`);
    assert.deepEqual(of('#entry=12&person=id-ada&from=2026-12-01'), { open: 12, filter: { ...ALL, person: 'id-ada', from: '2026-12-01' } });
    for (const hash of ['', '#history', '#entry=x', '#history&kind=nobody&act=toString&thing=a%2Fb&person=%22&until=soon']) assert.deepEqual(of(hash), { open: null, filter: ALL }, hash);
    assert.equal(historyOf({ kind: 'group', thing: 'choir' }), '/history#history&kind=group&thing=choir');
    assert.deepEqual(of(hashOf(3, { ...ALL, act: 'deleted' })), { open: 3, filter: { ...ALL, act: 'deleted' } });
});

test('an entry that an address names is there, also one that the list has not come to', async (t) => {
    const { seen, presses, settled, asked } = await page(t, { hash: '#entry=1', entries: long(9), most: 3 });
    assert.equal(seen.last.one.number, 1);
    assert.equal(asked().at(-1), '?before=2&since=1');
    presses.open('https://id.example/history#entry=8');
    assert.equal(seen.last.one.number, 8);
    presses.open('https://id.example/history#entry=77');
    await settled();
    assert.equal(seen.last.one, null);
});

test('what cannot be read on is said, and what is there stays', async (t) => {
    const { seen, presses, numbers } = await page(t, { entries: long(5), most: 3 });
    seen.twist = (method, path) => (path.startsWith(HISTORY) ? { ...problem('server', 500), headers: { 'Ident-Request': 'abcdefghijkl' } } : undefined);
    await presses.older();
    assert.deepEqual([numbers(), seen.last.older, seen.last.said.text], [[4, 3, 2], 2, `${TOLD.unread} Reference: abcdefghijkl`]);
    await presses.again();
    assert.equal(seen.last.lines, 'unread');
});

test('the log is there although the people cannot be read', async (t) => {
    const first = await page(t);
    first.seen.twist = (_, path) => (path.includes('/groups') ? problem('server', 500) : undefined);
    await first.presses.load();
    assert.equal(first.seen.last.is, 'ready');
    assert.equal(titleOf(first.seen.last, first.seen.last.lines[1]), 'Change the groups of alan');
});

test('the file holds all that fits the filter, and is made once the host has noted it', async (t) => {
    const { own, seen, presses } = await page(t, { hash: '#history&act=exported', entries: long(7, { 3: { act: 'deleted', on: { kind: 'person', id: 'id-gone', name: '=charles' } } }), most: 2 });
    seen.sent.length = 0;
    await presses.sheet();
    assert.equal(seen.sent.at(-1), 'POST /api/v1/admin/export');
    const [[name, text]] = seen.saved;
    assert.match(name, /^ident-history-\d{4}-\d\d-\d\d\.csv$/);
    assert.deepEqual(text.trim().split('\r\n').slice(1).map((line) => line.split(',')[0]), ['"6"', '"5"', '"4"', '"2"', '"1"', '"0"']);
    assert.equal(seen.last.said.text, `${name} is made, with 6 lines.`);
    assert.equal(own.state.entries[0].act, 'exported');
});

test('there is no file without its entry in the log, nor of a part of it', async (t) => {
    const { seen, presses } = await page(t, { entries: long(5), most: 3 });
    seen.twist = (method) => (method === 'POST' ? problem('full', 409, { reason: 'log', detail: 'A text.' }) : undefined);
    await presses.sheet();
    assert.deepEqual([seen.saved.length, seen.last.said.text, seen.last.working], [0, TOLD.spent, false]);
    seen.twist = (_, path) => (path.includes('before') ? problem('server', 500) : undefined);
    seen.sent.length = 0;
    await presses.sheet();
    assert.deepEqual([seen.saved.length, seen.sent.some((one) => one.startsWith('POST'))], [0, false]);
});

test('each line of the file says who, what, its values and how it ended', () => {
    const { ready } = fixtures;
    const [heads, unsure, done, refused, , missing] = sheetOf(ready, ready.lines);
    const of = (line) => Object.fromEntries(heads.map((head, n) => [head, line[n]]));
    assert.deepEqual([of(unsure).Outcome, of(unsure)['Why not'], of(unsure).Changes], ['Not known', WORDS.open, 'To: Group household, Grace Hopper']);
    assert.deepEqual(of(done), { Number: '54', Time: new Date(1_797_996_400_000).toISOString(), What: 'Change the groups of Alan Turing (alan)', Kind: 'People', Name: 'alan', Id: 'id-alan', Changes: 'Groups: guests → choir, guests', By: 'Grace Hopper (grace)', 'Account id': 'id-grace', Browser: 'Safari on iPhone', Outcome: 'Done', 'Why not': '', Reference: 'request-54' });
    assert.deepEqual([of(refused).Outcome, of(refused)['Why not']], ['Refused', 'There has to be an administrator.']);
    assert.deepEqual([of(missing).Number, of(missing).What, missing.length], ['51', WORDS.missing, heads.length]);
});

test('an entry says the old and the new value, and only the names of what has none', () => {
    const { lines } = fixtures.ready;
    const of = (act) => lines.find((one) => one.entry?.act === act).entry;
    assert.equal(shortOf(fixtures.ready, of('group-renamed')), 'Name: singers → choir');
    assert.equal(shortOf(fixtures.ready, of('role-changed')), 'Role: Member → Administrator');
    assert.match(shortOf(fixtures.ready, of('service-changed')), /^Who sees it: Nobody → household\. Name: Files → .*\. Address, text$/);
    assert.match(shortOf(fixtures.ready, of('end-changed')), /^Last day of access: .*\d{4}.* → .*\d{4}/);
    assert.deepEqual(othersOf(of('application-added')), []);
    assert.equal(shortOf(fixtures.ready, of('application-added')), 'Name: Nextcloud. Who can enter: household');
});

test('an entry leads to its thing as it is called now, but for one that is removed', () => {
    const { lines } = fixtures.ready;
    const to = (act) => thingAt(lines.find((one) => one.entry?.act === act).entry)?.to;
    assert.equal(to('group-renamed'), '/groups#group=choir');
    assert.equal(to('groups-changed'), '/admin#person=id-alan');
    assert.match(to('service-changed'), /^\/services#service=/);
    assert.match(to('application-changed'), /^\/applications#application=/);
    assert.equal(to('deleted'), undefined);
});

test('a filter offers what there is, and keeps what is gone', async (t) => {
    const { ready } = fixtures;
    const gone = { ...ready, filter: { ...ALL, person: 'id-gone' } };
    assert.deepEqual(personOptions(gone).slice(0, 2), [{ id: '', name: 'Everybody' }, { id: 'id-gone', name: 'charles' }]);
    assert.ok(actOptions({ filter: { ...ALL, kind: 'group' } }).every(({ id }) => id === '' || id.startsWith('group-')));
    assert.equal(thingOptions({ ...ready, filter: { ...ALL, kind: 'keys' } }), null);
    const { seen, presses, settled } = await page(t);
    const list = { services: [{ id: 's'.repeat(22), name: 'Radio', address: 'https://radio.example', description: '', heading: '', guide: false, groups: [] }] };
    seen.twist = (_, path) => (path === '/api/v1/admin/services' ? { status: 200, body: list } : undefined);
    presses.narrow({ kind: 'service' });
    await settled();
    while (seen.last.things.service === undefined) await new Promise(setImmediate);
    assert.deepEqual(thingOptions(seen.last), { label: 'Service', all: [{ id: '', name: 'All' }, { id: 's'.repeat(22), name: 'Radio' }] });
});

test('the host of these tests answers as the real one, and the page reads all of it', () => {
    const own = host({ entries: answered[0].body.entries });
    for (const { ask, status, body } of answered) {
        assert.deepEqual(own.answer('GET', `${HISTORY}${ask}`), { status, body }, ask);
        if (status === 200) assert.equal(pageOf(body).lines.length, body.entries.length, ask);
    }
    const all = pageOf(answered[0].body).lines;
    for (const line of all) assert.doesNotMatch(titleOf({ people: [] }, line), /something/, String(line.number));
    assert.deepEqual(all.flatMap(({ lost }) => lost ?? []), ['missing', 'unread']);
    assert.equal(pathOf({ ...ALL, act: 'exported' }, { before: 4, since: 0 }), `${HISTORY}?act=exported&before=4&since=0`);
});

test('a machine entry is read, names its client_id, and renders in the sheet without throwing', () => {
    const body = {
        entries: [{
            number: 99,
            at: 1_798_000_099,
            act: 'groups-changed',
            who: { kind: 'machine', client_id: 'dir-sync' },
            on: { kind: 'person', id: 'id-ada', name: 'ada' },
            changes: [{ what: 'groups', old: ['household'], new: ['household', 'net'] }],
            end: { at: 1_798_000_099, how: 'done' },
        }],
    };
    const parsed = pageOf(body);
    assert.ok(parsed !== null);
    assert.equal(parsed.lines.length, 1);
    const { entry } = parsed.lines[0];
    assert.equal(byOf({ people: [] }, entry), 'dir-sync');
    assert.equal(byOf({ people: [] }, { ...entry, who: { ...entry.who, client_id: '' } }), 'Machine client');
    const [heads, row] = sheetOf({ people: [] }, parsed.lines);
    const cell = Object.fromEntries(heads.map((head, n) => [head, row[n]]));
    assert.equal(cell.By, 'dir-sync');
    assert.equal(cell['Account id'], '');
});
