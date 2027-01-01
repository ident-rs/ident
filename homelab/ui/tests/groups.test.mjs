import assert from 'node:assert/strict';
import { test } from 'node:test';
import { fixtures } from '../fixtures/groups.ts';
import { send } from '../script/api.ts';
import { groupsIn, peopleIn } from '../script/group.ts';
import { follows, placeOf } from '../script/grouped.ts';
import { grouping } from '../script/grouping.ts';
import { found, ordered, shownOf } from '../script/listed.ts';
import { TOLD } from '../script/told.ts';
import { answered, host, hostOf } from './groups-host.mjs';

const problem = (kind, status, more = {}) => ({ status, body: { type: `https://ident.rs/problem/${kind}`, ...more } });

const page = async (t, hash = '') => {
    const own = host();
    const seen = { sent: [], went: [], hash, last: null, twist: () => undefined };
    t.mock.method(globalThis, 'fetch', async (path, { method, body }) => {
        seen.sent.push([method, path, body].filter(Boolean).join(' '));
        await new Promise(setImmediate);
        const { status, body: text, headers } = (await seen.twist(method, path)) ?? own.answer(method, path, body && JSON.parse(body));
        return new Response(text === undefined ? null : JSON.stringify(text), { status, headers });
    });
    const presses = grouping({ request: send, asserted: async () => ({}), draw: (shown) => (seen.last = shown), go: (to) => seen.went.push(to), at: (to) => (seen.hash = to) });
    presses.open(`https://id.example/groups${hash}`);
    await presses.load();
    seen.sent.length = 0;
    return { own, seen, presses, writes: () => seen.sent.filter((one) => !one.startsWith('GET')) };
};

test('the list holds every group and every page of the people', async (t) => {
    const { own, seen } = await page(t);
    assert.equal(seen.last.is, 'ready');
    assert.equal(seen.last.people.length, own.state.users.length);
    assert.equal(seen.last.groups.find(({ name }) => name === 'prompt-admin').defined, false);
});

test('a group is made, opened and told', async (t) => {
    const { own, seen, presses, writes } = await page(t);
    const version = own.version();
    await presses.ask('make');
    await presses.act(' brass ');
    assert.deepEqual(writes(), [`POST /api/v1/admin/groups {"version":"${version}","name":"brass"}`]);
    assert.deepEqual([seen.hash, seen.last.open, seen.last.asks, seen.last.said.text], ['#group=brass', 'brass', null, 'brass is made. Nobody is added and nothing uses it yet.']);
});

test('a name that cannot be is refused at its field, and nothing is sent', async (t) => {
    const { seen, presses, writes } = await page(t);
    for (const [act, name, typed, wrong] of [['make', '', 'Brass Band', /^Small letters/], ['make', '', 'choir', /^There is a group/]]) {
        await presses.ask(act, name);
        await presses.act(typed);
        assert.match(seen.last.wrong, wrong);
        assert.notEqual(seen.last.asks, null);
        presses.close();
    }
    assert.deepEqual(writes(), []);
});

test('a rename takes no name that somebody holds or that is a group', async (t) => {
    const { own, seen, presses, writes } = await page(t, '#group=choir');
    await presses.ask('rename', 'choir');
    await presses.act('prompt-admin');
    assert.match(seen.last.wrong, /^Somebody holds/);
    assert.deepEqual([writes().length, seen.last.asks.act, own.state.stored.includes('choir')], [1, 'rename', true]);
    await presses.act('guests');
    assert.match(seen.last.wrong, /^There is a group/);
});

test('a rename is one request, and the page then shows it everywhere', async (t) => {
    const { own, seen, presses, writes } = await page(t, '#group=guests');
    const version = own.version();
    await presses.ask('rename', 'guests');
    await presses.act('visitors');
    assert.deepEqual(writes(), [`PUT /api/v1/admin/groups/guests {"version":"${version}","name":"visitors"}`]);
    assert.deepEqual([seen.last.said.text, seen.last.open], ['guests is called visitors now, everywhere.', 'visitors']);
    const [now, was] = ['visitors', 'guests'].map((name) => seen.last.groups.find((one) => one.name === name));
    assert.deepEqual([now.services.length, now.messages, peopleIn(seen.last, 'visitors').length, was], [1, 2, now.people, undefined]);
});

test('a change while the people of the last one still follow is not made, and can be tried again', async (t) => {
    const { seen, presses } = await page(t, '#group=guests');
    const steps = [problem('busy', 503)];
    seen.twist = (method) => (method === 'PUT' ? steps.shift() : undefined);
    await presses.ask('rename', 'guests');
    await presses.act('visitors');
    assert.match(seen.last.wrong, /^The server is busy, and nothing is changed/);
    await presses.act('visitors');
    assert.equal(seen.last.said.text, 'guests is called visitors now, everywhere.');
});

test('a removal says that it works, before its question and until it is done', async (t) => {
    const { seen, presses } = await page(t, '#group=choir');
    const asking = presses.ask('remove', 'choir');
    assert.deepEqual([seen.last.working, seen.last.said.text], [true, 'Working.']);
    await asking;
    assert.equal(seen.last.said, null);
    const acting = presses.act('');
    assert.deepEqual([seen.last.working, seen.last.asks, seen.last.said.text], [true, null, 'Working.']);
    await acting;
    assert.deepEqual([seen.last.working, seen.last.said.text], [false, 'choir is removed.']);
});

test('the question before a removal names what has come in since the page was read', async (t) => {
    const { own, seen, presses } = await page(t, '#group=empty');
    assert.deepEqual(follows(seen.last, 'empty').slice(0, 1), ['Nobody is in it.']);
    own.state.users[0].groups = ['empty'];
    own.state.services[0].groups = ['empty', 'guests'];
    own.state.messages.push('empty');
    await presses.ask('remove', 'empty');
    assert.deepEqual(follows(seen.last, 'empty'), ['1 person leaves the group. Their accounts stay.', `${own.state.services[0].name}: seen by fewer people on the home page.`, '1 message to the group goes with it.']);
});

test('a change that was overtaken goes on by itself if all is as it was, and else stops and shows what is so', async (t) => {
    const { own, seen, presses, writes } = await page(t, '#group=choir');
    const versions = () => writes().map((one) => one.split('version=')[1]);
    await presses.ask('remove', 'choir');
    const before = own.version();
    own.state.messages.push('household');
    const now = own.version();
    await presses.act('');
    assert.deepEqual(versions(), [before, now]);
    assert.deepEqual([seen.hash, seen.last.said.text], ['#groups', 'choir is removed.']);

    await presses.ask('remove', 'empty');
    own.state.services[0].groups = ['empty', 'guests'];
    seen.sent.length = 0;
    await presses.act('');
    assert.equal(writes().length, 1);
    assert.match(seen.last.said.text, /^Somebody else changed this/);
    assert.ok(seen.last.groups.some(({ name, services }) => name === 'empty' && services.length === 1));
    await presses.ask('remove', 'empty');
    assert.match(follows(seen.last, 'empty')[1], /seen by fewer people/);
});

test('a list that changed while it was read is no list to change from', async (t) => {
    const { own, seen, presses, writes } = await page(t, '#group=empty');
    const first = own.version();
    seen.twist = (_, path) => { if (path.endsWith('page=1') && own.version() === first) own.state.messages.push('empty'); };
    await presses.load();
    assert.equal(seen.last.version, first);
    seen.sent.length = 0;
    await presses.ask('rename', 'empty');
    await presses.act('full');
    assert.deepEqual([writes().length, seen.last.said.text], [2, 'empty is called full now, everywhere.']);
});

test('a refusal without words of its own is no lost answer', async (t) => {
    const { seen, presses } = await page(t);
    await presses.ask('make');
    seen.twist = (method) => (method === 'POST' ? problem('too-large', 413) : undefined);
    await presses.act('brass');
    assert.match(seen.last.wrong, /^Something went wrong here/);
});

test('an answer that was lost is read again: done if it is so, and else not', async (t) => {
    const { own, seen, presses } = await page(t, '#group=choir');
    seen.twist = (method, path) => {
        if (method !== 'DELETE') return undefined;
        own.answer(method, path);
        throw new TypeError('no network');
    };
    await presses.ask('remove', 'choir');
    await presses.act('');
    assert.equal(seen.last.said.text, 'choir is removed.');

    seen.twist = (method) => { if (method !== 'GET') throw new TypeError('no network'); };
    await presses.ask('remove', 'guests');
    await presses.act('');
    assert.match(seen.last.said.text, /^There was no answer\. The page shows what is saved now/);
    assert.ok(seen.last.groups.some(({ name }) => name === 'guests'));
});

test('what is typed outlives the session and a refused confirmation', async (t) => {
    const { seen, presses } = await page(t);
    await presses.ask('make');
    seen.twist = (method) => (method === 'POST' ? problem('anonymous', 401) : undefined);
    await presses.act('brass');
    assert.match(seen.last.wrong, /^You are signed out\. What you typed is still here/);
    seen.twist = (method, path) => (method === 'POST' && path.endsWith('/groups') ? problem('step-up', 403) : undefined);
    const acting = presses.act('brass');
    while (seen.last.proof === null) await new Promise(setImmediate);
    presses.no();
    await acting;
    assert.match(seen.last.wrong, /^Not confirmed/);
    assert.equal(seen.last.asks.act, 'make');
});

test('a group is not removed before the page knows what it affects', async (t) => {
    const { seen, presses, writes } = await page(t, '#group=choir');
    seen.twist = (method, path) => (path.endsWith('page=1') ? problem('server', 500) : undefined);
    await presses.ask('remove', 'choir');
    assert.equal(seen.last.asks, null);
    assert.match(seen.last.said.text, /could not be read/);
    assert.deepEqual(writes(), []);
});

test('the question names who loses what, and where nobody is left', () => {
    const { ready } = fixtures;
    const [ada, grace] = ready.people;
    const use = (name, only, more) => ({ id: name, name, only, ...more });
    const opens = { opens: true, role: false };
    const group = (name, services, applications, messages = 0) => ({ name, defined: true, declared: false, people: 0, services, applications, messages });
    const shown = {
        ...ready,
        people: [{ ...ada, groups: ['a', 'b', 'd'] }, { ...grace, groups: ['a'] }],
        groups: [
            group('a', [use('Radio', false), use('Films', false)], [use('Wiki', true, opens), use('Mail', false, opens), use('Graphs', false, { opens: false, role: true })], 2),
            group('b', [use('Films', false)], [use('Mail', false, opens)]),
            group('c', [use('Radio', false)], []),
            // a role there lets nobody in
            group('d', [], [use('Mail', false, { opens: false, role: true })]),
            group('e', [], []),
        ],
    };
    assert.deepEqual(follows(shown, 'a'), [
        '2 people leave the group. Their accounts stay.',
        'Nobody can enter Wiki any more, since it has no other group.',
        '1 person can no longer enter Mail.',
        'Graphs gives nobody a role by this group any more.',
        'Radio, Films: seen by fewer people on the home page.',
        '2 messages to the group go with it.',
    ]);
    assert.deepEqual(follows(shown, 'b').slice(1, 2), ['Nobody loses an application: everybody comes in through another group too.']);
    assert.deepEqual(follows({ ...shown, people: [{ ...ada, groups: ['b', 'd'] }] }, 'b').slice(1, 2), ['1 person can no longer enter Mail.']);
    assert.deepEqual(follows(shown, 'd').slice(1), ['Mail gives nobody a role by this group any more.']);
    assert.deepEqual(follows(shown, 'e'), ['Nobody is in it.', 'Nothing uses it.']);
    assert.match(follows({ ...shown, partly: true }, 'e').at(-1), /there may be more/);
});

test('the only group of a service is removed once the page has said that nobody sees the service then', async (t) => {
    const { own, seen, presses, writes } = await page(t, '#group=empty');
    const [radio, films] = own.state.services;
    [radio.groups, films.groups] = [['empty'], ['empty', 'guests']];
    await presses.ask('remove', 'empty');
    assert.equal(seen.last.asks.act, 'remove');
    assert.deepEqual(follows(seen.last, 'empty'), ['Nobody is in it.', `Nobody sees ${radio.name} on the home page any more, since it has no other group.`, `${films.name}: seen by fewer people on the home page.`]);
    assert.deepEqual(writes(), []);
    await presses.act('');
    assert.equal(seen.last.said.text, 'empty is removed.');
    assert.deepEqual([radio.groups, films.groups], [[], ['guests']]);
});

test('a refusal that names its reason is said in its own words', async (t) => {
    const { seen, presses } = await page(t, '#group=empty');
    await presses.ask('remove', 'empty');
    seen.twist = (method) => (method === 'DELETE' ? problem('group', 422, { reason: 'unreadable', detail: 'An application cannot be read.' }) : undefined);
    await presses.act('');
    assert.equal(seen.last.said.text, 'An application cannot be read.');
});

test('a full history and a failure are said at the field of a new name too, the failure with its reference', async (t) => {
    const { seen, presses } = await page(t, '#group=choir');
    await presses.ask('rename', 'choir');
    for (const [answer, want] of [[problem('full', 409, { reason: 'log', detail: 'A text.' }), TOLD.spent], [{ ...problem('server', 500), headers: { 'Ident-Request': 'abcdefghijkl' } }, `${TOLD.failed} Reference: abcdefghijkl`]]) {
        seen.twist = (method) => (method === 'PUT' ? answer : undefined);
        await presses.act('brass');
        assert.deepEqual([seen.last.wrong, seen.last.asks.act], [want, 'rename']);
    }
});

test('a group that the applications file names by now is not asked about, renamed or removed', async (t) => {
    const { own, seen, presses, writes } = await page(t, '#group=empty');
    const [router] = own.state.applications;
    router.groups.push('empty');
    await presses.ask('remove', 'empty');
    assert.deepEqual([seen.last.asks, writes().length], [null, 0]);
    assert.match(seen.last.said.text, /^This group stands in the applications file/);
    await presses.ask('rename', 'empty');
    await presses.act('full');
    assert.match(seen.last.wrong, /^This group stands in the applications file/);
    assert.ok(own.state.stored.includes('empty'));
});

test('the host of these tests answers as the real one', () => {
    const own = hostOf(answered[0].body);
    for (const { ask, on, name, status, body } of answered) {
        const [method, group] = ask.split(' ');
        const now = own.version();
        const version = on ?? now;
        const path = `/api/v1/admin/groups${group === 'groups' ? '' : `/${group}`}${method === 'DELETE' ? `?version=${version}` : ''}`;
        const got = own.answer(method, path, name === undefined ? undefined : { version, name });
        assert.deepEqual({ status: got.status, body: got.body && JSON.parse(JSON.stringify(got.body).replaceAll(now, 'now')) }, { status, body }, `${ask} ${name ?? ''}`);
    }
});

test('the page reads what the real host answers', () => {
    const { version, groups } = groupsIn([answered[0].body]);
    const [crew, family] = groups;
    assert.deepEqual([version, crew.defined, family.people, family.messages], ['now', false, 1, 1]);
    assert.deepEqual(family.services.map(({ name, only }) => [name, only]), [['Notes', true], ['Wiki', false]]);
    assert.deepEqual(family.applications.map(({ name, opens, only, role }) => [name, opens, only, role]), [['Photos', true, true, false], ['roles', false, false, true]]);
    assert.ok(groups.some(({ name, declared }) => name === 'pinned' && declared));
});

test('the page knows whether people still follow the last change', async (t) => {
    const { own, seen, presses } = await page(t);
    assert.equal(seen.last.following, false);
    own.state.following = true;
    await presses.load();
    assert.equal(seen.last.following, true);
});

test('the members of a group are counted over all pages', () => {
    const row = (name, ...members) => ({ name, defined: true, declared: false, members, services: [], applications: [], messages: 0 });
    const { version, groups: read } = groupsIn([{ version: 'a', groups: [row('choir', 'a', 'b'), row('guests')] }, { version: 'b', groups: [row('band', 'd'), row('choir', 'c'), row('guests')] }]);
    assert.deepEqual(read.map(({ name, people }) => [name, people]), [['band', 1], ['choir', 3], ['guests', 0]]);
    assert.equal(version, 'a');
});

test('an address names a group, or the list', () => {
    assert.deepEqual(['#group=choir', '#group=Choir', '#group=a/../b', '#groups', ''].map((hash) => placeOf(`https://id.example/groups${hash}`)), ['choir', '', '', '', '']);
});

test('the list finds all words in any order, sorts as people do, and counts', () => {
    const rows = ['Zoë 2', 'zoë 10', 'Ada'];
    assert.deepEqual(found(rows, String, ' 2 ZO'), ['Zoë 2']);
    assert.deepEqual(ordered(rows, String, false), ['Ada', 'Zoë 2', 'zoë 10']);
    assert.deepEqual(ordered(rows, String, true), ['zoë 10', 'Zoë 2', 'Ada']);
    assert.deepEqual([shownOf(1, 1, 'group', 'groups'), shownOf(1, 3, 'group', 'groups')], ['1 group', '1 of 3 groups']);
});
