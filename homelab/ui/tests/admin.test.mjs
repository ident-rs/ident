import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { applications, fixtures, me, people } from '../fixtures/admin.ts';
import { rows as services } from '../fixtures/services.ts';
import { send } from '../script/api.ts';
import { addressOf, choiceOf, isNarrow, narrowed, offered, PLAIN, sectionsOf, sorted, twiceIn } from '../script/arrange.ts';
import { enteredBy } from '../script/entry.ts';
import { managing } from '../script/manage.ts';
import { linkOf } from '../script/own.ts';
import { linkOf as taken } from '../script/redeem.ts';
import { anew, dayOf, endOf, hasJoined, hashOf, isOver, knownOf, LIST, offeredOf, openedOf, pageOf, personOf, placeOf, strangeOf } from '../script/people.ts';

const U = '/api/v1/admin/users';
const [ADA, GRACE, ALAN] = people;
const told = ({ admin, end, held, passkey, codes, ways, proof, ...person }) => ({ ...person, ...(held ? { held } : {}), ...ways, email_proof: proof, ...(end === null ? {} : { end }), email_verified: proof !== 'none', role: admin ? 'admin' : 'member' });
const listed = ({ admin, end, held, ways, proof, ...person }) => ({ ...person, ...(held ? { held } : {}), email_proof: proof, ...(end === null ? {} : { end }), role: admin ? 'admin' : 'member' });
const users = people.map(listed);
const unread = ({ id, username }, fault = 'unread') => ({ id, username, fault });
const OWN = { ...told(ADA), pair: true, standing: undefined };
const LINK = '/link#BwcHBwcHBwcHBwcHBwcHBw.q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s';
const LIVE = [{ id: 'one', created: 1, last_seen: 2, method: 'passkey' }];
const SERVICES = 'GET /api/v1/admin/services';
const APPLICATIONS = 'GET /api/v1/admin/applications';
const GRACES = { at: 'person', id: GRACE.id };
const at = (id, rest = '') => `${U}/${id}${rest}`;

const json = (body) => () => new Response(JSON.stringify(body));
const gone = () => new Response(null, { status: 204 });
const problem = (slug, status, headers) => () => new Response(JSON.stringify({ type: `https://ident.rs/problem/${slug}`, title: 'A title', status }), { status, headers });
const silent = () => Promise.reject(new TypeError('no network'));
const STALE = problem('step-up', 403);
const ENDED = problem('anonymous', 403);

const page = async (t, answers = {}, { place = LIST, held = false } = {}) => {
    const host = { 'GET /api/v1/account': json(OWN), [`GET ${U}`]: json({ users }), 'POST /api/v1/login/passkey/start': json({}), 'POST /api/v1/step-up/passkey': json({}) };
    for (const person of people) Object.assign(host, { [`GET ${at(person.id)}`]: json(told(person)), [`GET ${at(person.id, '/sessions')}`]: json({ sessions: LIVE.map((one) => ({ ...one, auth_time: 1 })) }) });
    Object.assign(host, answers);
    const seen = { sent: [], named: [], shown: [], went: [], hashes: [], last: null };
    t.mock.method(globalThis, 'fetch', async (path, { method, headers, body }) => {
        if (method !== 'GET') seen.named.push(headers['Ident-Account']);
        seen.sent.push([method, path, body].filter(Boolean).join(' '));
        const next = host[`${method} ${path}`] ?? gone;
        await new Promise(setImmediate);
        return (Array.isArray(next) ? (next.length > 1 ? next.shift() : next[0]) : next)();
    });
    const presses = managing({
        request: send,
        asserted: async () => ({ made: 'assertion' }),
        show: (state, shown) => (seen.shown.push([state, ...Object.values(shown.fields).filter(Boolean)].join(' ')), (seen.last = shown)),
        draw: (shown) => (seen.last = shown),
        go: (to) => seen.went.push(to),
        at: (hash) => seen.hashes.push(hash),
        origin: 'https://id.example',
    });
    await presses.open(place);
    const loading = presses.load();
    if (!held) await loading;
    const [sent, shown] = [seen.sent.length, seen.shown.length];
    return { ...presses, loading, seen, since: () => ({ sent: seen.sent.slice(sent), shown: seen.shown.slice(shown) }) };
};
const row = ({ last }, id) => last.rows.find((one) => one.id === id);
const later = (answer) => {
    const { promise, resolve } = Promise.withResolvers();
    return [() => promise.then(answer), resolve];
};
const settled = () => new Promise((done) => setTimeout(done, 20));

test('a page of the list tells of each person, and nobody is read alone but the one who is opened', async (t) => {
    const { open, seen, since } = await page(t);
    assert.deepEqual(seen.sent, ['GET /api/v1/account', `GET ${U}`, SERVICES, APPLICATIONS]);
    assert.deepEqual([seen.last.me, seen.last.rows], [me, people.map((person) => ({ id: person.id, username: person.username, person: { ...person, ways: null }, read: 'done' }))]);
    await open(GRACES);
    assert.deepEqual([since().sent, row(seen, GRACE.id).person], [READ, GRACE]);
});

test('who is signed in is told before the list is there', async (t) => {
    const [list, come] = later(json({ users: [] }));
    const { loading, seen } = await page(t, { [`GET ${U}`]: list }, { held: true });
    await settled();
    assert.deepEqual([seen.shown, seen.last.me, seen.last.listed], [['loading', 'loading'], me, false]);
    come();
    await loading;
    assert.equal(seen.shown[2], 'ready');
});

test('who has no session goes to the sign-in, and who is no administrator asks for no list', async (t) => {
    const { seen } = await page(t, { 'GET /api/v1/account': ENDED });
    assert.deepEqual([seen.shown.at(-1), seen.went, seen.last.listed], ['signed-out', ['/login'], false]);
    const other = await page(t, { 'GET /api/v1/account': json({ ...OWN, role: 'member' }) });
    assert.deepEqual([other.seen.sent, other.seen.shown.at(-1)], [['GET /api/v1/account'], 'forbidden']);
    assert.deepEqual(other.seen.last.me, { ...me, admin: false }, 'still signed in');
});

test('one that could not be read is said and can be read again, and one without an account is told from it', async (t) => {
    const cut = unread(ALAN, 'missing');
    const { rest, seen, since } = await page(t, { [`GET ${U}`]: [json({ users: [users[0], unread(GRACE), cut] }), json({ users: [unread(ADA), users[1], cut] })] });
    assert.deepEqual([seen.shown.at(-1), ...seen.last.rows.map(({ read }) => read)], ['partly 1', 'done', 'unread', 'missing']);
    await rest();
    assert.deepEqual([since(), ...seen.last.rows.map(({ read }) => read)], [{ sent: [`GET ${U}`], shown: ['working', 'ready'] }, 'done', 'done', 'missing']);
});

test('the pages are read again to their end, and what is loaded stays when one of them does not come', async (t) => {
    const second = `GET ${U}?page=1`;
    const { more, rest, seen, since } = await page(t, { [`GET ${U}`]: json({ users: users.slice(0, 2), next: 1 }), [second]: [json({ users: [unread(ALAN)], next: 2 }), problem('limited', 429), json({ users: [users[2]], next: 2 })] });
    await more();
    await rest();
    assert.deepEqual([seen.shown.at(-1), seen.last.next, row(seen, ALAN.id).read], ['unread', 2, 'unread']);
    await rest();
    assert.deepEqual([seen.shown.at(-1), seen.last.next, row(seen, ALAN.id).read, since().sent], ['ready', 2, 'done', [second, `GET ${U}`, second, `GET ${U}`, second]]);
});

test('one who could not be read and whom no loaded page names is read alone', async (t) => {
    const kurt = json(told({ ...ALAN, id: 'id-kurt', username: 'kurt' }));
    const lists = [json({ users: [users[0], unread(GRACE)], next: 1 }), json({ users: [users[0]], next: 1 })];
    const { invite, rest, seen, since } = await page(t, { [`POST ${U}`]: json({ id: 'id-kurt', link: LINK }), [`GET ${U}`]: lists, [`GET ${at('id-kurt')}`]: [problem('limited', 429), kurt], [READ[0]]: problem('missing', 404) }, INVITING);
    await invite(NEW, 'copy');
    assert.equal(row(seen, 'id-kurt').read, 'unread');
    const before = since().sent.length;
    await rest();
    assert.deepEqual([since().sent.slice(before), seen.shown.at(-1)], [[`GET ${U}`, READ[0], `GET ${at('id-kurt')}`], 'ready']);
    assert.deepEqual([row(seen, 'id-kurt').read, row(seen, GRACE.id).read], ['done', 'missing']);
});

test('the person in sight is read again when the list says something else of how they sign in', async (t) => {
    const bare = { ...GRACE, passkey: false, ways: { ...GRACE.ways, passkeys: [] } };
    for (const press of ['more', 'rest']) {
        const { [press]: pressed, seen, since } = await page(t, { [`GET ${U}`]: [json({ users, next: 1 }), json({ users: [users[0], listed(bare), users[2]] })], [`GET ${U}?page=1`]: json({ users: [listed(bare)] }), [READ[0]]: [json(told(GRACE)), json(told(bare))] }, { place: GRACES });
        await pressed();
        assert.deepEqual([since().sent.slice(1), row(seen, GRACE.id).person, seen.shown.at(-1)], [READ, bare, 'ready']);
    }
});

test('who is opened while the list is read again stays as read alone', async (t) => {
    const [held, release] = later(json({ users: [users[0], { ...users[1], name: 'Before' }, users[2]] }));
    const { rest, open, seen } = await page(t, { [`GET ${U}`]: [json({ users: [users[0], users[1], unread(ALAN)] }), held] });
    const again = rest();
    await open(GRACES);
    release();
    await again;
    assert.deepEqual([row(seen, GRACE.id).person, row(seen, ALAN.id).read], [GRACE, 'done']);
    await rest();
    assert.deepEqual(row(seen, GRACE.id).person, { ...GRACE, name: 'Before' }, 'and what only they were read for stays');
});

test('the next page is added, and one that both pages name is there once', async (t) => {
    const { more, seen, since } = await page(t, { [`GET ${U}`]: json({ users: users.slice(0, 3), next: 1 }), [`GET ${U}?page=1`]: json({ users: users.slice(2) }) });
    await more();
    await more();
    assert.deepEqual([since().sent, seen.last.rows.map(({ id }) => id), seen.last.next], [[`GET ${U}?page=1`], users.map(({ id }) => id), null]);
});

test('the groups that the services name are offered too, and one that nothing names is told', async (t) => {
    const { seen } = await page(t, { [SERVICES]: json({ version: 1, services }) });
    assert.deepEqual(offeredOf(seen.last), ['finance', 'guests', 'household', 'network-keepers']);
    assert.deepEqual(strangeOf(new Set(['network-keepers', 'photso', 'finance', 'books']), seen.last), ['books', 'photso']);
    const other = await page(t, { [SERVICES]: problem('busy', 503) });
    assert.deepEqual([other.seen.shown.at(-1), offeredOf(other.seen.last), strangeOf(['photso'], other.seen.last)], ['ready', ['finance', 'guests', 'household'], []]);
});

test('somebody can enter what is open to everybody and what names one of their groups, and nothing that nobody can sign in to', () => {
    assert.deepEqual([['household'], ['guests', 'finance'], ['photo'], []].map((groups) => enteredBy(groups, applications)), [['Wiki', 'Photos', 'Recipes'], ['Wiki', 'Recipes', 'Accounts'], ['Wiki'], ['Wiki']]);
    assert.deepEqual(enteredBy(['household'], applications.slice(3)), []);
});

test('beside the words to end it there too the page never says that there is no application', () => {
    const html = readFileSync(join(import.meta.dirname, '../pages/admin.html'), 'utf8');
    const lines = [...html.matchAll(/so end it there too\.<\/small><small data-leaves="yes"><span class="enters" data-enters="([a-z ]+)">/g)].map((m) => m[1]);
    assert.deepEqual(lines, ['some unread', 'some unread', 'some unread']);
});

test('the applications are read beside the list, and are not taken for none when that fails', async (t) => {
    const list = { algorithms: ['RS256'], device_grant: false, issuer: 'https://id.example', applications: applications.map(({ fault, enters, application, ...one }) => ({ ...one, ...(enters && { enters }), ...(application && { application }), ...(fault && { fault: { detail: fault } }) })) };
    const { seen } = await page(t, { [APPLICATIONS]: json(list), [SERVICES]: problem('busy', 503) });
    assert.deepEqual(seen.last.applications, applications);
    const other = await page(t, { [APPLICATIONS]: problem('busy', 503), [SERVICES]: json({ version: 1, services }) });
    assert.deepEqual([other.seen.shown.at(-1), other.seen.last.applications, offeredOf(other.seen.last).includes('network-keepers')], ['ready', 'unread', true]);
});

test('one opened by its address has its name once its page is loaded', async (t) => {
    const cut = { id: 'id-kurt', username: 'kurt' };
    const { more, seen } = await page(t, { [`GET ${U}`]: json({ users: [], next: 1 }), [`GET ${U}?page=1`]: json({ users: [unread(cut, 'missing')] }), [`GET ${at(cut.id)}`]: problem('missing', 404) }, { place: { at: 'person', id: cut.id } });
    assert.deepEqual([row(seen, cut.id).username, row(seen, cut.id).read], ['', 'missing']);
    await more();
    assert.deepEqual(seen.last.rows, [{ ...cut, person: null, read: 'missing' }]);
});

test('while a page of the list is on its way, buttons wait, and a person that is left goes with their link', async (t) => {
    const [held, release] = later(json({ users: [] }));
    const { change, more, open, seen } = await page(t, { [`GET ${U}`]: json({ users, next: 1 }), [`GET ${U}?page=1`]: held, [`POST ${at(GRACE.id, '/link')}`]: json({ link: LINK }) }, { place: GRACES });
    await change({ does: 'link' });
    const loading = more();
    assert.deepEqual([seen.shown.at(-1), seen.last.link], ['working', `https://id.example${LINK}`]);
    await open(LIST);
    assert.deepEqual([seen.last.place, seen.last.link], [LIST, null]);
    release();
    await loading;
    assert.equal(seen.shown.at(-1), 'ready');
});

test('the sessions are being read, not unknown, until they are answered, and unknown when they are not', async (t) => {
    const [held, release] = later(problem('server', 500));
    const { open, seen } = await page(t, { [READ[1]]: held });
    const opened = open(GRACES);
    await settled();
    assert.equal(seen.last.live, 'reading');
    release();
    await opened;
    assert.equal(seen.last.live, 'unread');
});

test('sessions that are answered after a change do not take the place of the newer ones', async (t) => {
    const [held, release] = later(json({ sessions: LIVE }));
    const { open, change, seen } = await page(t, { [READ[1]]: [held, json({ sessions: [] })] });
    const opened = open(GRACES);
    await change({ does: 'end' });
    release();
    await opened;
    assert.deepEqual([seen.shown.at(-1), seen.last.live], ['ended grace', []]);
});

test('how somebody signs in is read again when it is opened, and signing out is always there', async (t) => {
    const { part, seen, since } = await page(t, { [READ[1]]: [json({ sessions: [] }), json({ sessions: LIVE })] }, { place: GRACES });
    assert.deepEqual(seen.last.live, []);
    await part('sign-in');
    assert.deepEqual([since(), seen.last.live], [{ sent: READ, shown: ['ready', 'reading', 'ready'] }, LIVE]);
    assert.match(readFileSync(join(import.meta.dirname, '../pages/admin.html'), 'utf8'), /<p><button class="away" type="button" data-does="end">/);
});

test('a person stays when how they sign in cannot be read, and can be read again', async (t) => {
    for (const [refused, want] of [[STALE, 'unproven'], [problem('limited', 429), 'unread'], [silent, 'unread']]) {
        const { again, no, part, seen } = await page(t, { [READ[0]]: [json(told(GRACE)), refused, refused, json(told(GRACE))] }, { place: GRACES });
        for (const press of [() => part('sign-in'), again]) {
            const pressed = press();
            await settled();
            if (want === 'unproven') no();
            await pressed;
            assert.deepEqual([seen.shown.at(-1), row(seen, GRACE.id).person, seen.last.live], [want, GRACE, 'unread']);
        }
        await again();
        assert.deepEqual([seen.shown.at(-1), seen.last.live], ['ready', LIVE]);
    }
});

test('a person from before a change does not stay when they cannot be read after it', async (t) => {
    const [held, release] = later(json(told(GRACE)));
    const { change, part, seen } = await page(t, { [READ[0]]: [json(told(GRACE)), held, silent] }, { place: GRACES });
    const changed = change({ does: 'disable' });
    await settled();
    await part('sign-in');
    release();
    await changed;
    assert.deepEqual([row(seen, GRACE.id).person, row(seen, GRACE.id).read], [null, 'unread']);
    const cut = await page(t, { [READ[0]]: [json(told(GRACE)), problem('missing', 404)] }, { place: GRACES });
    await cut.part('sign-in');
    assert.deepEqual([row(cut.seen, GRACE.id).person, row(cut.seen, GRACE.id).read], [null, 'missing']);
});

const changes = [
    [{ does: 'groups', from: ['household'], groups: ['finance', 'guests'] }, `PUT ${at(GRACE.id, '/groups')} {"from":["household"],"groups":["finance","guests"]}`, 'grouped'],
    [{ does: 'email', email: ' grace@NEW.example', vouched: true }, `PUT ${at(GRACE.id, '/email')} {"email":"grace@new.example","vouched":true}`, 'moved'],
    [{ does: 'vouch', email: GRACE.email }, `POST ${at(GRACE.id, '/vouch')} {"email":"grace@id.example"}`, 'vouched'],
    [{ does: 'name', name: ' Grace H ' }, `PUT ${at(GRACE.id, '/name')} {"name":"Grace H"}`, 'renamed'],
    [{ does: 'until', end: 99999999999 }, `PUT ${at(GRACE.id, '/end')} {"end":99999999999}`, 'dated'],
    [{ does: 'until', end: null }, `PUT ${at(GRACE.id, '/end')} {"end":null}`, 'undated'],
    [{ does: 'disable' }, `POST ${at(GRACE.id, '/disable')} {}`, 'disabled'],
    [{ does: 'enable' }, `POST ${at(GRACE.id, '/enable')} {}`, 'enabled'],
    [{ does: 'open' }, `POST ${at(GRACE.id, '/open')} {}`, 'opened'],
    [{ does: 'end' }, `DELETE ${at(GRACE.id, '/sessions')}`, 'ended'],
];
const READ = [`GET ${at(GRACE.id)}`, `GET ${at(GRACE.id, '/sessions')}`];
for (const [change, sent, done] of changes) {
    test(`${change.does} is sent once for the administrator, and shows as the person is read again`, async (t) => {
        const now = { ...GRACE, groups: ['as-the-host-says'] };
        const { change: press, seen, since } = await page(t, { [READ[0]]: [json(told(GRACE)), json(told(now))] }, { place: GRACES });
        assert.deepEqual([row(seen, GRACE.id).person, seen.last.live], [GRACE, LIVE]);
        await Promise.all([press(change), press(change)]);
        assert.deepEqual([since(), seen.named, row(seen, GRACE.id).person], [{ sent: [sent, ...READ], shown: ['working', `${done} grace`] }, [ADA.id], now]);
    });
}

test('a last day that is over, or later than the host takes, is not sent', async (t) => {
    const { change, since } = await page(t, {}, { place: GRACES });
    await change({ does: 'until', end: Math.floor(Date.now() / 1000) - 1 });
    await change({ does: 'until', end: endOf('9999-12-31') });
    assert.deepEqual(since(), { sent: [], shown: ['check last-day', 'check last-day'] });
});

test('a last day ends at the midnight after it, where the administrator is', () => {
    assert.deepEqual([endOf('2027-02-28'), endOf('2026-12-31')], [new Date(2027, 2, 1).getTime() / 1000, new Date(2027, 0, 1).getTime() / 1000]);
    assert.deepEqual([dayOf(endOf('2027-02-28')), dayOf(endOf('2028-02-29')), endOf(''), endOf('soon')], ['2027-02-28', '2028-02-29', null, null]);
});

test('an account that has ended is read, is told from one that is off, and gets no link', async (t) => {
    const ended = { ...GRACE, standing: 'ended', end: 5 };
    const { change, seen } = await page(t, { [READ[0]]: json(told(ended)), [`POST ${at(GRACE.id, '/link')}`]: problem('forbidden', 403) }, { place: GRACES });
    const one = row(seen, GRACE.id);
    assert.deepEqual([one.person, ...['ended', 'disabled', 'active'].map((status) => narrowed([one], { ...PLAIN, status: [status] }).length)], [ended, 1, 0, 0]);
    await change({ does: 'link' });
    assert.equal(seen.shown.at(-1), 'over grace');
    await change({ does: 'enable' });
    assert.equal(seen.shown.at(-1), 'enabled-over grace');
    assert.deepEqual([isOver(ended), isOver({ ...ended, standing: 'disabled' }), isOver(GRACE)], [true, true, false]);
    assert.deepEqual([hasJoined(ended), hasJoined({ ...ended, passkey: false, pair: false }), hasJoined(ALAN)], [true, false, false]);
});

const held = (person) => ({ ...person, held: true });

test('an account that a restore holds is found as held and by no other word, and gets no link before it is open', async (t) => {
    const { change, seen } = await page(t, { [READ[0]]: [json(told(held(GRACE))), json(told(held(GRACE))), json(told(GRACE))], [`POST ${at(GRACE.id, '/link')}`]: problem('forbidden', 403) }, { place: GRACES });
    const { rows } = seen.last;
    assert.deepEqual(row(seen, GRACE.id).person, held(GRACE));
    assert.deepEqual(['held', 'active'].map((status) => names(narrowed(rows, { ...PLAIN, status: [status] }))), ['grace', 'ada emmy']);
    assert.deepEqual([...offered(rows, PLAIN, 'status').keys()], ['held', 'active', 'pending', 'disabled']);
    assert.equal(names(sorted(rows, { sort: 'status', down: false })), 'grace ada emmy alan mary');
    await change({ does: 'link' });
    assert.equal(seen.shown.at(-1), 'held grace');
    await change({ does: 'open' });
    assert.deepEqual([seen.shown.at(-1), row(seen, GRACE.id).person], ['opened grace', GRACE]);
    assert.ok(!offered(seen.last.rows, PLAIN, 'status').has('held'));
});

test('one whose last day is over is said to be open and still shut out', async (t) => {
    const over = { ...GRACE, standing: 'ended', end: 5 };
    const { change, seen } = await page(t, { [READ[0]]: [json(told(held(over))), json(told(over))] }, { place: GRACES });
    await change({ does: 'open' });
    assert.equal(seen.shown.at(-1), 'opened-over grace');
});

const OPEN = `POST ${U}/open`;
const LOCKED = json({ users: people.map((person, i) => listed(i === 0 ? person : held(person))) });
const heldOf = ({ last }) => names(last.rows.filter(({ person }) => person?.held));

test('opening everybody takes a second press, asks for page after page, and reads the list again', async (t) => {
    const { keep, openAll, seen, since } = await page(t, { [`GET ${U}`]: [LOCKED, json({ users })], [OPEN]: json({ opened: 60, failed: 0, next: 1 }), [`${OPEN}?page=1`]: json({ opened: 4, failed: 0, next: 2 }), [`${OPEN}?page=2`]: json({ opened: 0, failed: 0 }) });
    assert.equal(heldOf(seen), 'grace alan mary emmy');
    await openAll();
    keep();
    await openAll();
    assert.deepEqual([since(), seen.last.all], [{ sent: [], shown: ['sure-all', 'ready', 'sure-all'] }, true]);
    await openAll();
    assert.deepEqual(since().sent, [`${OPEN} {}`, `${OPEN}?page=1 {}`, `${OPEN}?page=2 {}`, `GET ${U}`]);
    assert.deepEqual([since().shown.slice(3), heldOf(seen), seen.last.all, seen.last.left], [['opening 0', 'opening 60', 'opening 64', 'all-opened 64'], '', false, false]);
});

test('who could not be opened is counted, and another opening asks for every page again', async (t) => {
    const { openAll, seen, since } = await page(t, { [`GET ${U}`]: LOCKED, [OPEN]: [json({ opened: 60, failed: 2, next: 1 }), json({ opened: 2, failed: 0, next: 1 })], [`${OPEN}?page=1`]: json({ opened: 0, failed: 0 }) });
    await openAll();
    await openAll();
    assert.deepEqual([seen.shown.at(-1), seen.last.left], ['partly-opened 60 2 rest', true]);
    await openAll();
    await openAll();
    assert.deepEqual([seen.shown.at(-1), seen.last.left, since().sent.filter((one) => one === `${OPEN} {}`).length], ['all-opened 2', false, 2]);
});

test('an opening that is cut short says how far it came, and goes on from there', async (t) => {
    for (const [cut, want, end] of [
        [problem('limited', 429, { 'Retry-After': '60' }), 'stopped 60 1 rest 60', 'partly-opened 64 1 rest'],
        [silent, 'stopped 60 1 unclear rest', 'partly-opened 64 1 unclear rest'],
        [json({ opened: '4' }), 'stopped 60 1 unclear rest', 'partly-opened 64 1 unclear rest'],
    ]) {
        const { openAll, seen, since } = await page(t, { [`GET ${U}`]: LOCKED, [OPEN]: json({ opened: 60, failed: 1, next: 1 }), [`${OPEN}?page=1`]: [cut, json({ opened: 4, failed: 0 })] });
        await openAll();
        await openAll();
        assert.deepEqual([seen.shown.at(-1), seen.last.left], [want, true]);
        await openAll();
        await openAll();
        assert.deepEqual([seen.shown.at(-1), since().sent.filter((one) => one.startsWith(OPEN))], [end, [`${OPEN} {}`, `${OPEN}?page=1 {}`, `${OPEN}?page=1 {}`]]);
        t.mock.restoreAll();
    }
});

test('an opening that is refused at once opened nobody, and one whose session ends says how many it opened', async (t) => {
    const { openAll, seen } = await page(t, { [`GET ${U}`]: LOCKED, [OPEN]: problem('limited', 429, { 'Retry-After': '60' }) });
    await openAll();
    await openAll();
    assert.deepEqual([seen.shown.at(-1), seen.last.left], ['limited 60', false]);
    t.mock.restoreAll();
    const other = await page(t, { [`GET ${U}`]: LOCKED, [OPEN]: json({ opened: 60, failed: 0, next: 1 }), [`${OPEN}?page=1`]: ENDED });
    await other.openAll();
    await other.openAll();
    assert.deepEqual([other.seen.shown.at(-1), other.seen.last.rows], ['signed-out 60 rest', []]);
});

test('a person of a page that is not loaded is read again after an opening of everybody, in sight or not', async (t) => {
    const lists = [json({ users: [users[0]], next: 1 })];
    const alone = (person) => [json(told(held(person))), json(told(person))];
    const { open, openAll, seen, since } = await page(t, { [`GET ${U}`]: lists, [READ[0]]: alone(GRACE), [`GET ${at(ALAN.id)}`]: alone(ALAN), [OPEN]: json({ opened: 0, failed: 0, next: 1 }), [`${OPEN}?page=1`]: json({ opened: 2, failed: 0 }) }, { place: GRACES });
    await open({ at: 'person', id: ALAN.id });
    assert.equal(heldOf(seen), 'grace alan');
    await openAll();
    await openAll();
    assert.deepEqual([heldOf(seen), seen.shown.at(-1), seen.last.place.id], ['', 'all-opened 2', ALAN.id]);
    assert.equal(since().sent.filter((one) => one === READ[0]).length, 1);
});

test('one whom somebody else turned off meanwhile is not said to be open', async (t) => {
    const off = { ...GRACE, standing: 'disabled' };
    const { change, seen } = await page(t, { [READ[0]]: [json(told(held(GRACE))), json(told(off))] }, { place: GRACES });
    await change({ does: 'open' });
    assert.deepEqual([seen.shown.at(-1), row(seen, GRACE.id).person], ['off grace', off]);
});

test('an opening that wants a fresh sign-in on its way goes on with the same page after it', async (t) => {
    const { openAll, prove, since } = await page(t, { [`GET ${U}`]: [LOCKED, json({ users })], [OPEN]: json({ opened: 60, failed: 0, next: 1 }), [`${OPEN}?page=1`]: [STALE, json({ opened: 4, failed: 0 })] });
    await openAll();
    const pressed = openAll();
    await settled();
    assert.equal(since().shown.at(-1), 'prove');
    await prove();
    await pressed;
    assert.deepEqual([since().sent, since().shown.at(-1)], [[`${OPEN} {}`, `${OPEN}?page=1 {}`, ...PROOF, `${OPEN}?page=1 {}`, `GET ${U}`], 'all-opened 64']);
});

test('a list that cannot be read again after an opening is said to be old', async (t) => {
    const { openAll, seen } = await page(t, { [`GET ${U}`]: [LOCKED, silent], [OPEN]: json({ opened: 4, failed: 0 }) });
    await openAll();
    await openAll();
    assert.equal(seen.shown.at(-1), 'all-opened 4 yes');
    assert.equal(openedOf({ opened: 1 }), null);
});

const PAST = `GET ${at(GRACE.id, '/audit')}`;
const entry = (at, event = 'logged-in', rest = {}) => ({ at, event, actor: GRACE.id, ...rest });
const seenOf = ({ last }) => (typeof last.past === 'string' ? last.past : last.past.map((one) => one.at));

test('the history is read when it opens, and goes on below what is there', async (t) => {
    const acted = entry(8, 'acted', { action: 'invited', target: 'x' });
    const { part, past, seen, since } = await page(t, { [PAST]: json({ entries: [entry(9), acted, { at: 7, event: 'witnessed', application: 'notes-cli' }], next: 7 }), [`${PAST}?before=7`]: [silent, json({ entries: [entry(3)] })] }, { place: GRACES });
    await part('history');
    assert.deepEqual(seen.last.past.slice(1), [{ at: 8, event: 'acted', actor: GRACE.id, client: '', asked: { action: 'invited', target: 'x' } }, { at: 7, event: 'witnessed', actor: null, client: 'notes-cli', asked: null }]);
    await past();
    assert.deepEqual([seen.shown.at(-1), seenOf(seen), seen.last.older], ['unread', [9, 8, 7], 7]);
    await past();
    assert.deepEqual([seenOf(seen), seen.last.older, since().sent], [[9, 8, 7, 3], null, [PAST, `${PAST}?before=7`, `${PAST}?before=7`]]);
});

test('a history that could not be read is read again, and one that comes after its person was left is not shown', async (t) => {
    const [held, release] = later(json({ entries: [entry(1)] }));
    const { part, past, open, seen } = await page(t, { [PAST]: [silent, json({ entries: [entry(2)] }), held], [`GET ${at(ALAN.id, '/audit')}`]: json({ entries: [entry(5)] }) }, { place: GRACES });
    await part('history');
    assert.equal(seenOf(seen), 'unread');
    await past();
    assert.deepEqual(seenOf(seen), [2]);
    await part('access');
    const late = part('history');
    await open({ at: 'person', id: ALAN.id });
    await part('history');
    release();
    await late;
    assert.deepEqual(seenOf(seen), [5]);
});

test('a history left while the sign-in is confirmed ends the reading', async (t) => {
    const { part, open, prove, seen } = await page(t, { [PAST]: [STALE, json({ entries: [entry(1)] })] }, { place: GRACES });
    const opened = part('history');
    await settled();
    assert.equal(seen.shown.at(-1), 'prove');
    await open(LIST);
    await prove();
    await opened;
    assert.deepEqual([seen.shown.at(-1), seen.last.place], ['ready', LIST]);
});

test('what changes nothing does not read the history again', async (t) => {
    const { part, more, no, seen, since } = await page(t, { [`GET ${U}`]: json({ users, next: 1 }), [`GET ${U}?page=1`]: [problem('limited', 429, { 'Retry-After': '60' }), STALE], [PAST]: json({ entries: [entry(1)] }) }, { place: GRACES });
    await part('history');
    await more();
    const pressed = more();
    await settled();
    no();
    await pressed;
    assert.deepEqual([since().sent, seen.shown.at(-1), seenOf(seen)], [[PAST, `GET ${U}?page=1`, `GET ${U}?page=1`], 'unproven', [1]]);
});

test('earlier entries stay when more people come and one of them could not be read', async (t) => {
    const { part, past, more, rest, seen } = await page(t, { [`GET ${U}`]: json({ users: [users[0], users[1]], next: 1 }), [`GET ${U}?page=1`]: json({ users: [unread(ALAN)] }), [PAST]: json({ entries: [entry(2)], next: 2 }), [`${PAST}?before=2`]: json({ entries: [entry(1)] }) }, { place: GRACES });
    await part('history');
    await past();
    for (const press of [more, rest]) {
        await press();
        assert.deepEqual([seen.shown.at(-1), seenOf(seen)], ['partly 1', [2, 1]]);
    }
});

test('a change that ends while the history shows is in it', async (t) => {
    const [held, release] = later(gone);
    const { change, part, seen } = await page(t, { [`PUT ${at(GRACE.id, '/groups')}`]: held, [PAST]: [json({ entries: [entry(1)] }), json({ entries: [entry(2, 'groups-changed'), entry(1)] })] }, { place: GRACES });
    const pressed = change({ does: 'groups', from: GRACE.groups, groups: [] });
    await part('history');
    assert.deepEqual(seenOf(seen), [1]);
    release();
    await pressed;
    assert.deepEqual([seenOf(seen), seen.shown.at(-1)], [[2, 1], 'grouped grace']);
});

test('a link the page shows is one that the page of a link takes', () => {
    assert.equal(linkOf({ link: LINK }), LINK);
    assert.equal(taken(`https://id.example${LINK}`), LINK.slice('/link#'.length));
});

test('a deletion takes a second press, and the person leaves the list', async (t) => {
    const { change, keep, seen, since } = await page(t, {}, { place: GRACES });
    await change({ does: 'delete' });
    keep();
    await change({ does: 'delete' });
    assert.deepEqual([since(), seen.last.sure], [{ sent: [], shown: ['sure', 'ready', 'sure'] }, true]);
    await change({ does: 'delete' });
    assert.deepEqual([since().sent, seen.shown.at(-1), row(seen, GRACE.id), seen.last.place, seen.hashes], [[`DELETE ${at(GRACE.id)}`], 'deleted grace', undefined, LIST, ['#people']]);
});

const refusals = [
    ['taken', problem('taken', 409), 'taken grace email', false],
    ['last-admin', problem('last-admin', 409), 'last-admin grace', false],
    ['malformed', problem('malformed', 400), 'malformed grace email', false],
    ['busy', problem('busy', 503, { 'Retry-After': '1' }), 'busy grace 1', false],
    ['a limit', problem('limited', 429, { 'Retry-After': '60' }), 'limited grace 60', false],
    ['missing', problem('missing', 404), 'missing grace email', true],
    ['another fault', problem('server', 500), 'failed grace email', true],
    ['nothing', silent, 'unsure grace email', true],
];
for (const [what, answer, want, again] of refusals) {
    test(`a change answered with ${what} is shown as ${want.split(' ')[0]}, not as done, and ${again ? 'the person is read again' : 'nothing is read'}`, async (t) => {
        const { change, since } = await page(t, { [`PUT ${at(GRACE.id, '/email')}`]: answer }, { place: GRACES });
        await change({ does: 'email', email: 'new@id.example' });
        const { sent, shown } = since();
        assert.deepEqual([sent.slice(1), shown.at(-1)], [again ? READ : [], want]);
    });
}

test('a change that stands while its mail is lost is shown as done, and the person is read again', async (t) => {
    const now = { ...GRACE, email: 'new@id.example' };
    const { change, seen, since } = await page(t, { [`PUT ${at(GRACE.id, '/email')}`]: json({ unmailed: true }), [READ[0]]: [json(told(GRACE)), json(told(now))] }, { place: GRACES });
    await change({ does: 'email', email: now.email });
    assert.deepEqual([since().sent.slice(1), seen.shown.at(-1), row(seen, GRACE.id).person], [READ, 'unmailed grace', now]);
});

test('a deletion that stands while the clearing is lost takes the person from the list', async (t) => {
    const { change, seen } = await page(t, { [`DELETE ${at(GRACE.id)}`]: problem('unavailable', 503) }, { place: GRACES });
    await change({ does: 'delete' });
    await change({ does: 'delete' });
    assert.deepEqual([seen.shown.at(-1), row(seen, GRACE.id), seen.last.place], ['unpurged grace', undefined, LIST]);
});

test('groups that somebody else changed meanwhile are read again, and the choice waits for another press', async (t) => {
    const PUT = `PUT ${at(GRACE.id, '/groups')}`;
    const now = { ...GRACE, groups: ['guests'] };
    const { change, seen, since } = await page(t, { [PUT]: problem('changed', 409), [READ[0]]: [json(told(GRACE)), json(told(now)), silent] }, { place: GRACES });
    const chosen = { does: 'groups', from: GRACE.groups, groups: ['finance', 'household'] };
    await change(chosen);
    assert.deepEqual(since(), { sent: [`${PUT} {"from":["household"],"groups":["finance","household"]}`, ...READ], shown: ['working', 'changed grace guests finance household'] });
    assert.deepEqual(row(seen, GRACE.id).person, now);
    await change(chosen);
    assert.equal(seen.shown.at(-1), 'unread');
});

test('an address that somebody else changed meanwhile is read again and not confirmed', async (t) => {
    const now = { ...GRACE, email: 'new@id.example' };
    const { change, seen, since } = await page(t, { [`POST ${at(GRACE.id, '/vouch')}`]: problem('changed', 409), [READ[0]]: [json(told(GRACE)), json(told(now))] }, { place: GRACES });
    await change({ does: 'vouch', email: GRACE.email });
    assert.deepEqual([since().sent.slice(1), seen.shown.at(-1), row(seen, GRACE.id).person], [READ, 'readdressed grace', now]);
});

test('a choice of groups that is refused goes back to the person in sight, on any part, and to nobody else', async (t) => {
    for (const [leave, back] of [[({ part }) => part('history'), true], [({ open }) => open({ at: 'person', id: ALAN.id }), false]]) {
        const [held, release] = later(problem('changed', 409));
        const presses = await page(t, { [`PUT ${at(GRACE.id, '/groups')}`]: held }, { place: GRACES });
        const pressed = presses.change({ does: 'groups', from: [], groups: ['finance'] });
        await leave(presses);
        const { seen } = presses;
        const from = seen.shown.length;
        release();
        await pressed;
        assert.equal(seen.shown.slice(from).find((one) => one.startsWith('changed'))?.includes('finance'), back);
        t.mock.restoreAll();
    }
});

test('a refusal that comes after the person was left names them and marks no field', async (t) => {
    const [held, release] = later(problem('taken', 409));
    const { change, open, seen } = await page(t, { [`PUT ${at(GRACE.id, '/email')}`]: held }, { place: GRACES });
    const pressed = change({ does: 'email', email: 'new@id.example' });
    await open({ at: 'person', id: ALAN.id });
    release();
    await pressed;
    assert.deepEqual([seen.shown.at(-1).split(' ')[0], seen.last.fields], ['taken', { username: 'grace', seconds: '', at: '', about: 'grace' }]);
});

test('a change without an answer, whose person cannot be read either, is not called known', async (t) => {
    const { change, seen } = await page(t, { [`POST ${at(GRACE.id, '/disable')}`]: silent, [READ[0]]: [json(told(GRACE)), silent] }, { place: GRACES });
    await change({ does: 'disable' });
    assert.deepEqual([seen.shown.at(-1), row(seen, GRACE.id).read], ['unreachable grace', 'unread']);
});

test('an address that is none, the one there is, and a name of blanks are not sent', async (t) => {
    const { change, since } = await page(t, {}, { place: GRACES });
    await change({ does: 'email', email: 'grace' });
    await change({ does: 'email', email: GRACE.email });
    await change({ does: 'name', name: ' ' });
    assert.deepEqual(since(), { sent: [], shown: ['check email', 'unchanged', 'check name'] });
});

test('an administrator who is one no more sees nothing', async (t) => {
    const forbidden = problem('forbidden', 403);
    const { change, seen } = await page(t, { [`POST ${at(GRACE.id, '/disable')}`]: forbidden, [READ[0]]: [json(told(GRACE)), forbidden] }, { place: GRACES });
    await change({ does: 'disable' });
    assert.deepEqual([seen.shown.at(-1), seen.last.listed, seen.last.rows], ['forbidden', false, []]);
    assert.equal(seen.last.me.admin, false);
});

test('a change of the own account that ends the session is said as done', async (t) => {
    const mine = { place: { at: 'person', id: ADA.id } };
    const { change, seen } = await page(t, { [`GET ${at(ADA.id)}`]: [json(told(ADA)), ENDED] }, mine);
    await change({ does: 'end' });
    assert.deepEqual([seen.shown.at(-1), seen.last.rows], ['left', []]);
    const other = await page(t, { [`GET ${at(GRACE.id)}`]: [json(told(GRACE)), ENDED] }, { place: GRACES });
    await other.change({ does: 'end' });
    assert.equal(other.seen.shown.at(-1), 'signed-out');
});

test('a link is the page\'s until the part or the person changes', async (t) => {
    const { change, part, open, seen, forget } = await page(t, { [`POST ${at(GRACE.id, '/link')}`]: json({ link: LINK }) }, { place: GRACES });
    part('sign-in');
    for (const leave of [() => part('access'), () => open(LIST), forget]) {
        await open(GRACES);
        part('sign-in');
        await change({ does: 'link' });
        assert.deepEqual([seen.shown.at(-1), seen.last.link], ['linked grace', `https://id.example${LINK}`]);
        await leave();
        assert.equal(seen.last.link, null);
    }
    assert.ok(!seen.hashes.join().includes('link'));
});

test('a link that comes after its place was left is not shown, and one for nobody is none', async (t) => {
    const { change, open, seen } = await page(t, { [`POST ${at(GRACE.id, '/link')}`]: json({ link: LINK }) }, { place: GRACES });
    const made = change({ does: 'link' });
    await open({ at: 'person', id: ALAN.id });
    await made;
    assert.deepEqual([seen.shown.at(-1), seen.last.link], ['lost grace', null]);
    const off = await page(t, { [`POST ${at(GRACE.id, '/link')}`]: problem('forbidden', 403), [READ[0]]: [json(told(GRACE)), json(told({ ...GRACE, standing: 'disabled' }))] }, { place: GRACES });
    await off.change({ does: 'link' });
    assert.equal(off.seen.shown.at(-1), 'off grace');
});

test('a link whose answer is lost may have ended the one before, and the page says to make a new one', async (t) => {
    const LOST = `POST ${at(GRACE.id, '/link')}`;
    for (const answers of [{ [LOST]: silent }, { [LOST]: silent, [READ[0]]: [json(told(GRACE)), silent] }, { [LOST]: () => new Response(null, { status: 500 }) }, { [LOST]: json({}) }]) {
        const { change, seen } = await page(t, answers, { place: GRACES });
        await change({ does: 'link' });
        assert.deepEqual([seen.shown.at(-1), seen.last.link], ['link-lost grace', null]);
        t.mock.restoreAll();
    }
});

test('what is typed stays while the host gives the same values', () => {
    assert.deepEqual(anew(GRACE, { ...GRACE, groups: [...GRACE.groups] }), { person: false, groups: false, email: false, end: false });
    assert.deepEqual(anew(ADA, { ...ADA, groups: ADA.groups.toReversed(), email: 'new@id.example' }), { person: false, groups: false, email: true, end: false });
    assert.deepEqual(anew(ADA, { ...ADA, groups: ['guests'] }), { person: false, groups: true, email: false, end: false });
    for (const before of [null, ADA]) assert.deepEqual(anew(before, GRACE), { person: true, groups: true, email: true, end: true });
});

test('a last day or an address of which nobody knows whether it was saved is marked, for the person in sight alone', async (t) => {
    const [held, release] = later(silent);
    const { change, open, part, seen } = await page(t, { [`PUT ${at(GRACE.id, '/end')}`]: [silent, held], [`PUT ${at(GRACE.id, '/groups')}`]: silent, [READ[0]]: [json(told(GRACE)), silent, json(told(GRACE))] }, { place: GRACES });
    await change({ does: 'until', end: 99999999999 });
    assert.equal(seen.shown.at(-1), 'unreachable grace until');
    await change({ does: 'groups', from: GRACE.groups, groups: [] });
    assert.equal(seen.shown.at(-1), 'unsure grace');
    const pressed = change({ does: 'until', end: 99999999999 });
    await part('sign-in');
    await open({ at: 'person', id: ALAN.id });
    release();
    await pressed;
    assert.deepEqual([seen.shown.at(-1).split(' ')[0], seen.last.fields.doubt], ['unsure', undefined]);
});

const NEW = { username: ' kurt', email: 'kurt@ID.example', name: 'Kurt', vouched: true, admin: false, groups: ['guests'] };
const INVITE = `POST ${U} {"username":"kurt","email":"kurt@id.example","name":"Kurt","role":"member","groups":["guests"],"delivery":`;
const KURT = { [`GET ${at('id-kurt')}`]: json(told({ ...ALAN, id: 'id-kurt', username: 'kurt' })) };
const INVITING = { place: { at: 'invite', id: '' } };

test('an invitation by mail leads to the person, and one to copy shows its link', async (t) => {
    const mail = await page(t, { ...KURT, [`POST ${U}`]: json({ id: 'id-kurt' }) }, INVITING);
    await mail.invite(NEW, 'mail');
    assert.deepEqual([mail.since().sent, mail.seen.shown.at(-1), mail.seen.last.link, mail.seen.hashes], [[`${INVITE}"mail","vouched":true}`, `GET ${at('id-kurt')}`], 'mailed kurt', null, ['#person=id-kurt']]);
    const copy = await page(t, { ...KURT, [`POST ${U}`]: json({ id: 'id-kurt', link: LINK }) }, INVITING);
    await copy.invite({ ...NEW, vouched: false, admin: true }, 'copy');
    assert.deepEqual([copy.since().sent[0], copy.seen.shown.at(-1), copy.seen.last.link], [`${INVITE}"copy","vouched":false}`.replace('"member"', '"admin"'), 'invited kurt', `https://id.example${LINK}`]);
    assert.equal(row(copy.seen, 'id-kurt').read, 'done');
});

test('a link for an invitation that was left is not shown, and is told from one for a person', async (t) => {
    const { invite, open, seen } = await page(t, { ...KURT, [`POST ${U}`]: json({ id: 'id-kurt', link: LINK }) }, INVITING);
    const pressed = invite(NEW, 'copy');
    await open(LIST);
    await pressed;
    assert.deepEqual([seen.shown.at(-1), seen.last.link], ['invite-lost kurt', null]);
});

test('an invitation the host would refuse is marked, and one it refuses says why', async (t) => {
    const { invite, since } = await page(t, {}, INVITING);
    await invite({ ...NEW, username: 'Kurt', email: 'kurt', groups: ['Guests'] }, 'mail');
    assert.deepEqual(since(), { sent: [], shown: ['check in-username in-email in-group'] });
    for (const [answer, want] of [[problem('taken', 409), 'invite-taken in-username in-email'], [problem('full', 409), 'capped'], [problem('malformed', 400), 'malformed kurt']]) {
        const { invite, seen } = await page(t, { [`POST ${U}`]: answer }, INVITING);
        await invite(NEW, 'mail');
        assert.deepEqual([seen.shown.at(-1), seen.last.rows.length], [want, people.length]);
    }
});

test('an invitation without an answer reads the list again', async (t) => {
    const { invite, seen } = await page(t, { ...KURT, [`POST ${U}`]: silent, [`GET ${U}`]: [json({ users }), json({ users: [...users, listed({ ...ALAN, id: 'id-kurt', username: 'kurt' })] })] }, INVITING);
    await invite(NEW, 'copy');
    assert.deepEqual([seen.shown.at(-1), row(seen, 'id-kurt').read, seen.last.link], ['invite-unsure kurt', 'done', null]);
});

test('an invitation whose mail is lost leads to the person when the list has them, and is unsure when not', async (t) => {
    const lists = [json({ users }), json({ users: [...users, listed({ ...ALAN, id: 'id-kurt', username: 'kurt' })] })];
    const cut = { [`GET ${at('id-kurt')}`]: problem('missing', 404) };
    for (const [answers, delivery, want, place] of [
        [{ ...KURT, [`GET ${U}`]: [...lists] }, 'mail', 'invite-unmailed kurt', { at: 'person', id: 'id-kurt' }],
        [{ ...cut, [`GET ${U}`]: [...lists] }, 'mail', 'invite-unsure kurt', INVITING.place],
        [{}, 'mail', 'invite-unsure kurt', INVITING.place],
        [{}, 'copy', 'invite-unsure kurt', INVITING.place],
    ]) {
        const { invite, seen } = await page(t, { ...answers, [`POST ${U}`]: problem('unavailable', 503) }, INVITING);
        await invite(NEW, delivery);
        assert.deepEqual([seen.shown.at(-1), seen.last.place], [want, place]);
    }
});

const DISABLE = `POST ${at(GRACE.id, '/disable')}`;
const PROOF = ['POST /api/v1/login/passkey/start {}', 'POST /api/v1/step-up/passkey {"made":"assertion"}'];

test('a change that wants a fresh sign-in is sent once more after the passkey', async (t) => {
    const { change, prove, seen, since } = await page(t, { [DISABLE]: [STALE, gone] }, { place: GRACES });
    const pressed = change({ does: 'disable' });
    await settled();
    assert.deepEqual([since(), seen.last.proving], [{ sent: [`${DISABLE} {}`], shown: ['working', 'prove'] }, true]);
    await prove();
    await pressed;
    assert.deepEqual([since().sent.slice(1), seen.shown.slice(-2), seen.last.proving], [[...PROOF, `${DISABLE} {}`, ...READ], ['working', 'disabled grace'], false]);
    assert.deepEqual([...new Set(seen.named)], [ADA.id]);
});

test('one sign-in is asked for all that wait, and the password and code are one too', async (t) => {
    const stale = Object.fromEntries(READ.map((one, i) => [one, [STALE, json([told(GRACE), { sessions: LIVE }][i])]]));
    const pair = 'POST /api/v1/step-up/pair {"identifier":"ada","password":" twelve chars","code":"123456"}';
    const { loading, prove, seen } = await page(t, { ...stale, 'POST /api/v1/step-up/pair': json({}) }, { place: GRACES, held: true });
    await settled();
    await prove({ password: ' twelve chars', code: '12345' });
    await prove({ password: ' twelve chars', code: '123 456' });
    await loading;
    assert.deepEqual([seen.shown.filter((one) => one === 'prove').length, seen.shown.includes('check own-code'), seen.sent.filter((one) => one.startsWith('POST'))], [1, true, [pair]]);
    assert.deepEqual([seen.shown.at(-1), row(seen, GRACE.id).person, seen.last.live], ['ready', GRACE, LIVE]);
});

test('going back from the sign-in changes nothing', async (t) => {
    const { change, prove, no, seen, since } = await page(t, { [DISABLE]: STALE, 'POST /api/v1/step-up/passkey': problem('rejected', 400) }, { place: GRACES });
    const pressed = change({ does: 'disable' });
    await settled();
    await prove();
    assert.deepEqual([seen.shown.at(-1), seen.last.proving], ['rejected', true]);
    no();
    await pressed;
    assert.deepEqual([since().sent.filter((one) => one.startsWith(DISABLE)).length, seen.shown.at(-1), row(seen, GRACE.id).person], [1, 'unproven grace', GRACE]);
});

test('a session that ends during the confirmation is said', async (t) => {
    const { change, prove, seen } = await page(t, { [DISABLE]: STALE, 'POST /api/v1/step-up/passkey': problem('anonymous', 403) }, { place: GRACES });
    const pressed = change({ does: 'disable' });
    await settled();
    await prove();
    await pressed;
    assert.deepEqual([seen.shown.at(-1), seen.last.listed], ['signed-out', false]);
});

test('a person who was left before the sign-in was confirmed leaves nothing as if being read', async (t) => {
    const { open, prove, seen } = await page(t, { [READ[0]]: [STALE, json(told(GRACE))] });
    const opened = open(GRACES);
    await settled();
    await open(LIST);
    await prove();
    await opened;
    assert.deepEqual([seen.shown.slice(-2), seen.last.proving], [['reading', 'ready'], false]);
});

test('an answer that is not the host\'s is no person and no page', () => {
    assert.deepEqual(personOf(told(GRACE)), GRACE);
    for (const wrong of [{ standing: undefined }, { standing: 'gone' }, { groups: [1] }, { email_proof: true }, { id: '../account' }, { codes_left: '8' }]) assert.equal(personOf({ ...told(GRACE), ...wrong }), null);
    assert.deepEqual(pageOf({ users: [listed(GRACE), unread(ALAN)], next: 2 }), { users: [{ id: GRACE.id, username: 'grace', person: { ...GRACE, ways: null }, read: 'done' }, { id: ALAN.id, username: 'alan', person: null, read: 'unread' }], next: 2 });
    for (const wrong of [{}, { users: [{ id: 'a/b', username: 'b', fault: 'unread' }] }, { users: [{ id: 'a', username: 'b' }] }, { users: [], next: '2' }]) assert.equal(pageOf(wrong), null);
});

test('an address names a place, and the link to the content names none', () => {
    for (const place of [LIST, GRACES, INVITING.place]) assert.deepEqual(placeOf(`https://id.example/admin${hashOf(place)}`), place);
    assert.deepEqual(placeOf('https://id.example/admin'), LIST);
    for (const hash of ['#main', '#person=', '#person=../a']) assert.equal(placeOf(`https://id.example/admin${hash}`), null);
});

const ROWS = [...people.map((person) => ({ id: person.id, username: person.username, person, read: 'done' })), { id: 'id-kurt', username: 'kurt', person: null, read: 'missing' }];
const names = (rows) => rows.map(({ username }) => username).join(' ');
const chosen = (choice) => ({ ...PLAIN, ...choice });

test('words of one kind widen the list, and each kind and what is typed narrow it', () => {
    const found = (choice) => names(narrowed(ROWS, chosen(choice)));
    assert.deepEqual([found({ find: ' HOPPER' }), found({ find: 'guests' }), found({ status: ['pending'] }), found({ role: ['admin'] })], ['grace', 'alan mary', 'alan', 'ada']);
    assert.deepEqual([found({ status: ['pending', 'disabled'] }), found({ group: ['guests', 'finance'], status: ['active'] }), found({ group: ['-'] }), found({ status: ['disabled'], find: 'grace' })], ['alan mary', 'ada', 'emmy', '']);
    assert.deepEqual([found({ care: ['cut'] }), [PLAIN, chosen({ find: ' ' }), chosen({ care: ['cut'] }), chosen({ by: 'role', down: true })].map(isNarrow)], ['kurt', [false, false, true, false]]);
    assert.deepEqual(knownOf(ROWS), ['finance', 'guests', 'household']);
});

test('who needs a look is found by what the list holds', () => {
    const now = Math.floor(Date.now() / 1000);
    const of = (care, person) => narrowed([{ ...ROWS[1], person: { ...GRACE, ...person } }], chosen({ care: [care] })).length;
    assert.deepEqual([now + 86400, now + 60 * 86400, now - 1, null].map((end) => of('soon', { end })), [1, 0, 0, 0]);
    assert.equal(of('soon', { end: now + 86400, standing: 'disabled' }), 0);
    assert.deepEqual([of('codes', { codes: false }), of('codes', {}), of('codes', { ...ALAN, codes: false })], [1, 0, 0]);
});

test('a word is offered with how many it finds, and not when nobody or everybody has it', () => {
    const counts = (rows, choice, kind) => [...offered(rows, chosen(choice), kind)];
    assert.deepEqual(counts(ROWS, {}, 'status'), [['active', 3], ['pending', 1], ['disabled', 1]]);
    assert.deepEqual(counts(ROWS, { status: ['active'], group: ['guests'] }, 'status'), [['active', 0], ['pending', 1], ['disabled', 1]]);
    assert.deepEqual(counts(ROWS, { status: ['active'] }, 'group'), [['finance', 1], ['guests', 0], ['household', 2], ['-', 1]]);
    assert.deepEqual([counts(ROWS.slice(0, 2), {}, 'status'), counts(ROWS.slice(0, 2), {}, 'group')], [[], [['finance', 1]]]);
    assert.deepEqual([counts(ROWS, { group: ['old'] }, 'group').at(-2), counts([{ ...ROWS[0], person: null, read: 'waiting' }, ROWS[1]], {}, 'status')], [['old', 0], []]);
});

test('somebody in two groups is under both, or under those that are chosen', () => {
    const under = (choice) => sectionsOf(narrowed(ROWS, chosen(choice)), chosen(choice)).map(([word, rows]) => `${word}: ${names(rows)}`);
    assert.deepEqual(under({ by: 'group' }), ['finance: ada', 'guests: alan mary', 'household: ada grace', '-: emmy', '!: kurt']);
    assert.deepEqual(under({ by: 'group', group: ['household'] }), ['household: ada grace']);
    assert.deepEqual(under({ by: 'status' }), ['active: ada grace emmy', 'pending: alan', 'disabled: mary', '!: kurt']);
    assert.deepEqual([under({ by: 'role', role: ['admin'] }), under({}), under({ by: 'group', find: 'nobody' })], [['admin: ada'], [': ada grace alan mary emmy kurt'], []]);
});

test('people under several headings are counted once each, and who is not read is told from who has no account', () => {
    const rows = [...ROWS, { ...ROWS[0], id: 'id-three', person: { ...ADA, groups: ['finance', 'guests', 'household'] } }, { id: 'id-lise', username: 'lise', person: null, read: 'unread' }];
    const under = (choice) => sectionsOf(rows, chosen(choice));
    assert.deepEqual([under({ by: 'group' }), under({ by: 'group', group: ['guests'] }), under({ by: 'status' }), under({})].map(twiceIn), [2, 0, 0, 0]);
    assert.deepEqual(under({ by: 'role' }).slice(-2).map(([word, of]) => `${word}: ${names(of)}`), ['!: kurt', ': lise']);
});

test('the list is sorted by a column either way, and by name within it', () => {
    const order = (sort, down) => names(sorted(ROWS, { sort, down }));
    assert.deepEqual([order('name', false), order('name', true)], ['ada alan emmy grace kurt mary', 'mary kurt grace emmy alan ada']);
    assert.deepEqual([order('status', false), order('status', true)], ['ada emmy grace alan mary kurt', 'kurt mary alan ada emmy grace']);
    assert.equal(order('groups', false), 'ada alan mary grace emmy kurt');
});

test('what is chosen is in the address beside the place, and what an address says wrong is left out', () => {
    const choice = { find: 'a&b +c,ü', status: ['active', 'ended'], role: ['admin'], care: ['soon'], group: ['guests', '-'], by: 'group', sort: 'status', down: true };
    for (const place of [LIST, GRACES, INVITING.place]) {
        const address = `https://id.example/admin${addressOf(place, choice)}`;
        assert.deepEqual([placeOf(address), choiceOf(address)], [place, choice]);
        assert.equal(addressOf(place, PLAIN), hashOf(place));
    }
    const read = (hash) => choiceOf(`https://id.example/admin${hash}`);
    assert.deepEqual(['', '#people', '#people&status=gone,&group=No,__proto__&by=name&sort=-x&care=&find=%zz'].map(read), [PLAIN, PLAIN, chosen({ find: '%zz' })]);
    assert.deepEqual(read('#person=x&status=pending,pending'), chosen({ status: ['pending'] }));
});

test('the page has a text for each state that says something', () => {
    const html = ['pages/admin.html', 'parts/proof.html'].map((file) => readFileSync(join(import.meta.dirname, '..', file), 'utf8')).join('');
    const said = [...html.matchAll(/<template id="say-([a-z-]+)">/g)].map((m) => m[1]);
    assert.deepEqual(said.sort(), Object.keys(fixtures).filter((state) => !['ready', 'prove', 'sure', 'sure-all'].includes(state)).sort());
});
