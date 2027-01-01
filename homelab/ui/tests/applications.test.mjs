import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { known } from '../fixtures/applications.ts';
import { people, rows } from '../fixtures/groups.ts';
import { accessOf, entering, moved, lostOrWon, through } from '../script/access.ts';
import { send } from '../script/api.ts';
import { beginsAnew, differences, FIELDS, follow, isTyped, losing, manyFollow, settingsOf, waits } from '../script/applied.ts';
import { connecting } from '../script/connect.ts';
import { csv, dated } from '../script/csv.ts';
import { differing, merged, taken } from '../script/differs.ts';
import { anew, begun, draftOf, entryOf, faults, freeId, hashOf, LIST, listOf, NEW, placeOf, stepsOf } from '../script/entry.ts';
import { options } from '../script/group.ts';
import { carried, looked, lookIn } from '../script/look.ts';
import { running } from '../script/many.ts';
import { TOLD } from '../script/told.ts';
import { time } from '../script/when.ts';
import { answered, host, idOf } from './applications-host.mjs';

const A = '/api/v1/admin/applications';
const GRAFANA = rows.find(({ application }) => application?.client_id === 'grafana');
const [PUT, SECRET] = [`PUT ${A}/${GRAFANA.id}`, `POST ${A}/${GRAFANA.id}/secret`];
const HERE = `#application=${GRAFANA.id}`;
const problem = (kind, status, more = {}) => ({ status, body: { type: `https://ident.rs/problem/${kind}`, ...more } });
const LOST = () => { throw new TypeError('no network'); };
const SPENT = problem('full', 409, { reason: 'log', detail: 'A text.' });
const UNSURE = problem('unavailable', 503, { reason: 'unsure', detail: 'Look.' });

const page = async (t, hash = HERE, own = host(), headers = {}) => {
    const seen = { headers, sent: [], went: [], hash, hashes: [], files: [], copied: [], last: null, twist: () => undefined };
    t.mock.method(globalThis, 'fetch', async (path, { method, body }) => {
        seen.sent.push([method, path, body].filter(Boolean).join(' '));
        await new Promise(setImmediate);
        const { status, body: text } = (await seen.twist(method, path, body && JSON.parse(body))) ?? (path.startsWith('/api/v1/step-up') || path.startsWith('/api/v1/login') ? { status: 200, body: {} } : own.answer(method, path, body && JSON.parse(body)));
        return new Response(text === undefined ? null : JSON.stringify(text), { status, headers: seen.headers });
    });
    const presses = connecting({
        request: send, asserted: async () => ({ made: 'assertion' }), draw: (shown) => (seen.last = shown), go: (to) => seen.went.push(to),
        at: (to) => (seen.hashes.push(to), (seen.hash = to)), copy: async (text) => (seen.denied ? Promise.reject(new Error('no')) : seen.copied.push(text)), save: (name, text) => seen.files.push([name, text]),
    });
    presses.open(`https://id.example/applications${hash}`);
    await presses.load();
    seen.sent.length = 0;
    return { own, seen, ...presses, go: (to) => presses.open(`https://id.example/applications${to}`), writes: () => seen.sent.filter((one) => !one.startsWith('GET')), says: () => seen.last.said?.text, bodies: (of) => seen.sent.filter((one) => one.startsWith(`${of} {`)).map((one) => JSON.parse(one.slice(of.length + 1))) };
};
const settled = () => new Promise((done) => setTimeout(done, 20));
const by = (client_id) => `#application=${rows.find(({ application }) => application?.client_id === client_id).id}`;
/** Somebody else saves it. */
const meanwhile = (own, more, client_id = 'grafana') => {
    const { id, application } = own.row(client_id);
    return own.answer('PUT', `${A}/${id}`, { version: own.state.version, application: { ...application, passkey_only: application.passkey_only ?? false, ...more } });
};

test('who has no session goes to the sign-in, and who is no administrator asks for no list', async (t) => {
    const own = host();
    const { answer } = own;
    own.answer = (method, path, body) => (path.endsWith('/account') ? problem('anonymous', 403) : answer(method, path, body));
    const out = await page(t, '', own);
    assert.deepEqual([out.seen.last.is, out.seen.went], ['signed-out', ['/login']]);
    own.answer = (method, path, body) => (path.endsWith('/account') ? { status: 200, body: { ...answer(method, path).body, role: 'member' } } : assert.fail(path));
    const other = await page(t, '', own);
    assert.deepEqual([other.seen.last.is, other.seen.last.rows], ['forbidden', []]);
});

test('the list is read as the host writes it, one that does not read among it', async (t) => {
    const { seen } = await page(t);
    assert.deepEqual(seen.last.rows, rows);
    assert.deepEqual([seen.last.draft, isTyped(seen.last), seen.last.people.length], [draftOf(GRAFANA.application), false, people.length]);
    const own = host();
    const { answer } = own;
    own.answer = (method, path, body) => (path === A ? problem('server', 500, { reason: 'unreadable', detail: 'x' }) : answer(method, path, body));
    const damaged = await page(t, '', own);
    assert.equal(damaged.seen.last.is, 'unread');
    assert.match(damaged.says(), /^The list of the added applications is damaged/);
});

test('the stand-in answers as the real host does', () => {
    const own = host({ version: null, rows: [], issuer: 'https://example.org', device_grant: false });
    own.state.rows = structuredClone(answered[0].body.applications);
    for (const { ask, on, application, status, body } of answered) {
        const [method, client_id, more = ''] = ask.split(' ');
        const version = on ?? own.state.version ?? undefined;
        const got = own.answer(method, `${A}${client_id ? `/${idOf(client_id)}` : ''}${more}${method === 'DELETE' ? `?version=${version ?? 0}` : ''}`, { version, application });
        const same = (one) => one && JSON.parse(JSON.stringify(one).replace(/"version":\d+/, '"version":1').replace(/secret-\d+/, 'made'));
        const sorted = (one) => one?.applications ? { ...one, applications: one.applications.toSorted((a, b) => (a.id < b.id ? -1 : 1)) } : one;
        assert.deepEqual([got.status, sorted(same(got.body))], [status, sorted(body)], `${ask} ${JSON.stringify(application)}`);
    }
    assert.deepEqual(listOf(answered[0].body).rows.map(({ declared, enters, application }) => [declared, enters, application.passkey_only]), [[true, 'groups', false]]);
    assert.deepEqual(answered.filter(({ ask, body }) => ask === 'GET' && body.version).map(({ body }) => listOf(body).rows.find(({ declared }) => !declared)?.application.passkey_only), [true, false, undefined]);
});

test('a sign-in older than five minutes is confirmed, and what waited goes on once', async (t) => {
    const { type, save, prove, seen, writes, says } = await page(t);
    const steps = [problem('step-up', 403)];
    seen.twist = (method) => (method === 'PUT' ? steps.shift() : undefined);
    type({ name: 'Graphs' });
    const saving = save();
    await settled();
    assert.equal(seen.last.proof, '');
    await prove();
    await saving;
    assert.deepEqual(writes().map((one) => one.split(' ').slice(0, 2).join(' ')), [PUT, 'POST /api/v1/login/passkey/start', 'POST /api/v1/step-up/passkey', PUT]);
    assert.equal(says(), 'Graphs is saved.');
});

test('a known application needs its address and its groups alone', async (t) => {
    const { pick, type, save, forget, seen, bodies, says } = await page(t, '#new');
    pick('immich');
    assert.equal(isTyped(seen.last), false);
    type({ address: 'photos.example/' });
    type({ groups: ['household'] });
    await save();
    const [sent] = bodies(`POST ${A}`);
    assert.deepEqual([sent.version, sent.application.client_id, sent.application.client_name, sent.application.groups, sent.application.role_claim, sent.application.passkey_only], [4, 'immich', 'Immich', ['household'], undefined, false]);
    assert.deepEqual(sent.application.redirect_uris, ['https://photos.example/auth/login', 'https://photos.example/user-settings', 'https://photos.example/api/oauth/mobile-redirect']);
    assert.deepEqual([says(), seen.last.place, seen.hash], ['Immich is added.', { at: 'application', id: idOf('immich') }, `#application=${idOf('immich')}`]);
    const { made } = seen.last;
    assert.deepEqual([made.secret, made.address, made.ready.application.client_id], ['secret-1', 'https://photos.example', 'immich']);
    assert.ok(![...seen.sent, ...seen.hashes, says()].some((one) => one.includes('secret-1')));
    forget();
    assert.deepEqual([seen.last.made.secret, seen.last.made.ready.application.client_id], ['', 'immich'], 'what to enter stays, without the secret');
});

test('what the ready settings fill in follows the address until it is changed by hand', async (t) => {
    const { pick, type, seen } = await page(t, '#new');
    pick('grafana');
    assert.equal(seen.last.draft.client_id, 'grafana-2', 'the first has its id');
    type({ address: 'https://a.example' });
    assert.equal(seen.last.draft.redirects, 'https://a.example/login/generic_oauth');
    type({ redirects: 'https://own.example/cb' });
    type({ address: 'https://b.example' });
    assert.equal(seen.last.draft.redirects, 'https://own.example/cb');
});

test('another application gets its id from its name, until that is changed by hand', async (t) => {
    const { pick, type, seen } = await page(t, '#new');
    pick('');
    type({ name: 'Über Notes!' });
    assert.equal(seen.last.draft.client_id, 'uber-notes');
    type({ client_id: 'mine' });
    type({ name: 'Other' });
    assert.equal(seen.last.draft.client_id, 'mine');
    assert.deepEqual([freeId('Nextcloud', rows), freeId('!', rows)], ['nextcloud-2', 'application']);
});

test('the first application of a deployment names no version, and one without a secret holds nobody up', async (t) => {
    const { pick, type, save, go, seen, bodies, says } = await page(t, '#new', host({ version: null, rows: [] }));
    pick('');
    type({ name: 'Phone app', redirects: 'https://app.example/cb', secret: false, pkce_optional: true });
    await save();
    const [sent] = bodies(`POST ${A}`);
    assert.deepEqual([Object.keys(sent), sent.application.token_endpoint_auth_method, sent.application.pkce_optional], [['application'], 'none', false]);
    assert.deepEqual([says(), seen.last.made.secret], ['Phone app is added.', '']);
    go('#applications');
    assert.deepEqual([seen.last.asks, seen.last.place, seen.last.made], [null, LIST, null]);
});

test('leaving asks while a secret stands there, and also while something is not saved', async (t) => {
    const { ask, act, go, close, type, naming, forget, seen } = await page(t);
    ask('renew');
    await act();
    go('#applications');
    assert.deepEqual([seen.last.asks, seen.last.made.secret, seen.hash], ['leave', 'secret-1', HERE]);
    close();
    assert.deepEqual([seen.last.asks, seen.last.made.secret], [null, 'secret-1']);
    go('#applications');
    await act();
    assert.deepEqual([seen.last.place, seen.last.made, seen.hash], [LIST, null, '#applications']);
    go(HERE);
    type({ name: 'Graphs' });
    go('#new');
    assert.equal(seen.last.asks, 'leave');
    await act();
    assert.deepEqual([seen.last.place, seen.last.draft.name], [NEW, '']);
    go(HERE);
    naming('brass');
    go('#applications');
    assert.equal(seen.last.asks, 'leave', 'the name of a new group is typed too');
    close();
    naming('');
    ask('renew');
    await act();
    forget();
    assert.equal(seen.last.made.secret, '');
});

test('a secret outlives a list that cannot be read and a session that ends', async (t) => {
    for (const [after, want] of [[LOST, /^It is done, but/], [() => problem('anonymous', 403), /^You are signed out\. What you typed/]]) {
        const { ask, act, seen, says } = await page(t);
        seen.twist = (method, path) => (method === 'GET' && path === A ? after() : undefined);
        ask('renew');
        await act();
        assert.match(says(), want);
        assert.deepEqual([seen.last.is, seen.last.made.secret, seen.last.working], ['ready', 'secret-1', false]);
    }
});

test('a page that is read again keeps a secret and what is typed, and says what it cannot read', async (t) => {
    const shut = (method, path) => (method === 'GET' && path === A ? LOST() : undefined);
    const secret = await page(t);
    secret.seen.twist = shut;
    secret.ask('renew');
    await secret.act();
    await secret.load();
    assert.deepEqual([secret.says(), secret.seen.last.said.again, secret.seen.last.made.secret], ['This could not be read.', true, 'secret-1']);
    secret.seen.twist = () => undefined;
    await secret.load();
    assert.deepEqual([secret.seen.last.said, secret.seen.last.made.secret, secret.seen.last.version, secret.seen.last.working], [null, 'secret-1', 6, false]);

    for (const arrived of [false, true]) {
        const { own, type, naming, save, load, seen, says } = await page(t);
        seen.twist = (method, path, body) => (method === 'PUT' ? (arrived && own.answer(method, path, body), LOST()) : shut(method, path));
        type({ name: 'Graphs' });
        await save();
        assert.match(says(), /may or may not be done/);
        naming('brass');
        seen.twist = () => undefined;
        await load();
        assert.deepEqual([seen.last.draft.name, seen.last.from.name, seen.last.adding, seen.last.theirs], ['Graphs', arrived ? 'Graphs' : 'Grafana', 'brass', null]);
    }

    const { own, type, load, says, seen } = await page(t);
    type({ name: 'Graphs' });
    meanwhile(own, { client_name: 'Dashboards' });
    await load();
    assert.deepEqual([seen.last.draft.name, seen.last.theirs.name], ['Graphs', 'Dashboards']);
    own.answer('DELETE', `${A}/${GRAFANA.id}?version=${own.state.version}`);
    await load();
    assert.match(says(), /^Somebody removed this application meanwhile/);
    assert.equal(seen.last.draft.name, 'Graphs');
});

test('a new secret or a removal that somebody else overtook is said not to be done, also beside what is typed', async (t) => {
    for (const [what, want] of [['renew', /so no new one is made/], ['remove', /so it is not done/]]) {
        const { own, type, ask, act, seen, writes, says } = await page(t);
        type({ name: 'Graphs' });
        meanwhile(own, { client_name: 'Dashboards' });
        ask(what);
        await act();
        assert.match(says(), want);
        assert.deepEqual([writes().length, seen.last.theirs.name, seen.last.draft.name, seen.last.working], [1, 'Dashboards', 'Graphs', false]);
    }
});

test('a new secret is made after a question, and never again by itself', async (t) => {
    const { own, ask, act, seen, writes, says } = await page(t);
    ask('renew');
    assert.deepEqual([writes(), seen.last.asks], [[], 'renew']);
    meanwhile(own, {}, 'mealie');
    await act();
    assert.deepEqual(writes(), [`${SECRET} {"version":4}`]);
    assert.match(says(), /so no new one is made/);
    assert.equal(seen.last.made, null);
});

test('a secret that was made and not seen is told', async (t) => {
    for (const answer of [LOST, () => UNSURE, () => ({ status: 200, body: {} })]) {
        const { ask, act, seen, says } = await page(t);
        seen.twist = (method) => (method === 'POST' ? answer() : undefined);
        ask('renew');
        await act();
        assert.match(says(), /the secret of this application was not shown/);
    }
    const wall = { name: 'Wall', redirects: 'https://wall.example/cb', groups: ['household'] };
    const added = await page(t, '#new');
    added.pick('');
    added.type(wall);
    added.seen.twist = (method, path, body) => (method === 'POST' ? (added.own.answer(method, path, body), UNSURE) : undefined);
    await added.save();
    assert.match(added.says(), /was not shown/);
    assert.equal(added.seen.last.place.id, idOf('wall'));
    const lost = await page(t, '#new');
    lost.pick('');
    lost.type(wall);
    lost.seen.twist = (method) => (method === 'POST' ? LOST() : undefined);
    await lost.save();
    assert.match(lost.says(), /If the application is not in the list, add it again/);
    assert.deepEqual([lost.seen.last.draft.name, isTyped(lost.seen.last)], ['Wall', true]);
});

test('a change keeps what the page does not show, and one of another application does not stop it', async (t) => {
    const own = host();
    Object.assign(own.row('grafana').application, { service: 'x'.repeat(22), resources: [{ resource: 'https://api.example', scope: 'read' }] });
    const { type, save, bodies, says } = await page(t, HERE, own);
    const { application } = structuredClone(own.row('grafana'));
    type({ groups: ['guests'] });
    meanwhile(own, {}, 'mealie');
    await save();
    assert.deepEqual(bodies(PUT), [4, 6].map((version) => ({ version, application: { ...application, groups: ['guests'] } })));
    assert.equal(says(), 'Grafana is saved.');
});

test('passkey only is always said, so that it is never lost', async (t) => {
    const { type, save, seen, bodies } = await page(t);
    assert.equal(seen.last.draft.passkey_only, true);
    type({ name: 'Graphs' });
    await save();
    type({ passkey_only: false });
    await save();
    assert.deepEqual(bodies(PUT).map(({ application }) => application.passkey_only), [true, false]);
});

test('the one who changed it is named, as far as the history tells', async (t) => {
    const { own, load, type, keep, save, seen } = await page(t);
    const on = { kind: 'application', id: GRAFANA.id };
    const act = { act: 'application-changed', on };
    own.log({ ...act, who: { kind: 'administrator', id: 'id-alan', username: 'alan' } });
    await load();
    type({ name: 'Graphs' });
    for (const [log, want] of [
        [[], null],
        [[act], 'Grace Hopper'],
        // none of these has saved this application: another one, oneself, a refusal, and what nobody knows
        [[{ ...act, on: { ...on, id: 'x'.repeat(43) }, who: { kind: 'administrator', id: 'id-mary', username: 'mary' } }, { ...act, who: { kind: 'administrator', id: 'id-ada', username: 'ada' } }, { ...act, who: { kind: 'administrator', id: 'id-mary', username: 'mary' }, end: { at: 1, how: 'refused', why: 'changed' } }, { ...act, who: { kind: 'administrator', id: 'id-mary', username: 'mary' }, end: undefined }], 'Grace Hopper'],
    ]) {
        meanwhile(own, { refresh: true });
        log.forEach(own.log);
        await load();
        assert.deepEqual([seen.last.draft.name, seen.last.theirs?.refresh, seen.last.by?.name ?? null], ['Graphs', true, want]);
    }
    // the log is looked through on and on, where one answer comes to no entry of this one
    meanwhile(own, { refresh: true });
    own.log(act);
    for (let n = 0; n < 2_050; n++) own.log({ act: 'exported', who: { kind: 'administrator', id: 'id-mary', username: 'mary' }, on: { kind: 'deployment' } });
    await load();
    assert.equal(seen.last.by?.name, 'Grace Hopper');
    // the log does not say which of two it was
    const gone = { ...act, who: { kind: 'administrator', id: 'id-gone', username: 'gone' } };
    own.log(gone);
    await load();
    assert.equal(seen.last.by, null);
    keep();
    await save();
    assert.deepEqual([seen.last.theirs, seen.last.by], [null, null]);
    type({ name: 'Charts' });
    meanwhile(own, { refresh: false });
    own.log(gone);
    await load();
    assert.equal(seen.last.by?.name, 'gone');
});

test('a change by somebody else stands beside what is typed, and nothing is sent until one is chosen', async (t) => {
    const { own, type, save, keep, seen, writes, bodies, says } = await page(t);
    type({ name: 'Graphs', groups: ['finance'] });
    meanwhile(own, { groups: ['guests'], refresh: true });
    await save();
    assert.deepEqual([seen.last.met, seen.last.draft.name, seen.last.said], [1, 'Graphs', null]);
    assert.deepEqual(differences(seen.last, seen.last.theirs).map(({ name, by }) => [name, by]), [['Name', 'mine'], ['Who can enter', 'both'], ['It stays signed in by itself', 'theirs']]);
    await save();
    assert.deepEqual([writes().length, seen.last.met], [1, 2], 'a second press sends nothing');
    keep();
    assert.deepEqual([seen.last.draft.refresh, seen.last.draft.groups, seen.last.theirs], [true, ['finance'], null]);
    assert.match(taken(null, seen.last.over.took).join(), /^It stays signed in by itself is taken over from another administrator, since you had not changed it: Yes\.$/);
    await save();
    const { application } = bodies(PUT).at(-1);
    assert.deepEqual([application.client_name, application.groups, application.refresh], ['Graphs', ['finance'], true]);
    assert.deepEqual([says(), seen.last.over], ['Graphs is saved.', null]);
});

test('the version of somebody else can be loaded in place of the own, and a third one is met again', async (t) => {
    const { own, type, save, keep, discard, seen } = await page(t);
    type({ name: 'Graphs' });
    meanwhile(own, { client_name: 'Dashboards' });
    await save();
    keep();
    meanwhile(own, { client_name: 'Charts' });
    await save();
    assert.deepEqual([seen.last.theirs.name, seen.last.met], ['Charts', 2]);
    discard();
    assert.deepEqual([seen.last.draft.name, isTyped(seen.last), seen.last.theirs, seen.last.over], ['Charts', false, null, null]);
});

test('what somebody else has saved alike is no conflict, and what the page does not show is none', async (t) => {
    const { own, type, save, seen, bodies } = await page(t);
    type({ name: 'Graphs' });
    meanwhile(own, { client_name: 'Graphs' });
    await save();
    assert.deepEqual([seen.last.theirs, isTyped(seen.last)], [null, false]);
    type({ name: 'Charts' });
    meanwhile(own, { service: 'y'.repeat(22) });
    await save();
    assert.equal(seen.last.theirs, null);
    await save();
    assert.equal(bodies(PUT).at(-1).application.service, 'y'.repeat(22));
});

test('undo puts back what is saved', async (t) => {
    const { type, naming, undo, seen } = await page(t);
    type({ name: '', groups: [] });
    naming('brass');
    undo();
    assert.deepEqual([seen.last.draft, seen.last.adding, isTyped(seen.last)], [draftOf(GRAFANA.application), '', false]);
});

test('undo beside a version of somebody else gives theirs, and the next save keeps it', async (t) => {
    const { own, seen, type, save, undo, bodies, says } = await page(t);
    type({ name: 'Graphs' });
    meanwhile(own, { groups: ['guests'] });
    await save();
    assert.notEqual(seen.last.theirs, null);
    undo();
    assert.deepEqual([seen.last.draft.groups, seen.last.theirs, isTyped(seen.last), says()], [['guests'], null, false, 'Their version is loaded. Yours is discarded.']);
    type({ name: 'Charts' });
    await save();
    const { client_name, groups } = bodies(PUT).at(-1).application;
    assert.deepEqual([client_name, groups], ['Charts', ['guests']]);
});

test('an application begins anew when it gains or loses its secret, and the page says so', async (t) => {
    const { type, seen } = await page(t);
    type({ name: 'Graphs', groups: ['guests'] });
    assert.equal(beginsAnew(seen.last), false);
    type({ secret: false });
    assert.equal(beginsAnew(seen.last), true);
    const open = { ...GRAFANA, application: { ...GRAFANA.application, token_endpoint_auth_method: 'none' } };
    assert.deepEqual([anew(open, draftOf(GRAFANA.application)), anew(open, draftOf(open.application)), anew(undefined, seen.last.draft)], [true, false, false]);
});

test('one that is not stored as this release has it is repaired by saving it as it is', async (t) => {
    const broken = () => {
        const own = host();
        own.row('grafana').fault = { reason: 'unreadable', detail: 'Give it again.' };
        return own;
    };
    const { save, seen, bodies, says } = await page(t, HERE, broken());
    assert.match(follow(seen.last), /^Save it again to repair it\./);
    await save();
    assert.deepEqual(bodies(PUT), [{ version: 4, application: entryOf(draftOf(GRAFANA.application)) }]);
    assert.equal(says(), 'Grafana is saved.');
    await save();
    assert.equal(says(), 'There is nothing to save.');
    const lost = await page(t, HERE, broken());
    lost.seen.twist = (method) => (method === 'PUT' ? LOST() : undefined);
    await lost.save();
    assert.match(lost.says(), /^There was no answer\. The page shows what is saved now/);
    const keyless = await page(t, by('notes'));
    await keyless.save();
    assert.equal(keyless.says(), 'There is nothing to save.');
});

test('before a key signs the page says from when, and a refusal keeps what is typed', async (t) => {
    const own = host({ version: null, rows: [], algorithms: [] });
    const { pick, type, save, seen, says } = await page(t, '#new', own);
    assert.equal(waits(seen.last), 'The signing keys are being prepared. Applications can be added within an hour and a half.');
    pick('');
    type({ name: 'Notes', redirects: 'https://notes.example/cb', groups: ['household'] });
    const { draft } = seen.last;
    seen.twist = (method) => (method === 'POST' ? problem('application', 422, { reason: 'keyless', detail: 'The signing keys are being prepared.' }) : undefined);
    own.state.signs_from = 1_790_000_001;
    await save();
    assert.equal(waits(seen.last), `The signing keys are being prepared. Applications can be added from ${time(1_790_000_040)}.`);
    assert.equal(says(), `Nothing is changed. ${waits(seen.last)}`);
    assert.deepEqual([seen.last.draft, seen.last.wrong, seen.last.place], [draft, {}, NEW]);
    Object.assign(own.state, { algorithms: ['ES256'], signs_from: undefined });
    seen.twist = () => undefined;
    await save();
    assert.deepEqual([says(), waits(seen.last)], ['Notes is added.', '']);
});

test('an application that somebody removed meanwhile is begun anew with what is typed', async (t) => {
    const { own, type, save, seen, says } = await page(t);
    type({ name: 'Graphs' });
    own.answer('DELETE', `${A}/${GRAFANA.id}?version=4`);
    await save();
    assert.match(says(), /^Somebody removed this application meanwhile/);
    assert.deepEqual([seen.last.place, seen.last.draft.name, seen.last.draft.ready, isTyped(seen.last)], [NEW, 'Graphs', '', true]);
});

test('a removal is done after a question, and one whose answer is lost is told by the list', async (t) => {
    for (const lost of [false, true]) {
        const { own, ask, act, seen, writes, says } = await page(t);
        seen.twist = (method, path) => (lost && method === 'DELETE' ? (own.answer(method, path), LOST()) : undefined);
        ask('remove');
        assert.deepEqual([writes(), seen.last.asks], [[], 'remove']);
        await act();
        assert.deepEqual([writes(), says(), seen.last.place, seen.hash], [[`DELETE ${A}/${GRAFANA.id}?version=4`], 'Grafana is removed.', LIST, '#applications']);
    }
    const last = await page(t);
    last.seen.twist = (method) => (method === 'DELETE' ? LOST() : undefined);
    last.ask('remove');
    await last.act();
    assert.match(last.says(), /^There was no answer\. The page shows what is saved now/);
    assert.equal(last.seen.last.place.id, GRAFANA.id);
});

test('one of the file of the deployment is neither changed nor removed', async (t) => {
    const { ask, act, type, save, writes, seen } = await page(t, by('wiki'));
    type({ name: 'Mine' });
    await save();
    for (const what of ['remove', 'renew']) {
        ask(what);
        await act();
    }
    assert.deepEqual([writes(), seen.last.asks], [[], null]);
    const facts = settingsOf(draftOf({ ...rows[0].application, preauthorized: true })).map(({ name }) => name);
    assert.deepEqual(facts, ['Name', 'Redirect addresses', 'Where it runs', 'Do not ask people first', 'Addresses after a sign-out', 'Signature']);
});

test('what the host refuses stands at its field, and what nobody changed is said to be so', async (t) => {
    const { type, save, seen, says } = await page(t);
    await save();
    assert.equal(says(), 'There is nothing to save.');
    seen.twist = (method) => (method === 'PUT' ? problem('application', 422, { member: 'backchannel_logout_uri', reason: 'value', detail: 'Give one address.' }) : undefined);
    type({ logout: 'https://10.0.0.1/out' });
    await save();
    assert.deepEqual([says(), seen.last.wrong], ['Nothing is changed. Give one address.', { logout: 'Give one address.' }]);
    type({ logout: 'https://graphs.example/out' });
    assert.deepEqual(seen.last.wrong, {});
    seen.twist = (method) => (method === 'PUT' ? problem('unavailable', 503) : undefined);
    await save();
    assert.match(says(), /^The server is busy, and nothing is changed/);
});

test('each field the host would refuse is marked, and nothing is sent', async (t) => {
    const { pick, save, seen, writes, says } = await page(t, '#new');
    pick('');
    await save();
    assert.deepEqual([writes(), Object.keys(seen.last.wrong), says()], [[], ['name', 'redirects', 'client-id'], 'Look at the marked fields.']);
    const right = { ...draftOf(GRAFANA.application), roles: [{ group: '', value: '' }] };
    const of = (more) => faults({ ...right, ...more });
    assert.deepEqual(of({}), []);
    const nine = Array.from({ length: 9 }, (_, i) => `https://a.example/${i}`).join('\n');
    assert.deepEqual(of({ redirects: nine, after: nine }), ['redirects', 'after']);
    assert.deepEqual(of({ redirects: 'http://a.example', client_id: 'a b', logout: 'a', name: 'x'.repeat(65), groups: ['Guests'] }), ['name', 'redirects', 'group', 'client-id', 'logout']);
    assert.deepEqual(of({ claim: '', roles: [{ group: 'a', value: '' }, { group: 'a', value: 'x' }] }), ['claim', 'role-0-value', 'role-1-group']);
    const lone = { roles: [{ group: 'finance', value: 'Admin' }, { group: '', value: 'Viewer' }] };
    assert.deepEqual([of(lone), faults({ ...right, ...lone }, known[0].values)], [['role-1-group'], []], 'a role without a group is left out only when the page filled it in');
    const fresh = begun(known[0], rows, []);
    assert.deepEqual([faults(fresh, known[0].values), faults({ ...fresh, address: 'https://a.example/?b', redirects: 'https://a.example' }, known[0].values)], [['address', 'redirects'], ['address']]);
});

test('a new group is made by saving, also where its name was typed and not added', async (t) => {
    const { naming, add, save, type, seen, bodies, writes } = await page(t);
    naming('Brass Band');
    await save();
    assert.deepEqual([writes(), Object.keys(seen.last.wrong)], [[], ['new-group']], 'a name that is none stops the save');
    naming('brass');
    assert.deepEqual(seen.last.wrong, {});
    add();
    assert.deepEqual([seen.last.adding, seen.last.draft.groups], ['', ['finance', 'household', 'brass']]);
    naming(' strings ');
    type({ passkey_only: false });
    await save();
    assert.deepEqual(bodies(PUT)[0].application.groups, ['brass', 'finance', 'household', 'strings']);
    assert.ok(seen.last.groups.some(({ name, defined }) => name === 'brass' && defined), 'and then it is there to pick');
});

test('a group that is new says who holds its name already, and they are counted', async (t) => {
    const { type, seen } = await page(t);
    type({ groups: ['finance', 'household', 'prompt-admin'] });
    const [one] = options(seen.last, seen.last.draft.groups, seen.last.from.groups).filter(({ id }) => id === 'prompt-admin');
    assert.match(one.small, /^New\. It is made when you save\. 1 account holds this name already/);
    assert.match(follow(seen.last), /^1 person more can enter\.$/);
    assert.deepEqual(options(seen.last, ['lost'], ['lost']).find(({ id }) => id === 'lost'), { id: 'lost', small: 'No such group, opens nothing', missing: true });
});

test('the steps are one for each sentence, with the two addresses and the settings set apart', () => {
    const [one, two, ...more] = stepsOf('Set A_URL={address}/, and "a b" for (user_oidc). Enter X={"n":"Sign in","u":"{issuer}"} there. Done, e.g. so.', 'https://a.example', 'https://id.example');
    assert.deepEqual(one, [{ text: 'Set ', code: false }, { text: 'A_URL=https://a.example/', code: true }, { text: ', and "a b" for (', code: false }, { text: 'user_oidc', code: true }, { text: ').', code: false }]);
    assert.deepEqual(two[1], { text: 'X={"n":"Sign in","u":"https://id.example"}', code: true });
    assert.deepEqual(more, [[{ text: 'Done, e.g. so.', code: false }]]);
});

test('no text of the ready settings has a place that the page does not fill', () => {
    const ready = readFileSync(join(import.meta.dirname, '../../ident-host/src/ready.rs'), 'utf8');
    const steps = [...ready.matchAll(/^ +steps: (?:r#)?"(.*)"#?,$/gm)].map(([, text]) => text.replaceAll('\\"', '"'));
    assert.ok(steps.length > 10);
    for (const text of steps) {
        const words = stepsOf(text, 'https://a.example', 'https://id.example').map((step) => step.map(({ text }) => text).join('')).join(' ');
        assert.equal(words, text.replaceAll('{address}', 'https://a.example').replaceAll('{issuer}', 'https://id.example'));
        assert.doesNotMatch(words, /\{[a-z_]+\}/);
    }
});

test('an address names a place, with or without how the list is looked at, and the link to the content names none', () => {
    const at = (hash) => placeOf(`https://id.example/applications${hash}`);
    for (const place of [LIST, NEW, { at: 'application', id: GRAFANA.id }]) for (const more of ['', '&find=a&sort=-name']) assert.deepEqual(at(hashOf(place) + more), place);
    assert.deepEqual([at(''), at('#&find=a')], [LIST, LIST]);
    for (const hash of ['#main', '#application=', '#application=../a']) assert.equal(at(hash), null);
});

test('how a list is looked at stands in the address, and goes along to another place', () => {
    const heads = ['Name', 'Last seen'];
    const look = { find: 'a & b=ü', show: '', by: 'Last seen', down: true };
    const hash = looked('#groups', look, heads);
    assert.deepEqual([hash, lookIn(hash, heads)], ['#groups&find=a%20%26%20b%3D%C3%BC&sort=-last-seen', look]);
    assert.equal(looked(hash, { find: '', show: '', by: 'Name', down: false }, heads), '#groups', 'what is so by itself is not said');
    assert.deepEqual(lookIn('#groups&sort=-nothing', heads), { find: '', show: '', by: 'Name', down: false });
    assert.equal(carried('#groups&find=a', '#group=choir'), '#group=choir&find=a');
    assert.deepEqual([carried('#history&act=deleted', '#history&kind=keys'), carried('#history&act=deleted', '#history&')], ['#history&kind=keys', '#history']);
});

const person = (name, groups, more = {}) => ({ ...people[0], id: name, username: name.toLowerCase(), name, groups, ...more });
const app = (client_id, groups, more = {}) => ({ id: client_id, declared: false, enters: groups.length > 0 ? 'groups' : 'nobody', fault: '', application: { client_id, groups }, ...more });

test('who can enter is who is in one of the groups, and nobody where it is not said', () => {
    const wiki = app('wiki', ['a', 'b']);
    assert.deepEqual([through(['b', 'c', 'a'], wiki), through(['c'], wiki), through([], app('x', []))], [['a', 'b'], null, null]);
    assert.deepEqual([through(['a'], { ...wiki, fault: 'x' }), through(['a'], { ...wiki, application: null })], [null, null]);
    const all = [person('Ada', ['a', 'b']), person('Bob', ['b']), person('Cy', ['c'])];
    assert.deepEqual(entering(all, wiki).map(({ name }) => name), ['Ada', 'Bob']);
    const { lost, won } = moved(all, ['b'], ['a', 'c']);
    assert.deepEqual([lost.map(({ name }) => name), won.map(({ name }) => name), lostOrWon(2, 1), lostOrWon(0, 2), lostOrWon(0, 0)], [['Bob'], ['Cy'], '2 people can no longer enter. 1 person more can.', '2 people more can enter.', '']);
    assert.equal(losing({ people: all, partly: false }, wiki), '2 people cannot sign in to it any more.');
});

test('the file has a line for each person, application and group, and one for who can enter nothing', () => {
    const all = [person('Bob', []), person('Ada', ['a', 'b'], { standing: 'disabled' })];
    assert.deepEqual(accessOf(all, [app('wiki', ['a', 'b']), app('files', ['b']), app('shut', [])]).map((line) => [line[0], ...line.slice(3)]), [
        ['name', 'status', 'application', 'group'],
        ['Ada', 'Off', 'wiki', 'a'],
        ['Ada', 'Off', 'wiki', 'b'],
        ['Ada', 'Off', 'files', 'b'],
        ['Bob', 'Active', '', ''],
    ]);
});

test('no cell of the file is a formula, and a spreadsheet reads each as it is', () => {
    assert.equal(csv([['a', 'say "b"'], ['=1+1', 'c,d\ne']]), '\uFEFF"a","say ""b"""\r\n"\t=1+1","c,d\ne"\r\n');
    for (const first of ['=', '+', '-', '@', '\t', '\r', '\n', '＝', '＋', '－', '＠']) assert.ok(csv([[`${first}x`]]).startsWith(`\uFEFF"\t${first}`), JSON.stringify(first));
    assert.equal(dated('ident-access', new Date(2027, 0, 5, 23, 59)), 'ident-access-2027-01-05.csv');
});

test('the file holds what is so now and everybody, and none is made while somebody could not be read', async (t) => {
    const { own, sheet, seen, says, writes } = await page(t, '');
    own.beside.users[0].groups = ['guests'];
    await sheet();
    const [[name, text]] = seen.files;
    const lines = text.trimEnd().split('\r\n');
    assert.match(name, /^ident-access-\d{4}-\d\d-\d\d\.csv$/);
    assert.equal(says(), `${name} is made, with ${lines.length - 1} lines.`);
    assert.equal(new Set(lines.slice(1).map((line) => line.split(',')[1])).size, people.length);
    assert.ok(!lines.some((line) => line.startsWith('"Ada Lovelace"') && line.includes('"Grafana"')));
    assert.deepEqual(writes(), ['POST /api/v1/admin/export {}']);
    seen.twist = (method, path) => {
        if (!path.startsWith('/api/v1/admin/groups')) return undefined;
        const { status, body } = own.answer(method, path);
        return { status, body: { ...body, users: body.users.map((user, n) => (n === 0 ? { id: user.id, username: user.username, fault: 'unread' } : user)) } };
    };
    await sheet();
    assert.deepEqual([seen.files.length, writes().length], [1, 1]);
    assert.match(says(), /^Some people could not be read/);
});

test('there is no file without its entry in the history', async (t) => {
    const { sheet, seen, says } = await page(t, '');
    for (const [answer, want] of [[SPENT, TOLD.spent], [problem('server', 500), TOLD.failed], [LOST, TOLD.failed]]) {
        seen.twist = (method, path) => (path.endsWith('/export') ? (typeof answer === 'function' ? answer() : answer) : undefined);
        await sheet();
        assert.deepEqual([says(), seen.files, seen.last.working], [want, [], false]);
    }
});

test('a change that the history has no room for is not done, and the page says until when', async (t) => {
    const { own, type, save, seen, says } = await page(t);
    seen.twist = (method) => (method === 'PUT' ? SPENT : undefined);
    type({ name: 'Graphs' });
    await save();
    assert.deepEqual([says(), isTyped(seen.last)], [TOLD.spent, true]);
    const many = await gathered(t, own);
    many.seen.twist = seen.twist;
    await many.start();
    assert.deepEqual(many.became()['Grafana'], ['failed', TOLD.spent]);
});

test('what went wrong is said with the reference of that answer, once', async (t) => {
    const { type, save, seen, says } = await page(t);
    seen.headers = { 'Ident-Request': 'abcdefghijkl' };
    seen.twist = (method) => (method === 'PUT' ? problem('server', 500) : undefined);
    type({ name: 'Graphs' });
    await save();
    assert.equal(says(), `${TOLD.unsure} Reference: abcdefghijkl`);
    type({ name: '\t' });
    await save();
    assert.equal(says(), TOLD.check);
    const own = host();
    const { answer } = own;
    own.answer = (method, path, body) => (path === A ? problem('server', 500) : answer(method, path, body));
    const unread = await page(t, '', own, seen.headers);
    assert.deepEqual([unread.seen.last.is, unread.seen.last.reference], ['unread', 'abcdefghijkl']);
});

test('what is copied is said, and what the browser did not copy too', async (t) => {
    const { copy, seen, says } = await page(t);
    await copy('Client ID', 'grafana');
    assert.deepEqual([seen.copied, says()], [['grafana'], 'Client ID is copied.']);
    seen.denied = true;
    await copy('Client ID', 'grafana');
    assert.equal(says(), 'This browser did not copy it. Select it and copy it by hand.');
});

const gathered = async (t, own, more) => {
    const on = await page(t, '', own);
    on.choose(rows.map(({ id }) => id));
    on.gather();
    on.change({ groups: ['guests'], ...more });
    return { ...on, became: () => Object.fromEntries(on.seen.last.many.all.map(({ name, is, says }) => [name, [is, says]])) };
};

test('many applications are given a group one after the other, each on what it is by then', async (t) => {
    const { own, start, seen, became, writes } = await gathered(t);
    assert.match(manyFollow(seen.last, seen.last.many), /can enter more of them\.$/);
    const first = own.state.version;
    seen.twist = (method) => { if (method === 'PUT' && own.state.version === first) meanwhile(own, { groups: ['guests'] }, 'mealie'); };
    await start();
    const all = became();
    assert.deepEqual(all['Wiki'], ['left', 'It is from the file of the deployment, so it is changed there.']);
    assert.deepEqual([all['Nextcloud'], all['Grafana'], all['Mealie']], [['done', ''], ['done', ''], ['done', 'It was so already.']]);
    assert.deepEqual(all['An application that cannot be read'], ['left', 'It cannot be read.']);
    assert.deepEqual([own.row('grafana').application.groups, own.row('grafana').application.passkey_only], [['finance', 'guests', 'household'], true]);
    assert.ok(writes().every((one) => one.startsWith('PUT')));
    assert.deepEqual([seen.last.many.is, seen.last.working], ['over', false]);
});

test('of many, one that fails is told and can be tried again, and a lost answer is looked up', async (t) => {
    const { own, start, seen, became, writes } = await gathered(t, undefined, { how: 'remove', groups: ['household'] });
    const cloud = own.row('nextcloud').id;
    seen.twist = (method, path, body) => {
        if (method !== 'PUT') return undefined;
        if (path.endsWith(cloud)) return problem('application', 422, { member: 'groups', reason: 'value', detail: 'Not so.' });
        own.answer(method, path, body);
        return LOST();
    };
    await start();
    assert.deepEqual([became()['Nextcloud'], became()['Grafana'][0]], [['failed', 'Not so.'], 'done']);
    seen.twist = () => undefined;
    seen.sent.length = 0;
    await start();
    assert.deepEqual([became()['Nextcloud'], writes().length], [['done', 'Nobody can enter it now.'], 1]);
});

test('of many, a host that is busy is waited for, and a stop leaves the rest as it is', async (t) => {
    const { own, start, stop, seen, became } = await gathered(t);
    const steps = [problem('limited', 429)];
    seen.twist = (method) => {
        seen.headers = method === 'PUT' && steps.length > 0 ? { 'Retry-After': '1' } : {};
        return method === 'PUT' ? steps.shift() : undefined;
    };
    const begun = Date.now();
    const going = start();
    await settled();
    assert.equal(seen.last.many.waits, 1);
    await going;
    assert.ok(Date.now() - begun >= 1000);
    assert.equal(became()['Nextcloud'][0], 'done');

    const other = await gathered(t);
    other.seen.twist = (method) => (method === 'PUT' ? (other.stop(), undefined) : undefined);
    await other.start();
    assert.deepEqual([other.became()['Nextcloud'][0], other.became()['Grafana'], other.own.row('grafana').application.groups], ['done', ['not', 'Not done.'], ['finance', 'household']]);
    assert.ok(own !== other.own && typeof stop === 'function');
});

test('of many, what is done stays in sight when the session ends', async (t) => {
    const { start, seen, became } = await gathered(t);
    let puts = 0;
    seen.twist = (method) => { if (method === 'PUT') puts++; return puts > 1 ? problem('anonymous', 403) : undefined; };
    await start();
    assert.deepEqual([became()['Nextcloud'][0], became()['Grafana'], seen.last.many.is, seen.last.working], ['done', ['not', 'Not done.'], 'over', false]);
    const tried = [];
    const all = ['a', 'b', 'c'].map((id) => ({ id, name: id, is: 'waits', says: '' }));
    const end = await running().run(all, async (id) => (tried.push(id), id === 'b' ? 'over' : { is: 'done', says: '' }), () => {});
    assert.deepEqual([tried, end.map(({ is }) => is)], [['a', 'b'], ['done', 'not', 'not']]);
});

test('two versions are compared field by field, and only what the other alone changed is taken over', () => {
    const [from, mine, theirs] = [{ name: 'A', after: 'x', refresh: false }, { name: 'B', after: 'x', refresh: false }, { name: 'C', after: 'x\ny', refresh: false }].map((one) => ({ ...draftOf(GRAFANA.application), ...one }));
    const all = differing(FIELDS, from, mine, theirs);
    assert.deepEqual(all.map(({ name, by, theirs }) => [name, by, theirs]), [['Name', 'both', [{ text: 'C', only: true }]], ['Addresses after a sign-out', 'theirs', [{ text: 'x', only: false }, { text: 'y', only: true }]]]);
    const { name, after } = merged(FIELDS, from, mine, theirs);
    assert.deepEqual([name, after], ['B', 'x\ny']);
    for (const key of Object.keys(from).filter((key) => !['ready', 'address', 'client_id', 'rest'].includes(key))) assert.ok(FIELDS.some(({ keys }) => keys.includes(key)), `${key} is compared`);
});

test('no script of the page writes HTML or keeps anything', () => {
    for (const name of ['access', 'administering', 'applied', 'connect', 'csv', 'differs', 'entry', 'look', 'many']) assert.doesNotMatch(readFileSync(join(import.meta.dirname, '..', `script/${name}.ts`), 'utf8'), /innerHTML|outerHTML|insertAdjacentHTML|DOMParser|document\.write|localStorage|sessionStorage/);
});
