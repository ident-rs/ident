import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { me } from '../fixtures/admin.ts';
import { fixtures, known, rows } from '../fixtures/applications.ts';
import { send } from '../script/api.ts';
import { connecting } from '../script/connect.ts';
import { affected, anew, begun, draftOf, entryOf, faults, freeId, hashOf, LIST, NEW, placeOf, stepsOf } from '../script/entry.ts';

const A = '/api/v1/admin/applications';
const READY = 'GET /api/v1/admin/ready-applications';
const GRAFANA = rows.find(({ application }) => application?.client_id === 'grafana');
const HERE = { at: 'application', id: GRAFANA.id };
const [LIST_OF, POST, PUT, DELETE, SECRET] = [`GET ${A}`, `POST ${A}`, `PUT ${A}/${GRAFANA.id}`, `DELETE ${A}/${GRAFANA.id}?version=4`, `POST ${A}/${GRAFANA.id}/secret`];
const OWN = { id: me.id, name: me.name, username: me.username, role: 'admin', groups: [], passkeys: [{ id: 'k', label: 'Phone', added: 1 }], pair: true };
const KEY = 'the-secret-of-this-test';

const json = (body) => () => new Response(JSON.stringify(body));
const gone = () => new Response(null, { status: 204 });
const problem = (slug, status, more = {}) => () => new Response(JSON.stringify({ type: `https://ident.rs/problem/${slug}`, title: 'A title', status, ...more }), { status });
const silent = () => Promise.reject(new TypeError('no network'));
const CHANGED = problem('changed', 409);
const UNSURE = problem('unavailable', 503, { reason: 'unsure', detail: 'Look.' });
const listed = (version, all = rows) =>
    json({ ...(version !== null && { version }), applications: all.map(({ enters, application, fault, ...row }) => ({ ...row, ...(enters && { enters }), ...(application && { application }), ...(fault && { fault: { reason: 'unreadable', detail: fault } }) })), algorithms: ['ES256', 'RS256'], device_grant: true, issuer: 'https://id.example' });
const settings = json({ always: 'Try it.', applications: known.map(({ application, claim, values, kept, tried }) => ({ application, scope: 'openid', ...(claim && { role_claim: { name: claim, values, kept } }), steps: 'Enter {issuer}.', unknown: [], sources: [], read: '2026-12-28', tried })) });
const changedTo = (more) => rows.map((row) => (row === GRAFANA ? { ...row, application: { ...row.application, ...more } } : row));

const page = async (t, answers = {}, place = HERE) => {
    const host = { 'GET /api/v1/account': json(OWN), [LIST_OF]: listed(4), [READY]: settings, 'GET /api/v1/admin/users': json({ users: [] }), 'GET /api/v1/admin/untold': json({ untold: [] }), 'POST /api/v1/login/passkey/start': json({}), 'POST /api/v1/step-up/passkey': json({}), ...answers };
    const seen = { sent: [], shown: [], went: [], hashes: [], last: null };
    t.mock.method(globalThis, 'fetch', async (path, { method, body }) => {
        seen.sent.push([method, path, body].filter(Boolean).join(' '));
        const next = host[`${method} ${path}`] ?? gone;
        await new Promise(setImmediate);
        return (Array.isArray(next) ? (next.length > 1 ? next.shift() : next[0]) : next)();
    });
    const presses = connecting({
        request: send,
        asserted: async () => ({ made: 'assertion' }),
        show: (state, shown) => (seen.shown.push([state, ...Object.values(shown.fields).filter(Boolean)].join(' ')), (seen.last = shown)),
        draw: (shown) => (seen.last = shown),
        go: (to) => seen.went.push(to),
        at: (hash) => seen.hashes.push(hash),
    });
    presses.open(place);
    await presses.load();
    const [from, first] = [seen.sent.length, seen.shown.length];
    return { ...presses, seen, since: () => ({ sent: seen.sent.slice(from), shown: seen.shown.slice(first) }), type: (more) => presses.type({ ...seen.last.draft, ...more }) };
};
const settled = () => new Promise((done) => setTimeout(done, 20));
const twice = async (press) => (await press(), press());

test('who has no session goes to the sign-in, and who is no administrator asks for no list', async (t) => {
    const out = await page(t, { 'GET /api/v1/account': problem('anonymous', 403) });
    assert.deepEqual([out.seen.shown.at(-1), out.seen.went], ['signed-out', ['/login']]);
    const other = await page(t, { 'GET /api/v1/account': json({ ...OWN, role: 'member' }) });
    assert.deepEqual([other.seen.sent, other.seen.shown.at(-1)], [['GET /api/v1/account'], 'forbidden']);
});

test('the list is read as the host writes it, one that does not read among it', async (t) => {
    const { seen } = await page(t);
    assert.deepEqual(seen.last.rows, rows);
    assert.deepEqual([seen.last.draft, seen.last.typed], [draftOf(GRAFANA.application), false]);
    const damaged = await page(t, { [LIST_OF]: problem('server', 500, { reason: 'unreadable', detail: 'x' }) });
    assert.equal(damaged.seen.shown.at(-1), 'unreadable');
});

test('a sign-in older than five minutes is confirmed, and what waited goes on once', async (t) => {
    const { type, save, prove, seen, since } = await page(t, { [PUT]: [problem('step-up', 403), json({ id: GRAFANA.id, enters: 'groups' })] });
    type({ name: 'Graphs' });
    const saving = save();
    await settled();
    assert.deepEqual([seen.shown.at(-1), seen.last.proving], ['prove', true]);
    await prove();
    await saving;
    assert.deepEqual(since().sent.map((one) => one.split(' ').slice(0, 2).join(' ')), [PUT, 'POST /api/v1/login/passkey/start', 'POST /api/v1/step-up/passkey', PUT, LIST_OF]);
    assert.equal(seen.shown.at(-1), 'saved Graphs');
});

test('a known application needs its address and its groups alone', async (t) => {
    const id = 'i'.repeat(43);
    const { pick, type, save, kept, seen, since } = await page(t, { [POST]: json({ id, enters: 'groups', secret: KEY }) }, NEW);
    pick('immich');
    assert.equal(seen.last.typed, false);
    type({ address: 'photos.example/' });
    type({ groups: ['household'] });
    await save();
    const sent = JSON.parse(since().sent[0].slice(POST.length + 1));
    assert.deepEqual([sent.version, sent.application.client_id, sent.application.client_name, sent.application.groups, sent.application.role_claim], [4, 'immich', 'Immich', ['household'], undefined]);
    assert.deepEqual(sent.application.redirect_uris, ['https://photos.example/auth/login', 'https://photos.example/user-settings', 'https://photos.example/api/oauth/mobile-redirect']);
    assert.deepEqual([seen.shown.at(-1), seen.last.place, seen.hashes], ['added Immich', { at: 'application', id }, [hashOf({ at: 'application', id })]]);
    const { made } = seen.last;
    assert.deepEqual([made.secret, made.address, made.ready.application.client_id], [KEY, 'https://photos.example', 'immich']);
    assert.ok(![...seen.sent, ...seen.shown, ...seen.hashes].some((one) => one.includes(KEY)));
    kept();
    assert.equal(seen.last.made, null);
});

test('what the ready settings fill in follows the address until it is changed by hand', async (t) => {
    const { pick, type, seen } = await page(t, {}, NEW);
    pick('grafana');
    assert.equal(seen.last.draft.client_id, 'grafana-2', 'the first has its id');
    type({ address: 'https://a.example' });
    assert.equal(seen.last.draft.redirects, 'https://a.example/login/generic_oauth');
    type({ redirects: 'https://own.example/cb' });
    type({ address: 'https://b.example' });
    assert.equal(seen.last.draft.redirects, 'https://own.example/cb');
});

test('another application gets its id from its name, until that is changed by hand', async (t) => {
    const { pick, type, seen } = await page(t, {}, NEW);
    pick('');
    type({ name: 'Über Notes!' });
    assert.equal(seen.last.draft.client_id, 'uber-notes');
    type({ client_id: 'mine' });
    type({ name: 'Other' });
    assert.equal(seen.last.draft.client_id, 'mine');
    assert.deepEqual([freeId('Nextcloud', rows), freeId('!', rows)], ['nextcloud-2', 'application']);
});

test('the first application of a deployment names no version, and one without a secret holds nobody up', async (t) => {
    const { pick, type, save, open, seen, since } = await page(t, { [LIST_OF]: listed(null, []), [POST]: json({ id: 'p'.repeat(43), enters: 'nobody' }) }, NEW);
    pick('');
    type({ name: 'Phone app', redirects: 'https://app.example/cb', secret: false, pkce_optional: true });
    await save();
    const sent = JSON.parse(since().sent[0].slice(POST.length + 1));
    assert.deepEqual([Object.keys(sent), sent.application.token_endpoint_auth_method, sent.application.pkce_optional], [['application'], 'none', false]);
    assert.deepEqual([seen.shown.at(-1), seen.last.made.secret, seen.last.made.closed], ['added Phone app', '', true]);
    open(LIST);
    assert.deepEqual([seen.shown.at(-1), seen.last.place], ['ready', LIST]);
});

test('leaving asks while a secret stands there, and also while something is not saved', async (t) => {
    const { renew, open, keep, leave, type, seen } = await page(t, { [SECRET]: json({ secret: KEY }) });
    await twice(renew);
    open(LIST);
    assert.deepEqual([seen.shown.at(-1), seen.last.made.secret, seen.hashes], ['leave', KEY, [hashOf(HERE)]]);
    keep();
    assert.equal(seen.last.made.secret, KEY);
    open(LIST);
    leave();
    assert.deepEqual([seen.last.place, seen.last.made], [LIST, null]);
    open(HERE);
    type({ name: 'Graphs' });
    open(NEW);
    assert.equal(seen.shown.at(-1), 'leave');
    const hidden = await page(t, { [SECRET]: json({ secret: KEY }) });
    await twice(hidden.renew);
    hidden.forget();
    assert.equal(hidden.seen.last.made, null);
});

test('a secret outlives a list that cannot be read and a session that ends', async (t) => {
    for (const [after, want] of [[silent, 'stale'], [problem('anonymous', 403), 'over']]) {
        const { renew, seen } = await page(t, { [SECRET]: json({ secret: KEY }), [LIST_OF]: [listed(4), after] });
        await twice(renew);
        assert.deepEqual([seen.shown.at(-1), seen.last.listed, seen.last.made.secret], [want, true, KEY]);
    }
});

test('a new secret is made after a second press, and never again by itself', async (t) => {
    const { renew, seen, since } = await page(t, { [SECRET]: CHANGED, [LIST_OF]: [listed(4), listed(5)] });
    await renew();
    assert.deepEqual([since(), seen.last.sure], [{ sent: [], shown: ['sure'] }, 'renew']);
    await renew();
    assert.deepEqual(since(), { sent: [`${SECRET} {"version":4}`, LIST_OF], shown: ['sure', 'working', 'unmade Grafana'] });
});

test('a secret that was made and not seen is told', async (t) => {
    for (const answer of [silent, UNSURE, json({})]) {
        const { renew, seen } = await page(t, { [SECRET]: answer });
        await twice(renew);
        assert.match(seen.shown.at(-1), /^unseen/);
    }
    const id = 'z'.repeat(43);
    const now = draftOf({ ...rows[1].application, client_id: 'wall', client_name: 'Wall', service: undefined });
    const added = await page(t, { [POST]: UNSURE, [LIST_OF]: [listed(4), listed(5, [...rows, { id, declared: false, enters: 'groups', application: entryOf(now), fault: '' }])] }, NEW);
    added.pick('');
    added.type({ ...now, rest: {} });
    await added.save();
    assert.deepEqual([added.seen.shown.at(-1), added.seen.last.place.id], ['unseen Wall', id]);
    const lost = await page(t, { [POST]: silent }, NEW);
    lost.pick('');
    lost.type({ name: 'Wall', redirects: 'https://wall.example/cb' });
    await lost.save();
    assert.deepEqual([lost.seen.shown.at(-1), lost.seen.last.typed], ['unsure-new', true]);
});

test('a change keeps what the page does not show, and one of another application does not stop it', async (t) => {
    const all = changedTo({ service: 'x'.repeat(22), resources: [{ resource: 'https://api.example', scope: 'read' }] });
    const { type, save, seen, since } = await page(t, { [PUT]: [CHANGED, json({ id: GRAFANA.id, enters: 'groups' })], [LIST_OF]: [listed(4, all), listed(5, all)] });
    type({ groups: ['guests'] });
    await save();
    const sent = since().sent.map((one) => (one.startsWith(PUT) ? JSON.parse(one.slice(PUT.length + 1)) : one));
    const application = { ...all.find(({ id }) => id === GRAFANA.id).application, groups: ['guests'] };
    assert.deepEqual(sent, [{ version: 4, application }, LIST_OF, { version: 5, application }, LIST_OF]);
    assert.equal(seen.shown.at(-1), 'saved Grafana');
});

test('a change by somebody else is shown beside what is typed, and replaced only by another press', async (t) => {
    const theirs = changedTo({ client_name: 'Dashboards' });
    const { type, save, take, seen, since } = await page(t, { [PUT]: CHANGED, [LIST_OF]: [listed(4), listed(5, theirs)] });
    type({ name: 'Graphs' });
    await save();
    assert.deepEqual([since().sent.length, seen.shown.at(-1), seen.last.draft.name, seen.last.theirs.name], [2, 'changed', 'Graphs', 'Dashboards']);
    take();
    assert.deepEqual([seen.last.draft.name, seen.last.typed, seen.last.theirs], ['Dashboards', false, null]);
});

test('an application begins anew when it gains or loses its secret, and the page says so', async (t) => {
    const { type, seen } = await page(t);
    const says = () => anew(seen.last.rows.find(({ id }) => id === HERE.id), seen.last.draft);
    type({ name: 'Graphs', groups: ['guests'] });
    assert.equal(says(), false);
    type({ secret: false });
    assert.equal(says(), true);
    const open = { ...GRAFANA, application: { ...GRAFANA.application, token_endpoint_auth_method: 'none' } };
    assert.deepEqual([anew(open, draftOf(GRAFANA.application)), anew(open, draftOf(open.application)), anew(undefined, seen.last.draft)], [true, false, false]);
});

test('one that is not stored as this release has it is repaired by saving it as it is', async (t) => {
    const broken = rows.map((row) => (row === GRAFANA ? { ...row, fault: 'Give it again.' } : row));
    const { save, seen, since } = await page(t, { [PUT]: json({ id: GRAFANA.id, enters: 'groups' }), [LIST_OF]: [listed(4, broken), listed(5)] });
    await save();
    assert.deepEqual(since(), { sent: [`${PUT} ${JSON.stringify({ version: 4, application: entryOf(draftOf(GRAFANA.application)) })}`, LIST_OF], shown: ['working', 'saved Grafana'] });
    await save();
    assert.equal(seen.shown.at(-1), 'unchanged');
    const lost = await page(t, { [PUT]: silent, [LIST_OF]: listed(4, broken) });
    await lost.save();
    assert.equal(lost.seen.shown.at(-1), 'unsure');
    const keyless = await page(t, {}, { at: 'application', id: rows.find(({ application }) => application?.client_id === 'notes').id });
    await keyless.save();
    assert.equal(keyless.seen.shown.at(-1), 'unchanged');
});

test('an application that somebody removed meanwhile is begun anew with what is typed', async (t) => {
    const { type, save, seen } = await page(t, { [PUT]: CHANGED, [LIST_OF]: [listed(4), listed(5, [])] });
    type({ name: 'Graphs' });
    await save();
    assert.deepEqual([seen.shown.at(-1), seen.last.place, seen.last.draft.name, seen.last.draft.ready], ['orphaned', NEW, 'Graphs', '']);
});

test('a removal is done after a second press, and one whose answer is lost is told by the list', async (t) => {
    for (const answer of [gone, silent]) {
        const { remove, seen, since } = await page(t, { [DELETE]: answer, [LIST_OF]: [listed(4), listed(5, rows.filter((row) => row !== GRAFANA))] });
        await remove();
        assert.deepEqual([since().sent, seen.last.sure], [[], 'remove']);
        await remove();
        assert.deepEqual([since().sent[0], seen.shown.at(-1), seen.last.place], [DELETE, 'removed Grafana', LIST]);
    }
    const last = await page(t, { [DELETE]: silent });
    await twice(last.remove);
    assert.equal(last.seen.shown.at(-1), 'unsure');
});

test('one of the file of the deployment is neither changed nor removed', async (t) => {
    const { remove, renew, type, save, since } = await page(t, {}, { at: 'application', id: rows[0].id });
    type({ name: 'Mine' });
    for (const press of [save, remove, renew]) await press();
    assert.deepEqual(since(), { sent: [], shown: ['failed', 'failed', 'failed'] });
});

test('what the host refuses stands at its field, and what nobody changed is said to be so', async (t) => {
    const { type, save, seen } = await page(t, { [PUT]: problem('application', 422, { member: 'backchannel_logout_uri', reason: 'value', detail: 'Give one address.' }) });
    await save();
    assert.equal(seen.shown.at(-1), 'unchanged');
    type({ logout: 'https://10.0.0.1/out' });
    await save();
    assert.equal(seen.shown.at(-1), 'refused logout Give one address.');
    type({ logout: 'https://graphs.example/out' });
    assert.equal(seen.shown.at(-1), 'ready');
    const busy = await page(t, { [PUT]: problem('unavailable', 503) });
    busy.type({ name: 'Graphs' });
    await busy.save();
    assert.equal(busy.seen.shown.at(-1), 'busy');
});

test('each field the host would refuse is marked, and nothing is sent', async (t) => {
    const { pick, type, save, since } = await page(t, {}, NEW);
    pick('');
    await save();
    assert.deepEqual(since(), { sent: [], shown: ['ready', 'check name redirects client-id'] });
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

test('those who lose an application are the ones who can sign in, each once', () => {
    const { people } = fixtures.ready;
    assert.deepEqual([affected(people, ['household', 'finance']), affected(people, ['guests']), affected(people, [])], [2, 0, 0]);
});

test('an address names a place, and the link to the content names none', () => {
    for (const place of [LIST, NEW, HERE]) assert.deepEqual(placeOf(`https://id.example/applications${hashOf(place)}`), place);
    assert.deepEqual(placeOf('https://id.example/applications'), LIST);
    for (const hash of ['#main', '#application=', '#application=../a']) assert.equal(placeOf(`https://id.example/applications${hash}`), null);
});

test('the page has a text for each state that says something, and no script writes HTML', () => {
    const read = (file) => readFileSync(join(import.meta.dirname, '..', file), 'utf8');
    const said = [...(read('pages/applications.html') + read('parts/proof.html')).matchAll(/<template id="say-([a-z-]+)">/g)].map((m) => m[1]);
    assert.deepEqual(said.sort(), Object.keys(fixtures).filter((state) => !['ready', 'prove', 'sure', 'leave'].includes(state)).sort());
    for (const name of ['applications', 'connect', 'entry']) assert.doesNotMatch(read(`script/${name}.ts`), /innerHTML|outerHTML|insertAdjacentHTML|DOMParser|document\.write|localStorage|sessionStorage/);
});
