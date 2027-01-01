import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { fixtures, own } from '../fixtures/account.ts';
import { send } from '../script/api.ts';
import { changing } from '../script/change.ts';
import { calledOf, day, lastOf, openedBy, ownOf, usedHere, viewOf } from '../script/own.ts';

const A = '/api/v1/account';
const [PHONE, KEY] = own.passkeys;
const [HERE, THERE] = own.sessions;
const { id, passkeys, pair, codes_left, codes_made, username, email, name } = own;
const ACCOUNT = { id, username, email, email_verified: false, name, role: 'admin', groups: [], passkeys, pair, codes_left, codes_made };
const SESSIONS = { sessions: own.sessions.slice(0, 2).map(({ passkey, ...one }) => ({ ...one, ...(passkey && { passkey }), auth_time: one.created })) };
const OWN = { ...own, sessions: own.sessions.slice(0, 2) };
const CONSENTS = { consents: own.consents.map(({ resource, client_name, ...one }) => ({ ...one, ...(resource && { resource }), ...(client_name && { client_name }) })) };
const CODES = ['AAAAAA-BBBBBB', 'CCCCCC-DDDDDD'];
const READ = [`GET ${A}`, `GET ${A}/sessions`, `GET ${A}/consents`];
const PROOF = ['POST /api/v1/login/passkey/start {}', 'POST /api/v1/step-up/passkey {"made":"assertion"}'];

const json = (body) => () => new Response(JSON.stringify(body));
const gone = () => new Response(null, { status: 204 });
const problem = (slug, status, headers) => () => new Response(JSON.stringify({ type: `https://ident.rs/problem/${slug}`, title: 'A title', status }), { status, headers });
const silent = () => Promise.reject(new TypeError('no network'));
const STALE = problem('step-up', 403);

const page = async (t, answers = {}, { able = true, device = async (made) => ({ made }), met = [] } = {}) => {
    const host = { [READ[0]]: json(ACCOUNT), [READ[1]]: json(SESSIONS), [READ[2]]: json(CONSENTS), 'POST /api/v1/login/passkey/start': json({}), 'POST /api/v1/step-up/passkey': json({}), ...answers };
    const seen = { sent: [], named: [], shown: [], went: [], last: null };
    t.mock.method(globalThis, 'fetch', async (path, { method, headers, body }) => {
        if (method !== 'GET') seen.named.push(headers['Ident-Account']);
        seen.sent.push([method, path, body].filter(Boolean).join(' '));
        const next = host[`${method} ${path}`] ?? gone;
        return (Array.isArray(next) ? (next.length > 1 ? next.shift() : next[0]) : next)();
    });
    const presses = changing({
        request: send,
        created: () => device('registration'),
        asserted: () => device('assertion'),
        able,
        met: (account) => met.push(account.id),
        show: (state, shown) => (seen.shown.push([state, ...Object.values(shown.fields).filter(Boolean)].join(' ')), (seen.last = shown)),
        go: (to) => seen.went.push(to),
    });
    await presses.load();
    const since = () => ({ sent: seen.sent.slice(3), shown: seen.shown.slice(2) });
    return { ...presses, seen, since };
};

test('the account is read with three requests that have no body', async (t) => {
    const { seen } = await page(t);
    assert.deepEqual([seen.sent, seen.shown, seen.last], [READ, ['loading', 'ready'], { own: OWN, asked: null, fields: {} }]);
});

test('who is signed in is known before the rest is read, and not told again after an action', async (t) => {
    const met = [];
    let known;
    const { open, yes, seen } = await page(t, { [READ[1]]: () => new Promise((done) => setTimeout(done, 20)).then(() => ((known ??= met.length), json(SESSIONS)())) }, { met });
    await open({ does: 'unpair' });
    await yes('');
    assert.deepEqual([known, met, seen.shown.at(-1)], [1, [id], 'unpaired']);
});

test('without a session the page leads to the sign-in', async (t) => {
    const { seen } = await page(t, { [READ[0]]: problem('anonymous', 403) });
    assert.deepEqual([seen.shown, seen.went, seen.last.own], [['loading', 'signed-out'], ['/login'], null]);
});

test('an answer that is not the host\'s is no account', () => {
    const answers = [ACCOUNT, SESSIONS, CONSENTS];
    assert.deepEqual(ownOf(answers), OWN);
    assert.deepEqual(ownOf([{ ...ACCOUNT, role: 'member', end: 1_800_000_000 }, SESSIONS, CONSENTS]), { ...OWN, admin: false, end: 1_800_000_000 });
    const { codes_made: _, ...before } = ACCOUNT;
    assert.deepEqual(ownOf([before, SESSIONS, CONSENTS]), { ...OWN, codes_made: null });
    const wrong = [
        [{ ...ACCOUNT, codes_made: null }, SESSIONS, CONSENTS],
        [{ ...ACCOUNT, pair: 1 }, SESSIONS, CONSENTS],
        [{ ...ACCOUNT, codes_left: -1 }, SESSIONS, CONSENTS],
        [{ ...ACCOUNT, name: null }, SESSIONS, CONSENTS],
        [{ ...ACCOUNT, passkeys: [{ ...PHONE, id: '../sessions' }] }, SESSIONS, CONSENTS],
        [ACCOUNT, { sessions: [{ ...HERE, method: 'link' }] }, CONSENTS],
        [ACCOUNT, { sessions: [HERE, { ...THERE, current: true }] }, CONSENTS],
        [ACCOUNT, { sessions: [THERE] }, CONSENTS],
        [ACCOUNT, { sessions: [{ ...HERE, browser: null }] }, CONSENTS],
        [{ ...ACCOUNT, end: 'soon' }, SESSIONS, CONSENTS],
        [ACCOUNT, SESSIONS, { consents: [{ id: 'a', client_id: 'b', resource: null, expires: 1 }] }],
        [ACCOUNT, SESSIONS, {}],
    ];
    for (const [i, one] of wrong.entries()) assert.equal(ownOf(one), null, `answer ${i}`);
});

test('a day is said as people say it, by the clock of this device', () => {
    const now = new Date(2026, 2, 1, 0, 5);
    const at = (...parts) => day(new Date(...parts).getTime() / 1000, now);
    assert.deepEqual([at(2026, 2, 1, 0, 0), at(2026, 1, 28, 23, 59), at(2026, 1, 28)], ['today', 'yesterday', 'yesterday']);
    for (const date of [at(2026, 1, 27, 23, 59), at(2026, 2, 2)]) assert.match(date, /2026/);
});

test('a session says which passkey opened it, or that it is gone or not known', () => {
    assert.deepEqual(own.sessions.map((one) => openedBy(one, own.passkeys)), ['named', 'pair', 'passkey', 'gone']);
});

test('passkeys of one name are told apart by a number, and a number that is a name already is not given', () => {
    const names = (...labels) => [...calledOf(labels.map((label, at) => ({ id: String(at), label, added: 0 }))).values()].map(({ name }) => name);
    assert.deepEqual(names('Phone', 'Key'), ['Phone', 'Key']);
    assert.deepEqual(names('Phone', 'Key', 'Phone'), ['Phone (1)', 'Key', 'Phone (2)']);
    assert.deepEqual(names('Phone', 'Phone (1)', 'Phone', 'Phone (1)'), ['Phone (2)', 'Phone (1) (1)', 'Phone (3)', 'Phone (1) (2)']);
});

test('of the open sessions of a passkey the one seen last is named', () => {
    const [one] = own.sessions;
    const later = { ...one, id: 'bGF0ZXI', last_seen: one.last_seen + 1, browser: 'Safari on iPhone' };
    assert.equal(lastOf({ ...own, sessions: [one, later] }, one.passkey), later);
    assert.equal(lastOf(own, own.passkeys[0].id), undefined);
});

test('the passkey that opened this session is known, and none is without one', () => {
    assert.deepEqual(own.passkeys.map(({ id }) => usedHere(own, id)), [false, true]);
    const paired = { ...own, sessions: own.sessions.map((one) => (one.current ? { ...one, method: 'pair', passkey: '' } : one)) };
    assert.deepEqual([...own.passkeys.map(({ id }) => usedHere(paired, id)), usedHere(null, KEY.id)], [false, false, false]);
});

const changes = [
    [{ does: 'remove', id: KEY.id, label: KEY.label }, `DELETE ${A}/passkeys/${KEY.id}`, 'removed'],
    [{ does: 'unpair' }, `DELETE ${A}/pair`, 'unpaired'],
    [{ does: 'end', id: THERE.id, label: THERE.browser }, `DELETE ${A}/sessions/${THERE.id}`, 'ended'],
    [{ does: 'others' }, `DELETE ${A}/sessions/${THERE.id}`, 'ended'],
    [{ does: 'revoke', id: 'bm90ZXM', client: 'Notes', beside: '(notes-app)' }, `DELETE ${A}/consents/bm90ZXM`, 'revoked'],
];
for (const [action, sent, done] of changes) {
    test(`${action.does} is asked, sent once and read again`, async (t) => {
        const { open, yes, seen, since } = await page(t);
        await open(action);
        assert.deepEqual([since(), seen.last.asked], [{ sent: [], shown: ['ask'] }, { action, proof: false }]);
        await Promise.all([yes(''), yes('')]);
        assert.deepEqual([since(), seen.last.asked], [{ sent: [sent, ...READ], shown: ['ask', 'working', done] }, null]);
        await yes('');
        assert.equal(since().sent.length, 4, 'what is done is not done again');
    });
}

test('every change names the account that is in sight', async (t) => {
    const actions = [...changes.map(([action]) => action), { does: 'all' }, { does: 'codes' }, { does: 'device' }, { does: 'add', label: 'Phone' }, { does: 'pair', password: 'correct horse battery' }];
    for (const action of actions) {
        const { open, yes, seen } = await page(t);
        await open(action);
        if (seen.last.asked !== null) await yes('');
        assert.deepEqual([...new Set(seen.named)], [id], action.does);
    }
});

test('a reading never puts another account in the place of the one in sight', async (t) => {
    const other = { ...ACCOUNT, id: `${id.slice(0, -1)}${id.endsWith('0') ? '1' : '0'}` };
    const { open, seen } = await page(t, { [READ[0]]: [json(ACCOUNT), json(other)] });
    await open({ does: 'add', label: 'Phone' });
    assert.deepEqual([seen.shown.at(-1), seen.last.own], ['signed-out', null]);
});

test('going back sends nothing', async (t) => {
    const { open, no, since, seen } = await page(t);
    await open({ does: 'all' });
    no();
    assert.deepEqual([since(), seen.last.asked], [{ sent: [], shown: ['ask', 'ready'] }, null]);
});

test('the end of all sessions leads to the sign-in', async (t) => {
    const { open, yes, seen, since } = await page(t);
    await open({ does: 'all' });
    await yes('');
    await open({ does: 'all' });
    assert.deepEqual([since(), seen.went], [{ sent: [`DELETE ${A}/sessions`], shown: ['ask', 'working', 'left'] }, ['/login?out']]);
});

test('the own name is saved at once, without the blanks around it', async (t) => {
    const { open, since } = await page(t);
    await open({ does: 'name', name: '  ' });
    await open({ does: 'name', name: ' Ada L ' });
    assert.deepEqual(since(), { sent: [`PUT ${A}/name {"name":"Ada L"}`, ...READ], shown: ['check name', 'working', 'named'] });
    assert.equal(viewOf('working', { own, asked: { action: { does: 'name', name: 'Ada L' }, proof: false } }), 'account');
});

test('a name is changed to what is typed, without the blanks around it', async (t) => {
    const { open, yes, since } = await page(t);
    await open({ does: 'rename', id: PHONE.id, label: 'Phone', to: '' });
    await yes('  ');
    await yes(' Work phone ');
    assert.deepEqual(since(), { sent: [`PATCH ${A}/passkeys/${PHONE.id} {"label":"Work phone"}`, ...READ], shown: ['ask', 'check', 'working', 'renamed'] });
});

test('a name that is not changed stays in its question with what was typed, and is sent again from there', async (t) => {
    const RENAME = `PATCH ${A}/passkeys/${PHONE.id}`;
    const has = (label) => json({ ...ACCOUNT, passkeys: [{ ...PHONE, label }, KEY] });
    const begin = async (answers) => {
        const on = await page(t, answers);
        await on.open({ does: 'rename', id: PHONE.id, label: 'Phone', to: '' });
        await on.yes(' Work phone ');
        return on;
    };
    const asked = { action: { does: 'rename', id: PHONE.id, label: 'Phone', to: 'Work phone' }, proof: false };
    for (const [answer, want] of [[problem('busy', 503), 'busy'], [silent, 'unreachable'], [problem('server', 500), 'failed']]) {
        const { yes, no, seen } = await begin({ [RENAME]: [answer, answer, gone] });
        assert.deepEqual([seen.shown.at(-1), seen.last.asked, viewOf(want, seen.last)], [want, asked, 'ask']);
        await yes('Work phone');
        no();
        assert.deepEqual([seen.shown.at(-1), seen.last.asked], ['ready', null]);
    }
    const offline = await begin({ [RENAME]: silent, [READ[0]]: [has('Phone'), silent] });
    assert.deepEqual([offline.seen.shown.at(-1), offline.seen.last.asked, offline.seen.last.own], ['unreachable', asked, OWN]);
    const again = await begin({ [RENAME]: [silent, gone] });
    await again.yes('Work phone');
    assert.deepEqual([again.seen.shown.at(-1), again.seen.last.asked], ['renamed', null]);
    for (const [answers, want] of [[{ [RENAME]: silent, [READ[0]]: [has('Phone'), has('Work phone')] }, 'unreachable'], [{ [RENAME]: problem('missing', 404), [READ[0]]: [has('Phone'), json({ ...ACCOUNT, passkeys: [KEY] })] }, 'missing']]) {
        const { seen } = await begin(answers);
        assert.deepEqual([seen.shown.at(-1), seen.last.asked], [want, null], want);
    }
});

test('a passkey is added under its name', async (t) => {
    const { open, since } = await page(t, { 'POST /api/v1/enrol': json({}), 'POST /api/v1/enrol/passkey/start': json({}), 'POST /api/v1/enrol/passkey/finish': json({}) });
    await open({ does: 'add', label: ' ' });
    await open({ does: 'add', label: ' Key ' });
    const sent = ['POST /api/v1/enrol {}', 'POST /api/v1/enrol/passkey/start {}', 'POST /api/v1/enrol/passkey/finish {"label":"Key","response":{"made":"registration"}}', ...READ];
    assert.deepEqual(since(), { sent, shown: ['check', 'working', 'waiting', 'checking', 'added'] });
});

test('new codes are shown once and the account is not read under them', async (t) => {
    const { open, yes, load, seen, since } = await page(t, { [`POST ${A}/codes`]: json({ codes: CODES }) });
    await open({ does: 'codes' });
    await yes('');
    assert.deepEqual(since(), { sent: [`POST ${A}/codes {}`], shown: ['ask', 'working', `codes ${CODES.join(' ')}`] });
    await load();
    assert.ok(!JSON.stringify(seen.last).includes(CODES[0]), 'the codes are still held');
});

const HANDED = `/link#${'A'.repeat(22)}.${'B'.repeat(43)}`;

test('a link for another device needs a fresh sign-in, is shown once, and the account is read again after it', async (t) => {
    const { open, prove, load, seen, since } = await page(t, { [`POST ${A}/link`]: [STALE, json({ link: HANDED })] });
    await open({ does: 'device' });
    assert.deepEqual([since(), seen.last.asked], [{ sent: [`POST ${A}/link {}`], shown: ['working', 'prove'] }, { action: { does: 'device' }, proof: true }]);
    await prove();
    assert.deepEqual([since().sent.at(-1), seen.shown.at(-1), viewOf('device', seen.last)], [`POST ${A}/link {}`, `device ${HANDED}`, 'device']);
    await load();
    assert.ok(!JSON.stringify(seen.last).includes(HANDED), 'the link is still held');
});

test('an answer without a link is no link, and a full account is told so', async (t) => {
    for (const [answer, want] of [[json({ link: `https://evil.example${HANDED}` }), 'failed'], [json({}), 'failed'], [problem('full', 409), 'full']]) {
        const { open, seen } = await page(t, { [`POST ${A}/link`]: answer });
        await open({ does: 'device' });
        assert.equal(seen.shown.at(-1), want);
    }
});

test('codes that were made and not seen are lost, and said so until new ones are shown', async (t) => {
    for (const answer of [json({}), json({ codes: [] }), json({ codes: [1] }), silent, () => new Response(null, { status: 500 })]) {
        const { open, yes, no, load, seen } = await page(t, { [`POST ${A}/codes`]: [answer, problem('busy', 503), json({ codes: CODES })] });
        const again = async () => {
            await open({ does: 'codes' });
            await yes('');
        };
        await again();
        assert.deepEqual([seen.shown.at(-1), seen.last.own], ['codes-lost', OWN]);
        await open({ does: 'unpair' });
        no();
        assert.equal(seen.shown.at(-1), 'codes-lost');
        await again();
        assert.equal(seen.shown.at(-1), 'busy');
        await load();
        assert.equal(seen.shown.at(-1), 'codes-lost');
        await again();
        await load();
        assert.equal(seen.shown.at(-1), 'ready');
    }
});

test('a last step without an answer is unknown, and the codes that came with it are lost', async (t) => {
    const without = json({ ...ACCOUNT, codes_left: 0 });
    for (const [accounts, want] of [[json(ACCOUNT), 'unreachable'], [[without, json(ACCOUNT)], 'codes-lost'], [without, 'unreachable']]) {
        const { open, seen } = await page(t, { [READ[0]]: accounts, 'POST /api/v1/enrol': json({}), 'POST /api/v1/enrol/passkey/start': json({}), 'POST /api/v1/enrol/passkey/finish': silent });
        await open({ does: 'add', label: 'Key' });
        assert.equal(seen.shown.at(-1), want);
        const other = await page(t, { ...PAIRING, [READ[0]]: accounts === without ? without : Array.isArray(accounts) ? [without, json(ACCOUNT)] : accounts, 'POST /api/v1/enrol/pair/finish': silent });
        await other.open({ does: 'pair', password: PASSWORD });
        await other.confirm('123456');
        assert.deepEqual([other.seen.shown.at(-1), other.seen.last.asked], [want, null]);
    }
    const cut = await page(t, { [READ[0]]: [without, silent, json(ACCOUNT)], 'POST /api/v1/enrol': json({}), 'POST /api/v1/enrol/passkey/start': json({}), 'POST /api/v1/enrol/passkey/finish': silent });
    await cut.open({ does: 'add', label: 'Key' });
    assert.deepEqual([cut.seen.shown.at(-1), cut.seen.last.own], ['unreachable', null]);
    await cut.load();
    assert.equal(cut.seen.shown.at(-1), 'codes-lost');
});

const REMOVE = { does: 'remove', id: KEY.id, label: KEY.label };
const SENT = `DELETE ${A}/passkeys/${KEY.id}`;

test('a login that is not fresh asks for the passkey, with the action in sight, and then does it once', async (t) => {
    const { open, yes, prove, seen, since } = await page(t, { [SENT]: [STALE, gone] });
    await open(REMOVE);
    await yes('');
    assert.deepEqual([since(), seen.last.asked], [{ sent: [SENT], shown: ['ask', 'working', 'prove'] }, { action: REMOVE, proof: true }]);
    await Promise.all([prove(), prove()]);
    assert.deepEqual(since(), { sent: [SENT, ...PROOF, SENT, ...READ], shown: ['ask', 'working', 'prove', 'waiting', 'checking', 'working', 'removed'] });
});

test('a host that is never content is asked twice and no more', async (t) => {
    const { open, yes, prove, seen, since } = await page(t, { [SENT]: STALE });
    await open(REMOVE);
    await yes('');
    await prove();
    await prove();
    assert.deepEqual([since().sent, seen.shown.slice(-2), seen.last.asked], [[SENT, ...PROOF, SENT, ...READ], ['failed', 'failed'], null]);
});

const proofs = [
    ['a device that is refused', {}, () => Promise.reject(new DOMException('no', 'NotAllowedError')), 'cancelled'],
    ['a passkey of another account', { 'POST /api/v1/step-up/passkey': problem('rejected', 400) }, undefined, 'rejected'],
    ['a limit', { 'POST /api/v1/login/passkey/start': problem('limited', 429, { 'Retry-After': '60' }) }, undefined, 'limited 60'],
];
for (const [what, answers, device, want] of proofs) {
    test(`${what} at the step-up changes nothing and lets the person try again`, async (t) => {
        const { open, yes, prove, seen, since } = await page(t, { [SENT]: STALE, ...answers }, device && { device });
        await open(REMOVE);
        await yes('');
        await prove();
        assert.deepEqual([since().sent.filter((one) => one === SENT).length, seen.shown.at(-1), seen.last.asked], [1, want, { action: REMOVE, proof: true }]);
    });
}

test('a session that ends at the step-up is said', async (t) => {
    const { open, yes, prove, seen } = await page(t, { [SENT]: STALE, 'POST /api/v1/step-up/passkey': problem('anonymous', 403) });
    await open(REMOVE);
    await yes('');
    await prove();
    assert.deepEqual([seen.shown.at(-1), seen.last.own, seen.last.asked], ['signed-out', null, null]);
});

test('a browser without passkeys is told so before anything is sent for one', async (t) => {
    const { open, yes, seen, since } = await page(t, { [READ[0]]: json({ ...ACCOUNT, pair: false }), [SENT]: STALE }, { able: false });
    await open({ does: 'add', label: 'Key' });
    await open(REMOVE);
    await yes('');
    assert.deepEqual([since(), seen.last.asked], [{ sent: [SENT], shown: ['unsupported', 'ask', 'working', 'unsupported'] }, null]);
});

const PAIR = { identifier: 'ada', password: ' twelve chars', code: '123456' };
const MATCH = `POST /api/v1/step-up/pair ${JSON.stringify(PAIR)}`;

test('the pair of the account is a step-up too, also in a browser without passkeys', async (t) => {
    const { open, yes, prove, seen, since } = await page(t, { [SENT]: [STALE, gone], 'POST /api/v1/step-up/pair': json({}) }, { able: false });
    await open(REMOVE);
    await prove({ password: PAIR.password, code: PAIR.code });
    assert.deepEqual([since().sent, seen.shown.at(-1)], [[], 'failed'], 'nobody asked for a proof');
    await yes('');
    await prove({ password: PAIR.password, code: '12345' });
    assert.deepEqual([since().sent, seen.shown.at(-1), seen.last.asked], [[SENT], 'check own-code', { action: REMOVE, proof: true }]);
    await prove({ password: PAIR.password, code: '123 456' });
    assert.deepEqual([since().sent.slice(1), seen.shown.slice(-3)], [[MATCH, SENT, ...READ], ['checking', 'working', 'removed']]);
});

test('a pair that is refused at the step-up is one word, and nothing is changed', async (t) => {
    for (const [slug, status] of [['rejected', 400], ['malformed', 400]]) {
        const { open, yes, prove, seen, since } = await page(t, { [SENT]: STALE, 'POST /api/v1/step-up/pair': problem(slug, status) });
        await open(REMOVE);
        await yes('');
        await prove({ password: PAIR.password, code: PAIR.code });
        assert.deepEqual([since().sent, seen.shown.at(-1), seen.last.asked], [[SENT, MATCH], 'unmatched', { action: REMOVE, proof: true }]);
    }
});

const PASSWORD = 'correct horse battery';
const OPEN = 'POST /api/v1/enrol {}';
const OFFER = `POST /api/v1/enrol/pair/start {"password":"${PASSWORD}"}`;
const CONFIRM = 'POST /api/v1/enrol/pair/finish {"code":"123456"}';
const URI = 'otpauth://totp/Ident%20demo:ada?secret=JBSWY3DPEHPK3PXP&issuer=Ident%20demo&algorithm=SHA1&digits=6&period=30';
const PAIRING = { 'POST /api/v1/enrol': json({}), 'POST /api/v1/enrol/pair/start': json({ uri: URI }), 'POST /api/v1/enrol/pair/finish': [problem('rejected', 400), json({})] };

test('a password counts once a code of its key is taken', async (t) => {
    const { open, confirm, seen, since } = await page(t, PAIRING);
    await open({ does: 'pair', password: 'eleven char' });
    assert.deepEqual(since(), { sent: [], shown: ['check password'] });
    await open({ does: 'pair', password: PASSWORD });
    assert.deepEqual([since().sent, seen.shown.at(-1), viewOf('key', seen.last)], [[OPEN, OFFER], `key JBSW Y3DP EHPK 3PXP ${URI}`, 'key']);
    for (const [typed, want] of [['12345', 'check otp'], ['123456', 'miscoded']]) {
        await confirm(typed);
        assert.deepEqual([seen.shown.at(-1), viewOf(seen.shown.at(-1).split(' ')[0], seen.last)], [want, 'key']);
    }
    await confirm(' 123-456 ');
    assert.deepEqual([since().sent.slice(2), seen.shown.slice(-2), seen.last.asked], [[CONFIRM, CONFIRM, ...READ], ['checking', 'paired'], null]);
});

test('a password that is refused, or an enrolment that is over, sets nothing', async (t) => {
    for (const [change, want] of [
        [{ 'POST /api/v1/enrol/pair/start': problem('breached', 422) }, 'breached'],
        [{ 'POST /api/v1/enrol/pair/start': problem('unavailable', 503) }, 'busy'],
        [{ 'POST /api/v1/enrol/pair/start': problem('gone', 410) }, 'over'],
    ]) {
        const { open, seen, since } = await page(t, { ...PAIRING, ...change });
        await open({ does: 'pair', password: PASSWORD });
        assert.deepEqual([since().sent, seen.shown.at(-1), seen.last.asked], [[OPEN, OFFER, ...READ], want, null]);
    }
    const { open, confirm, seen, since } = await page(t, { ...PAIRING, 'POST /api/v1/enrol/pair/finish': problem('gone', 410) });
    await open({ does: 'pair', password: PASSWORD });
    await confirm('123456');
    assert.deepEqual([since().sent.slice(2), seen.shown.at(-1), seen.last.asked], [[CONFIRM, ...READ], 'over', null]);
});

const refusals = [
    ['last-method', problem('last-method', 409), 'last-method'],
    ['missing', problem('missing', 404), 'missing'],
    ['anonymous', problem('anonymous', 403), 'signed-out'],
    ['forbidden', problem('forbidden', 403), 'failed'],
    ['limited', problem('limited', 429, { 'Retry-After': '60' }), 'limited 60'],
    ['nothing', silent, 'unreachable'],
];
for (const [what, answer, want] of refusals) {
    test(`a removal answered ${what} is shown as ${want.split(' ')[0]} and not sent again`, async (t) => {
        const { open, yes, seen, since } = await page(t, { [SENT]: answer });
        await open(REMOVE);
        await yes('');
        await yes('');
        assert.deepEqual([since().sent[0], since().sent.filter((one) => one === SENT).length, seen.shown.find((one) => one === want)], [SENT, 1, want]);
    });
}

test('the end of the other sessions says how many are left, one that is gone is none, and it stops where no answer comes', async (t) => {
    const more = ['b', 'c', 'd'].map((id) => ({ ...THERE, id, auth_time: 1 }));
    const { open, yes, seen, since } = await page(t, {
        [READ[1]]: json({ sessions: [more[0], SESSIONS.sessions[0], more[1], more[2]] }),
        [`DELETE ${A}/sessions/b`]: problem('missing', 404),
        [`DELETE ${A}/sessions/c`]: silent,
    });
    await open({ does: 'others' });
    await yes('');
    assert.deepEqual([since().sent, seen.shown.at(-1)], [[...['b', 'c'].map((id) => `DELETE ${A}/sessions/${id}`), ...READ], 'some 2']);
});

test('one part of the page shows, and an action stays in sight until it is over', () => {
    const asked = { action: REMOVE, proof: true };
    for (const [state, shown, want] of [
        ['loading', { own: null, asked: null }, 'none'],
        ['loading', { own, asked: null }, 'account'],
        ['signed-out', { own: null, asked: null }, 'none'],
        ['ready', { own, asked: null }, 'account'],
        ['unreachable', { own: null, asked: null }, 'again'],
        ['codes', { own, asked: null }, 'codes'],
        ...['prove', 'working', 'waiting', 'cancelled'].map((state) => [state, { own, asked }, 'proof']),
        ...['ask', 'working', 'check'].map((state) => [state, { own, asked: { ...asked, proof: false } }, 'ask']),
        ...['working', 'waiting'].map((state) => [state, { own, asked: { action: { does: 'add', label: 'Key' }, proof: false } }, 'account']),
    ]) assert.equal(viewOf(state, shown), want, state);
});

test('a failure keeps the reference of its answer, also where new codes are lost or other sessions stay', async (t) => {
    const fault = () => new Response(null, { status: 500, headers: { 'Ident-Request': 'abcdefghijkl' } });
    const without = json({ ...ACCOUNT, codes_left: 0 });
    for (const [answers, action, want] of [
        [{ [`POST ${A}/codes`]: fault }, { does: 'codes' }, 'codes-lost abcdefghijkl'],
        [{ [`DELETE ${A}/sessions/${THERE.id}`]: fault }, { does: 'others' }, 'some 1 abcdefghijkl'],
        [{ [READ[0]]: [without, json(ACCOUNT)], 'POST /api/v1/enrol': json({}), 'POST /api/v1/enrol/passkey/start': json({}), 'POST /api/v1/enrol/passkey/finish': fault }, { does: 'add', label: 'Key' }, 'codes-lost abcdefghijkl'],
        [{ [SENT]: fault }, REMOVE, 'failed abcdefghijkl'],
    ]) {
        const { open, yes, seen } = await page(t, answers);
        await open(action);
        if (seen.last.asked !== null) await yes('');
        assert.equal(seen.shown.at(-1), want);
    }
});

test('the page has a text for each state but those that only open a part', () => {
    const html = ['pages/account', 'parts/key', 'parts/codes', 'parts/proof'].map((file) => readFileSync(join(import.meta.dirname, '..', `${file}.html`), 'utf8')).join('');
    const said = [...html.matchAll(/<template id="say-([a-z-]+)">/g)].map((m) => m[1]);
    assert.deepEqual(said.sort(), Object.keys(fixtures).filter((state) => !['ready', 'ask', 'prove', 'key', 'codes', 'device'].includes(state)).sort());
});
