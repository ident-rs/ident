import assert from 'node:assert/strict';
import { test } from 'node:test';
import { founding } from '../script/found.ts';
import { isPassword, keyOf } from '../script/offer.ts';
import { codeOf, lacking, pairOf } from '../script/proof.ts';
import { signIn } from '../script/sign-in.ts';
import { post } from './single.mjs';

const LOGIN = '/api/v1/login/pair';
const START = '/api/v1/enrol/pair/start';
const FINISH = '/api/v1/enrol/pair/finish';
const TYPED = { identifier: ' ada@ID.example ', password: ' twelve chars ', code: '123 456' };
const SENT = { identifier: 'ada@id.example', password: ' twelve chars ', code: '123456' };
const PASSWORD = 'correct horse battery';
const URI = 'otpauth://totp/Ident%20demo:ada?secret=JBSWY3DPEHPK3PXPJB&issuer=Ident%20demo&algorithm=SHA1&digits=6&period=30';

const json = (body) => () => new Response(JSON.stringify(body));
const problem = (slug, status, headers, more = {}) => () => new Response(JSON.stringify({ type: `https://ident.rs/problem/${slug}`, title: 'A title', status, ...more }), { status, headers });
const silent = () => Promise.reject(new TypeError('no network'));

const over = (t, answers) => {
    const seen = { sent: [], marked: [], shown: [], went: [] };
    t.mock.method(globalThis, 'fetch', async (path, { body }) => {
        seen.sent.push([path, JSON.parse(body)]);
        return answers[path]();
    });
    const ports = {
        known: '',
        request: post,
        credentials: () => assert.fail('a passkey is asked for'),
        mark: (wrong) => seen.marked.push(wrong),
        keep: () => false,
        show: (state, fields = {}) => seen.shown.push([state, ...Object.values(fields).filter(Boolean)].join(' ')),
        home: '/',
        here: () => 'https://id.example/login',
        go: (to) => seen.went.push(to),
    };
    return { seen, ports };
};

test('a pair signs in once, whatever is pressed meanwhile, and goes on as a passkey does', async (t) => {
    const ticket = 'A'.repeat(43);
    for (const [held, sent, to] of [[null, [], '/'], [ticket, [['/login/resume', { ticket }]], 'https://app.example/cb?code=1']]) {
        const { seen, ports } = over(t, { [LOGIN]: json({}), '/login/resume': json({ location: to }) });
        const press = signIn({ ...ports, ticket: held });
        assert.deepEqual(await Promise.all([press(TYPED), press(TYPED), press()]), [false, false, false]);
        assert.deepEqual(seen, { sent: [[LOGIN, SENT], ...sent], marked: [[]], shown: ['checking', 'signed-in'], went: [to] });
    }
});

test('whatever is wrong with a pair, the page says one thing', async (t) => {
    for (const [answer, want] of [
        [problem('rejected', 400), 'unmatched'],
        [problem('malformed', 400), 'unmatched'],
        [problem('unavailable', 503), 'busy'],
        [problem('limited', 429, { 'Retry-After': '60' }), 'limited 60'],
        [silent, 'unreachable'],
    ]) {
        const { seen, ports } = over(t, { [LOGIN]: answer });
        const press = signIn({ ...ports, ticket: null });
        assert.equal(await press(TYPED), true, 'the person is told to type again');
        assert.deepEqual([seen.shown, seen.went], [['checking', want], []]);
        await press(TYPED);
        assert.equal(seen.sent.length, 2, 'the button is usable again');
    }
});

test('a pair that lacks something is marked and not sent', async (t) => {
    const { seen, ports } = over(t, {});
    assert.equal(await signIn({ ...ports, ticket: null })({ identifier: ' ', password: '', code: '12345' }), false);
    assert.deepEqual(seen, { sent: [], marked: [['identifier', 'password', 'code']], shown: ['check'], went: [] });
    assert.deepEqual(lacking(SENT), []);
});

test('a code is six digits, in groups or not, and a name is of small letters', () => {
    for (const typed of ['123456', ' 123 456 ', '123-456', '12 34 56']) assert.equal(codeOf(typed), '123456', typed);
    for (const typed of ['', '12345', '1234567', '12345a', '12.3456', '１２３４５６']) assert.equal(codeOf(typed), '', typed);
    assert.deepEqual(pairOf(TYPED), SENT);
    assert.deepEqual(['Ada', 'Ada@ID.example'].map((identifier) => pairOf({ ...TYPED, identifier }).identifier), ['ada', 'Ada@id.example']);
});

test('a password has 12 to 128 characters of any kind', () => {
    const wide = String.fromCodePoint(0x1f511);
    assert.deepEqual(['a'.repeat(11), 'a'.repeat(12), ' '.repeat(12), 'a'.repeat(128), 'a'.repeat(129), wide.repeat(11), wide.repeat(12), wide.repeat(128), wide.repeat(129)].map(isPassword), [false, true, true, true, false, false, true, true, false]);
});

test('a key is that of an address for codes by time, and of no other', () => {
    assert.deepEqual(keyOf(URI), { key: 'JBSW Y3DP EHPK 3PXP JB', uri: URI });
    for (const other of [undefined, null, 1, '', 'x', URI.replace('otpauth', 'https'), URI.replace('totp', 'hotp'), URI.replace('secret', 'key'), URI.replace('JBSW', 'jbsw'), URI.replace('JBSWY3DP', '')]) assert.equal(keyOf(other), null, String(other));
});

const setup = (t, answers) => {
    const { seen, ports } = over(t, { [START]: json({ uri: URI }), [FINISH]: json({ codes: ['AAAAAA', 'BBBBBB'] }), ...answers });
    return { ...founding(null, { ...ports, known: 'ada' }), seen };
};

test('a setup takes a password, shows its key and ends with a code', async (t) => {
    const { password, code, seen } = setup(t);
    await password('eleven char');
    await password(PASSWORD);
    await code('12345');
    await code('123 456');
    assert.deepEqual(seen, {
        sent: [[START, { password: PASSWORD }], [FINISH, { code: '123456' }]],
        marked: [['password'], [], ['otp'], []],
        shown: ['check', 'checking', `key JBSW Y3DP EHPK 3PXP JB ${URI}`, 'check', 'checking', 'codes AAAAAA BBBBBB'],
        went: [],
    });
});

test('a setup says why a password or a code is not taken, and marks the field', async (t) => {
    for (const [press, path, answer, want, marked] of [
        ['password', START, problem('breached', 422), 'breached', [[], ['password']]],
        ['password', START, problem('unavailable', 503, undefined, { reason: 'unchecked', detail: 'Could not check.' }), 'unchecked', [[]]],
        ['password', START, problem('unavailable', 503), 'busy', [[]]],
        ['password', START, problem('gone', 410), 'ended', [[]]],
        ['password', START, problem('cookieless', 400), 'cookieless', [[]]],
        ['password', START, json({ uri: 'https://other.example/' }), 'failed', [[]]],
        ['code', FINISH, problem('rejected', 400), 'miscoded', [[], ['otp']]],
        ['code', FINISH, problem('gone', 410), 'ended', [[]]],
        ['code', FINISH, json({}), 'done', [[]]],
        ['code', FINISH, silent, 'lost', [[]]],
    ]) {
        const { seen, ...presses } = setup(t, { [path]: answer });
        await presses[press](press === 'code' ? '123456' : PASSWORD);
        assert.deepEqual([seen.shown, seen.marked], [['checking', want], marked]);
    }
});
