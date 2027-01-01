import assert from 'node:assert/strict';
import { test } from 'node:test';
import { fixtures } from '../fixtures/login.ts';
import { entering, FIRST } from '../script/sign-in.ts';
import { drawing, opened, saysOf, settled, states, wordsOf } from './single.mjs';

const ASKED = '/api/v1/login/application';
const START = '/api/v1/login/passkey/start';
const FINISH = '/api/v1/login/passkey';
const PAIR = '/api/v1/login/pair';
const RESUME = '/login/resume';
const TICKET = 'Az09-_'.repeat(8).slice(0, 43);
const ONLY = { client_name: 'Notes', passkey_only: true };
const TYPED = { identifier: 'ada', password: 'twelve chars', code: '123456' };
const json = (body, status = 200, headers = {}) => () => new Response(JSON.stringify(body), { status, headers });
const problem = (slug, status, more = {}, headers = {}) => json({ type: `https://ident.rs/problem/${slug}`, title: 'A title', status, ...more }, status, headers);
const { draw } = await drawing('login');

const login = async (t, answers, { at = `#ticket=${TICKET}`, way = 'ready' } = {}) => {
    const sent = [];
    t.mock.method(globalThis, 'fetch', async (path, { body }) => {
        sent.push([path, body]);
        return (answers[path] ?? problem('anonymous', 403))();
    });
    const tab = opened(t, `https://sign-in.example/login${at}`);
    const page = await tab.load(entering, { way });
    return {
        ...tab.seen,
        tab,
        sent,
        paths: () => sent.map(([path]) => path),
        state: () => page.seen.said.state,
        seen: () => page.seen,
        html: () => draw(page.seen),
        words: () => wordsOf(draw(page.seen)),
        press: async (typed) => { await page.presses.press(typed); await settled(); },
    };
};
const PASSWORD = /Use a password instead/;
const BUTTON = /Sign in with a passkey/;

test('the application behind a ticket is asked for once and named, its name as text and without what turns the writing around', async (t) => {
    const page = await login(t, { [ASKED]: json({ client_name: '\u202E<b>Notes</b>' }) });
    assert.deepEqual(page.sent, [[ASKED, `{"ticket":"${TICKET}"}`]]);
    assert.match(page.words(), /^Sign in to <b>Notes<\/b> with your account at this service\./);
    assert.match(page.html(), /<bdi><strong>&lt;b&gt;Notes&lt;\/b&gt;<\/strong><\/bdi>/);
    assert.match(page.html(), PASSWORD);
    assert.doesNotMatch(page.words(), /takes a passkey only|No passkey yet/);
});

test('without a name, an answer or a ticket the page reads as ever', async (t) => {
    for (const answer of [json({}), json({ client_name: 'a\nb' }), json({ client_name: '\u202E' }), json(null), problem('limited', 429), () => Promise.reject(new TypeError('no network'))]) {
        const page = await login(t, { [ASKED]: answer });
        assert.match(page.words(), /^Use your account at this service\./);
        assert.deepEqual([PASSWORD.test(page.html()), page.state()], [true, 'ready']);
    }
    const page = await login(t, {}, { at: '' });
    assert.deepEqual(page.paths(), ['/api/v1/account']);
    assert.match(page.words(), /^Use your account at this service\./);
});

test('a sign-in does not wait for the name', async (t) => {
    const answers = { [ASKED]: () => new Promise(() => {}), [START]: json({}), [FINISH]: json({}), [RESUME]: json({ location: 'https://app.example/cb' }) };
    const sent = [];
    t.mock.method(globalThis, 'fetch', (path) => (sent.push(path), answers[path]()));
    const { seen, load } = opened(t, `https://sign-in.example/login#ticket=${TICKET}`);
    void load((browser) => {
        const presses = entering(browser);
        setTimeout(() => void presses.press(), 1);
        return presses;
    });
    await new Promise((done) => setTimeout(done, 20));
    assert.deepEqual([sent, seen.led], [[ASKED, START, FINISH, RESUME], ['https://app.example/cb']]);
});

test('for an application that takes a passkey only no password is offered, and the page says why and what to do without one', async (t) => {
    const page = await login(t, { [ASKED]: json(ONLY) });
    assert.deepEqual([PASSWORD.test(page.html()), BUTTON.test(page.html())], [false, true]);
    const [, by, why] = /<p id="([^"]+)">(.*?)<\/p><button[^>]*/.exec(page.html());
    assert.match(page.html(), new RegExp(`<button[^>]*aria-describedby="${by}"[^>]*>Sign in with a passkey`));
    assert.equal(wordsOf(why), 'Notes takes a passkey only.');
    assert.match(page.words(), /No passkey yet\?/);
    assert.match((await login(t, { [ASKED]: json({ passkey_only: true }) })).words(), /This application takes a passkey only\./);
    const bare = await login(t, { [ASKED]: json(ONLY) }, { way: 'password-only' });
    assert.deepEqual([bare.state(), PASSWORD.test(bare.html())], ['unsupported', false], 'a browser without passkeys is not sent to a password');
});

test('whoever signed in by password before that was known is asked for the passkey and goes on with the same ticket', async (t) => {
    const resumes = [problem('step-up', 403, { reason: 'passkey', detail: 'Words.' }), json({ location: 'https://app.example/cb' })];
    const page = await login(t, { [PAIR]: json({}), [START]: json({}), [FINISH]: json({}), [RESUME]: () => resumes.shift()() });
    await page.press(TYPED);
    assert.deepEqual([page.state(), PASSWORD.test(page.html()), /data-rests="true"[^>]*>Sign in with a passkey/.test(page.html()), page.led], ['passkey', false, true, []]);
    await page.press();
    assert.deepEqual(page.sent.filter(([path]) => path === RESUME).map(([, body]) => body), Array(2).fill(`{"ticket":"${TICKET}"}`));
    assert.deepEqual(page.led, ['https://app.example/cb']);
});

test('a browser without passkeys is told to use another one, also after the password', async (t) => {
    const page = await login(t, { [PAIR]: json({}), [RESUME]: problem('step-up', 403, { reason: 'passkey', detail: 'Words.' }) }, { way: 'password-only' });
    assert.deepEqual([page.state(), /aria-expanded="true"[^>]*>Use a password instead/.test(page.html())], ['password-only', true]);
    await page.press(TYPED);
    assert.deepEqual([page.state(), PASSWORD.test(page.html()), BUTTON.test(page.html())], ['unsupported', false, false]);
});

test('a password that was refused stays in its field, and its code does not', async (t) => {
    const answers = { [PAIR]: problem('rejected', 400) };
    const page = await login(t, answers);
    await page.press(TYPED);
    assert.deepEqual([page.state(), page.seen().drops, page.seen().next], ['unmatched', 'code', 'code']);
    answers[PAIR] = problem('busy', 503);
    await page.press(TYPED);
    assert.deepEqual([page.state(), page.seen().drops, page.seen().next], ['busy', 'both', 'password']);
    assert.doesNotMatch(JSON.stringify(page.seen()), /twelve chars|123456/);
});

test('the page says once that somebody signed out, and goes on for whoever is signed in when it is loaded again', async (t) => {
    const page = await login(t, { '/api/v1/account': json({}) }, { at: '?out' });
    assert.deepEqual([page.state(), location.href, page.paths(), page.went], ['out', 'https://sign-in.example/login', [], []]);
    await page.tab.load(entering);
    assert.deepEqual([page.paths(), page.went], [['/api/v1/account'], ['/']]);
    const bare = await login(t, {}, { at: '?out', way: 'password-only' });
    assert.deepEqual([bare.state(), bare.seen().able, bare.seen().open], ['out', false, true]);
});

test('a failure shows the reference of its answer, and nothing in its place without one', async (t) => {
    for (const [answer, want] of [[problem('server', 500, {}, { 'Ident-Request': 'abcdefghijkl' }), 'abcdefghijkl'], [problem('server', 500)], [problem('server', 500, {}, { 'Ident-Request': '<b>' })]]) {
        const page = await login(t, { [START]: answer });
        await page.press();
        assert.equal(page.state(), 'failed');
        assert.equal(/Reference: ([^ ]*)/.exec(page.words())?.[1], want);
    }
});

test('coming from /device warns before a password sign-in without asking about any application', async (t) => {
    const warning = /Some applications take a passkey only\. If this one does, you still need a passkey after you type the code\./;
    for (const [way, state] of [['ready', 'device'], ['password-only', 'password-only']]) {
        const page = await login(t, {}, { at: '?device', way });
        assert.deepEqual([page.state(), page.paths(), PASSWORD.test(page.html())], [state, ['/api/v1/account'], true]);
        assert.match(page.words(), warning);
    }
    const plain = await login(t, {}, { at: '' });
    assert.doesNotMatch(plain.words(), warning);
    const signed = await login(t, { '/api/v1/account': json({}) }, { at: '?device' });
    assert.deepEqual([signed.paths(), signed.went], [['/api/v1/account'], ['/device']]);
});

test('the page says each state but ready', async (t) => {
    const all = await states(t, 'login', entering, fixtures);
    for (const [state, said] of Object.entries(saysOf(all))) assert.equal(said === '', state === 'ready', `${state}: ${said}`);
    assert.match(wordsOf(draw(FIRST)), /^Use your account at this service\. Sign in with a passkey/, 'and the same words before its script has run');
});
