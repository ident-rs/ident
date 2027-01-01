import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { build } from '../tools/build.mjs';
import { drawnIn, opened } from './dom.mjs';

const out = mkdtempSync(join(tmpdir(), 'ui-login.'));
await build(join(import.meta.dirname, '..'), out);
const html = (name) => readFileSync(join(out, `pages/${name}.html`), 'utf8');
const pages = Object.fromEntries(['login', 'setup', 'consent', 'device', 'link', 'recover', 'sign-out', 'account', 'home'].map((name) => [name, html(name)]));
rmSync(out, { recursive: true, force: true });

const ASKED = '/api/v1/login/application';
const START = '/api/v1/login/passkey/start';
const FINISH = '/api/v1/login/passkey';
const PAIR = '/api/v1/login/pair';
const RESUME = '/login/resume';
const TICKET = 'Az09-_'.repeat(8).slice(0, 43);
const ONLY = { client_name: 'Notes', passkey_only: true };
const json = (body, status = 200, headers = {}) => () => new Response(JSON.stringify(body), { status, headers });
const problem = (slug, status, more = {}, headers = {}) => json({ type: `https://ident.rs/problem/${slug}`, title: 'A title', status, ...more }, status, headers);
const settled = () => new Promise((done) => setTimeout(done, 20));
const at = (id) => document.getElementById(id);
const seen = (id) => at(id).checkVisibility();
/** What is in sight of a part. */
const read = (one) => (one.hidden ? '' : one.children.length === 0 ? one.textContent : one.childNodes.map((node) => node.data ?? read(node)).join('')).replace(/\s+/g, ' ').trim();
const greeting = () => read(at('login').querySelector('p'));

let nth = 0;
const login = async (answers, { hash = `#ticket=${TICKET}`, able = true } = {}) => {
    const went = [];
    const sent = [];
    class PublicKeyCredential {
        static parseRequestOptionsFromJSON(options) { return options; }
        toJSON() { return { made: 'assertion' }; }
    }
    Object.defineProperty(globalThis, 'navigator', { configurable: true, value: { userAgent: 'Safari/', cookieEnabled: true, credentials: { get: async () => new PublicKeyCredential() } } });
    Object.assign(globalThis, {
        PublicKeyCredential: able ? PublicKeyCredential : undefined,
        addEventListener() {},
        history: { state: null, replaceState() {} },
        location: Object.assign(new URL(`https://sign-in.example/login${hash}`), { assign: (to) => went.push(to), replace() {} }),
        fetch: async (path, { body }) => {
            sent.push([path, body]);
            return (answers[path] ?? problem('anonymous', 403))();
        },
    });
    opened(pages.login).documentElement.dataset.passwords = '';
    await import(`../script/login.ts?${nth++}`);
    await settled();
    return { went, sent, paths: () => sent.map(([path]) => path) };
};
const typed = async () => {
    for (const [id, value] of [['identifier', 'ada'], ['password', 'twelve chars'], ['code', '123456']]) at(id).value = value;
    at('enter').click();
    await settled();
};

test('the application behind a ticket is asked for once and named, its name as text and without what turns the writing around', async () => {
    const { sent } = await login({ [ASKED]: json({ client_name: '\u202E<b>Notes</b>' }) });
    assert.deepEqual(sent, [[ASKED, `{"ticket":"${TICKET}"}`]]);
    assert.equal(greeting(), 'Sign in to <b>Notes</b> with your account at this service.');
    assert.match(drawnIn(at('login').querySelector('p')), /<bdi><strong data-field="client">&lt;b&gt;Notes&lt;\/b&gt;<\/strong><\/bdi>/);
    assert.deepEqual(['only', 'none-yet', 'by-password'].map(seen), [false, false, true]);
});

test('without a name, an answer or a ticket the page reads as ever', async () => {
    for (const answer of [json({}), json({ client_name: 'a\nb' }), json({ client_name: '\u202E' }), json(null), problem('limited', 429), () => Promise.reject(new TypeError('no network'))]) {
        await login({ [ASKED]: answer });
        assert.equal(greeting(), 'Use your account at this service.');
        assert.deepEqual([seen('by-password'), at('alert').childNodes.length], [true, 0]);
    }
    const { paths } = await login({}, { hash: '' });
    assert.deepEqual([paths(), greeting()], [['/api/v1/account'], 'Use your account at this service.']);
});

test('a sign-in does not wait for the name', async () => {
    const { went, paths } = await login({ [ASKED]: () => new Promise(() => {}), [START]: json({}), [FINISH]: json({}), [RESUME]: json({ location: 'https://app.example/cb' }) });
    at('start').click();
    await settled();
    assert.deepEqual([paths(), went], [[ASKED, START, FINISH, RESUME], ['https://app.example/cb']]);
});

test('for an application that takes a passkey only no password is offered, and the page says why and what to do without one', async () => {
    await login({ [ASKED]: json(ONLY) });
    assert.deepEqual([seen('by-password'), seen('start'), at('start').getAttribute('aria-describedby'), read(at('only')), seen('none-yet')], [false, true, 'only', 'Notes takes a passkey only.', true]);
    await login({ [ASKED]: json({ passkey_only: true }) });
    assert.equal(read(at('only')), 'This application takes a passkey only.');
    await login({ [ASKED]: json(ONLY) }, { able: false });
    assert.deepEqual([at('alert').dataset.say, seen('by-password')], ['unsupported', false], 'a browser without passkeys is not sent to a password');
});

test('whoever signed in by password before that was known is asked for the passkey and goes on with the same ticket', async () => {
    const resumes = [problem('step-up', 403, { reason: 'passkey', detail: 'Words.' }), json({ location: 'https://app.example/cb' })];
    const { went, sent } = await login({ [PAIR]: json({}), [START]: json({}), [FINISH]: json({}), [RESUME]: () => resumes.shift()() });
    await typed();
    assert.deepEqual([at('status').dataset.say, seen('by-password'), document.activeElement.id, went], ['passkey', false, 'start', []]);
    at('start').click();
    await settled();
    assert.deepEqual(sent.filter(([path]) => path === RESUME).map(([, body]) => body), Array(2).fill(`{"ticket":"${TICKET}"}`));
    assert.deepEqual(went, ['https://app.example/cb']);
});

test('a browser without passkeys is told to use another one, also after the password', async () => {
    await login({ [PAIR]: json({}), [RESUME]: problem('step-up', 403, { reason: 'passkey', detail: 'Words.' }) }, { able: false });
    assert.deepEqual([at('alert').dataset.say, seen('by-password')], ['password-only', true]);
    await typed();
    assert.deepEqual([at('alert').dataset.say, seen('by-password'), seen('start')], ['unsupported', false, false]);
});

test('a failure shows the reference of its answer, and no place for one without it', async () => {
    const reference = () => at('alert').querySelector('[data-reference]');
    for (const [answer, want] of [[problem('server', 500, {}, { 'Ident-Request': 'abcdefghijkl' }), 'Reference: abcdefghijkl'], [problem('server', 500), ''], [problem('server', 500, {}, { 'Ident-Request': '<b>' }), '']]) {
        await login({ [START]: answer });
        at('start').click();
        await settled();
        assert.deepEqual([at('alert').dataset.say, read(reference())], ['failed', want]);
    }
});

test('each plain page has a place for the reference where it says that something went wrong', () => {
    for (const [name, page] of Object.entries(pages)) {
        opened(page);
        assert.equal(at('say-failed').content.querySelectorAll('[data-reference] [data-field="reference"]').length, 1, name);
    }
});

test('the setup page says how to get a new link wherever it asks for one', () => {
    opened(pages.setup);
    for (const state of ['cookieless', 'gone', 'ended', 'unkept', 'unseen', 'replaced']) assert.match(at(`say-${state}`).content.textContent, /new .*: run ident cloudflare deploy --new-link, or ask the person who gave you the link\.$/, state);
});
