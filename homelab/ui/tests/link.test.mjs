import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { post } from '../script/api.ts';
import * as setup from '../script/found.ts';
import * as link from '../script/redeem.ts';
import * as recover from '../script/regain.ts';
import { labelOf, standing } from '../script/ceremony.ts';

const REDEEM = '/api/v1/links/redeem';
const CODE = '/api/v1/recover/code';
const MAIL = '/api/v1/recover/email';
const START = '/api/v1/enrol/passkey/start';
const FINISH = '/api/v1/enrol/passkey/finish';
const OFFER = '/api/v1/enrol/pair/start';
const uri = (username) => `otpauth://totp/Ident%20demo:${username}?secret=JBSWY3DPEHPK3PXPJB&issuer=Ident%20demo`;
const LINK = `${'Az09-_'.repeat(4).slice(0, 22)}.${'Az09-_'.repeat(8).slice(0, 43)}`;
const TYPED = 'abcdef-012345 GHJKMN-pqrstv';
const MADE = { id: 'BBBB', type: 'public-key' };

const json = (body, status = 200) => () => new Response(JSON.stringify(body), { status });
const problem = (slug, status, headers) => () => new Response(JSON.stringify({ type: `https://ident.rs/problem/${slug}`, title: 'A title', status }), { status, headers });
const silent = () => Promise.reject(new TypeError('no network'));

const over = (t, answers) => {
    const seen = { sent: [], marked: [], shown: [], made: 0 };
    t.mock.method(globalThis, 'fetch', async (path, { body }) => {
        seen.sent.push([path, JSON.parse(body)]);
        return answers[path]();
    });
    const ports = {
        known: '',
        request: post,
        credentials: async () => (seen.made++, MADE),
        mark: (wrong) => seen.marked.push(wrong),
        asked: () => seen.shown.some((said) => /^founded .* yes$/.test(said)),
        keep: () => false,
        show: (state, fields = {}) => seen.shown.push([state, ...Object.values(fields).filter(Boolean)].join(' ')),
    };
    return { seen, ports };
};

const opened = (t, href) => {
    class Template {
        content = { querySelectorAll: () => [] };
    }
    const nodes = new Map();
    const node = (id) => {
        const listeners = {};
        const slot = { dataset: { field: 'username' } };
        const made = Object.assign(id.startsWith('say-') ? new Template() : {}, { listeners, dataset: {}, addEventListener: (type, heard) => (listeners[type] = heard) });
        for (const name of ['setAttribute', 'removeAttribute', 'replaceChildren', 'focus', 'blur']) made[name] = () => {};
        made.slot = slot;
        made.querySelectorAll = () => (id === 'whose' ? [slot] : []);
        made.querySelector = () => made.querySelectorAll()[0] ?? null;
        return made;
    };
    const byId = (id) => nodes.get(id) ?? nodes.set(id, node(id)).get(id);
    const heard = [];
    // a fragment that is followed or pasted makes an entry of the history with no state
    byId.follow = (hash) => {
        location.hash = hash;
        history.state = null;
        for (const type of ['popstate', 'hashchange']) for (const [to, run] of heard) if (to === type) run({});
    };
    byId.unload = () => {
        heard.length = 0;
        delete byId('main').dataset.view;
        byId('whose').slot.textContent = '';
    };
    const world = {
        HTMLTemplateElement: Template,
        PublicKeyCredential: class { static parseCreationOptionsFromJSON() {} toJSON() {} },
        addEventListener: (...listener) => heard.push(listener),
        document: { documentElement: { dataset: {} }, getElementById: byId, querySelector: () => null, querySelectorAll: () => [], importNode: (content) => content },
        history: { state: null, replaceState: (state, _, to = '') => ((history.state = state), to !== '' && (location.href = new URL(to, location.href).href)) },
        location: Object.assign(new URL(href), { reload: () => {} }),
    };
    const before = Object.keys(world).map((name) => [name, Object.getOwnPropertyDescriptor(globalThis, name)]);
    t.after(() => before.forEach(([name, was]) => (was ? Object.defineProperty(globalThis, name, was) : delete globalThis[name])));
    for (const [name, value] of Object.entries(world)) Object.defineProperty(globalThis, name, { value, configurable: true });
    return byId;
};

test('the link page redeems its link as it loads, and keeps it in the address until the enrolment is done', async (t) => {
    const { seen } = over(t, { [REDEEM]: json({ username: 'ada' }) });
    const byId = opened(t, `https://id.example/link#${LINK}`);
    const { show } = await import('../script/link.ts');
    assert.equal(byId('main').dataset.view, 'passkey');
    await new Promise(setImmediate);
    assert.deepEqual([seen.sent, location.hash], [[[REDEEM, { token: LINK }]], `#${LINK}`]);
    assert.deepEqual([byId('whose').slot.textContent, byId('whose').hidden, byId('older').hidden], ['ada', false, true]);
    assert.equal(byId('until').hidden, true);
    show('ended');
    assert.equal(location.hash, `#${LINK}`);
    show('done');
    assert.deepEqual([location.href, history.state], ['https://id.example/link', null]);
});

test('the link of another device offers no password, asks for no new recovery codes, and stops where only a password would do', async (t) => {
    over(t, { [REDEEM]: json({ username: 'ada', device: true, until: 1_790_000_000 }) });
    const byId = opened(t, `https://id.example/link#${LINK}`);
    byId('adding').dataset.heading = 'Add this device';
    const words = ['other', 'device'].map((cause) => ({ dataset: { cause } }));
    document.querySelectorAll = (selector) => (selector === 'template' ? [{ content: { querySelectorAll: () => words } }] : []);
    await import('../script/link.ts?device');
    await new Promise(setImmediate);
    assert.deepEqual([byId('by-password').hidden, byId('main').dataset.view, words.map(({ hidden }) => hidden)], [true, 'passkey', [true, false]]);
    assert.deepEqual([document.title, byId('until').hidden], ['Add this device', false]);
    document.documentElement.dataset.passwords = '';
    delete PublicKeyCredential.parseCreationOptionsFromJSON;
    const { show } = await import('../script/link.ts?bare');
    show('founded', { username: 'ada', device: 'yes' });
    assert.equal(byId('alert').dataset.say, 'unsupported');
});

test('the sign-in page says once that somebody signed out, and goes on for whoever is signed in when it is loaded again', async (t) => {
    const asked = t.mock.method(globalThis, 'fetch', json({}));
    const byId = opened(t, 'https://id.example/login?out');
    const went = [];
    location.replace = (to) => went.push(to);
    PublicKeyCredential.parseRequestOptionsFromJSON = () => {};
    await import('../script/login.ts');
    await new Promise(setImmediate);
    assert.deepEqual([byId('status').dataset.say, location.href, asked.mock.callCount(), went], ['out', 'https://id.example/login', 0, []]);
    await import('../script/login.ts?again');
    await new Promise(setImmediate);
    assert.deepEqual([asked.mock.calls.map(({ arguments: [path] }) => path), went], [['/api/v1/account'], ['/']]);
});

test('a password that was refused stays in its field, and its code does not', async (t) => {
    let answer = problem('rejected', 400);
    t.mock.method(globalThis, 'fetch', async () => answer());
    const byId = opened(t, 'https://id.example/login?out');
    document.querySelectorAll = (selector) => (selector === '[data-secret]' ? [byId('password'), byId('code')] : []);
    PublicKeyCredential.parseRequestOptionsFromJSON = () => {};
    await import('../script/login.ts?refused');
    const tried = async () => {
        Object.assign(byId('identifier'), { value: 'ada' });
        Object.assign(byId('password'), { value: 'correct horse battery' });
        Object.assign(byId('code'), { value: '123456' });
        byId('pair').listeners.submit({ preventDefault: () => {} });
        await new Promise(setImmediate);
        return [byId('alert').dataset.say, byId('password').value, byId('code').value];
    };
    assert.deepEqual(await tried(), ['unmatched', 'correct horse battery', '']);
    answer = problem('busy', 503);
    assert.deepEqual(await tried(), ['busy', '', '']);
});

test('a sign-out is said in a browser without passkeys too', async (t) => {
    const byId = opened(t, 'https://id.example/login?out');
    document.documentElement.dataset.passwords = '';
    delete PublicKeyCredential.parseCreationOptionsFromJSON;
    await import('../script/login.ts?without');
    assert.deepEqual([byId('status').dataset.say, byId('by-passkey').hidden, byId('by-password').open], ['out', true, true]);
});

test('a link page without its link shows no form and sends nothing', async (t) => {
    const { seen } = over(t, {});
    const byId = opened(t, `https://id.example/link#${LINK.slice(1)}`);
    await import('../script/link.ts?without');
    assert.deepEqual([byId('main').dataset.view, byId('alert').dataset.say, seen.sent], ['none', 'unlinked', []]);
});

test('a link in a browser without cookies is not redeemed, and shows no form', async (t) => {
    const { seen } = over(t, {});
    const byId = opened(t, `https://id.example/link#${LINK}`);
    const agent = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
    t.after(() => Object.defineProperty(globalThis, 'navigator', agent));
    Object.defineProperty(globalThis, 'navigator', { value: { userAgent: '', cookieEnabled: false }, configurable: true });
    await import('../script/link.ts?cookieless');
    assert.deepEqual([byId('main').dataset.view, byId('alert').dataset.say, seen.sent], ['none', 'cookieless', []]);
});

test('a link leads to a passkey, with codes only when some are issued', async (t) => {
    for (const [body, want] of [[{ codes: ['AAAAAA', 'BBBBBB'] }, 'codes AAAAAA BBBBBB'], [{}, 'done']]) {
        const { seen, ports } = over(t, { [REDEEM]: json({ username: 'ada' }), [START]: json({ user: { name: 'ada' } }), [FINISH]: json(body) });
        const { redeem, passkey } = link.redeeming(LINK, ports);
        await redeem();
        await passkey('Phone');
        assert.deepEqual(seen.sent, [[REDEEM, { token: LINK }], [START, {}], [FINISH, { label: 'Phone', response: MADE }]]);
        assert.deepEqual(seen.shown, ['founded ada', 'waiting', 'checking', want]);
    }
});

test('the end of a recovery says what the person chose by then, and the page what became of the older ways', async (t) => {
    const codes = ['AAAAAA', 'BBBBBB'];
    for (const [older, want] of [
        [{ kept: false, passkeys: 2, pair: true }, 'removed passkeys both password'],
        [{ kept: true, passkeys: 1, pair: false }, 'kept passkeys'],
        [{ kept: false, passkeys: 0, pair: true }, 'removed password'],
        [{ kept: true, passkeys: 0, pair: false }, 'none'],
        [undefined, ''],
    ]) {
        for (const kept of [false, true]) {
            const { seen, ports } = over(t, { [REDEEM]: json({ username: 'ada', recovery: true }), [START]: json({ user: { name: 'ada' } }), [FINISH]: json({ codes, older }), '/api/v1/enrol/pair/finish': json({ codes, older }) });
            let keeps = !kept;
            const { redeem, passkey, code } = link.redeeming(LINK, { ...ports, keep: () => keeps, credentials: async () => ((keeps = kept), MADE) });
            await redeem();
            await passkey('Phone');
            await code('123456');
            const said = kept ? { keep: true } : {};
            assert.deepEqual(seen.sent.slice(2), [[FINISH, { label: 'Phone', response: MADE, ...said }], ['/api/v1/enrol/pair/finish', { code: '123456', ...said }]]);
            const end = ['codes', ...codes, want].filter(Boolean).join(' ');
            assert.deepEqual(seen.shown, ['founded ada yes', 'waiting', 'checking', end, 'checking', end]);
        }
    }
});

test('a press before the link is redeemed waits for that, and one after its 15 minutes redeems it again', async (t) => {
    t.mock.timers.enable({ apis: ['Date'], now: 1_000_000 });
    let answer = json({ username: 'ada' });
    const { seen, ports } = over(t, { [REDEEM]: () => answer(), [START]: problem('busy', 503) });
    const { redeem, passkey } = link.redeeming(LINK, ports);
    const paths = () => seen.sent.splice(0).map(([path]) => path);
    await Promise.all([redeem(), passkey('Phone')]);
    assert.deepEqual(paths(), [REDEEM, START]);
    await passkey('Phone');
    assert.deepEqual(paths(), [START]);
    t.mock.timers.tick(15 * 60_000);
    await passkey('Phone');
    assert.deepEqual(paths(), [REDEEM, START]);
    t.mock.timers.tick(15 * 60_000);
    answer = problem('gone', 410);
    await passkey('Phone');
    assert.deepEqual([paths(), seen.shown.at(-1)], [[REDEEM], 'gone']);
});

test('a press that waited for the link stops at a question about the older ways that nobody has seen yet', async (t) => {
    let answer = json({ username: 'ada', recovery: true });
    const { seen, ports } = over(t, { [REDEEM]: () => answer(), [START]: problem('busy', 503), [OFFER]: problem('busy', 503) });
    const paths = () => seen.sent.splice(0).map(([path]) => path);
    for (const [press, path] of [['passkey', START], ['password', OFFER]]) {
        seen.shown.length = 0;
        const page = link.redeeming(LINK, ports);
        await Promise.all([page.redeem(), page[press]('correct horse battery')]);
        assert.deepEqual([paths(), seen.shown.at(-1)], [[REDEEM], 'founded ada yes']);
        await page[press]('correct horse battery');
        assert.deepEqual(paths(), [path]);
    }
    seen.shown.length = 0;
    answer = silent;
    const { redeem, passkey } = link.redeeming(LINK, ports);
    await redeem();
    answer = json({ username: 'ada', recovery: true });
    await passkey('Phone');
    assert.deepEqual([paths(), seen.shown.at(-1)], [[REDEEM, REDEEM], 'founded ada yes']);
});

test('a passkey that was made when the enrolment was over is said to be of no use', async (t) => {
    const { seen, ports } = over(t, { [REDEEM]: json({ username: 'ada' }), [START]: json({ user: { name: 'ada' } }), [FINISH]: problem('gone', 410) });
    await link.redeeming(LINK, ports).passkey('Phone');
    assert.equal(seen.shown.at(-1), 'unkept');
});

test('a page says how a browser goes on that may make no passkey', () => {
    const phone = (rest) => ({ userAgent: `Mozilla/5.0 (iPhone; CPU iPhone OS 19_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) ${rest}` });
    const browser = phone('Version/19.0 Mobile/15E148 Safari/604.1');
    const app = phone('Mobile/15E148');
    const view = { userAgent: 'Mozilla/5.0 (Linux; Android 16; Pixel 9; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/140.0 Mobile Safari/537.36' };
    assert.deepEqual([browser, app, { ...app, standalone: true }, view].map((agent) => standing(true, true, agent)), ['ready', 'inside', 'ready', 'inside']);
    assert.deepEqual([true, false].map((passwords) => standing(false, passwords, app)), ['password-only', 'unsupported']);
    assert.deepEqual([true, false].map((cookieEnabled) => standing(true, true, { ...browser, cookieEnabled })), ['ready', 'cookieless']);
});

test('a passkey is first named after the device that makes it', () => {
    const named = (userAgent, maxTouchPoints = 0) => labelOf({ userAgent, maxTouchPoints });
    assert.deepEqual(
        [named('Mozilla/5.0 (Linux; Android 16; Pixel 9)', 5), named('Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)'), named('Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)', 5), named('Mozilla/5.0 (Windows NT 10.0)', 10), named('')],
        ['My Android device', 'My Mac', 'My iPad', 'My Windows computer', 'My passkey'],
    );
});

test('a recovery whose mail could not be queued is done, however it ends', async (t) => {
    const lost = problem('unavailable', 503);
    const { seen, ports } = over(t, { [REDEEM]: json({ username: 'ada' }), [START]: json({ user: { name: 'ada' } }), [FINISH]: lost, '/api/v1/enrol/pair/finish': lost });
    const { redeem, passkey, code } = link.redeeming(LINK, ports);
    await redeem();
    await passkey('Phone');
    assert.equal(seen.shown.at(-1), 'unmailed');
    await code('123456');
    assert.equal(seen.shown.at(-1), 'unmailed');
});

test('a last step whose answer is lost, and is over at the next press, leaves codes that nobody saw', async (t) => {
    const over410 = problem('gone', 410);
    let start = json({ user: { name: 'ada' } });
    const { seen, ports } = over(t, { [REDEEM]: json({ username: 'ada' }), [START]: () => start(), [FINISH]: silent, '/api/v1/enrol/pair/finish': silent });
    const { redeem, passkey, code } = link.redeeming(LINK, ports);
    await redeem();
    await code('123456');
    assert.equal(seen.shown.at(-1), 'lost');
    await passkey('Phone');
    assert.equal(seen.shown.at(-1), 'lost');
    start = over410;
    await passkey('Phone');
    assert.equal(seen.shown.at(-1), 'unseen');
});

for (const [what, answer, redeemed, regained, mailed] of [
    ['gone', problem('gone', 410), 'gone', 'failed', 'failed'],
    ['rejected', problem('rejected', 400), 'failed', 'unmatched', 'failed'],
    ['malformed', problem('malformed', 400), 'gone', 'unmatched', 'failed'],
    ['busy', problem('busy', 503, { 'Retry-After': '1' }), 'busy 1', 'busy 1', 'busy 1'],
    ['limited', problem('limited', 429, { 'Retry-After': '60' }), 'limited 60', 'limited 60', 'limited 60'],
    ['a refused origin', problem('origin', 403), 'failed', 'failed', 'failed'],
    ['nothing', silent, 'unreachable', 'unreachable', 'unreachable'],
]) {
    test(`a link, a recovery code and a request for a mail answered with ${what} say so, and can be sent again`, async (t) => {
        const { seen, ports } = over(t, { [REDEEM]: answer, [CODE]: answer, [MAIL]: answer });
        const { redeem } = link.redeeming(LINK, ports);
        const { regain, mail } = recover.regaining(ports);
        for (const [press, want, first = ['sending']] of [[redeem, redeemed, []], [() => regain('ada', TYPED), regained], [() => mail('ada@id.example'), mailed]]) {
            await press();
            await press();
            assert.deepEqual(seen.shown.splice(0), [...first, want, ...first, want]);
            const [one, other] = seen.sent.splice(0);
            assert.deepEqual(other, one);
        }
    });
}

test('a recovery code opens the steps, however it is grouped', async (t) => {
    const { seen, ports } = over(t, { [CODE]: json({ username: 'ada' }) });
    await recover.regaining(ports).regain(' ada@ID.example ', TYPED);
    assert.deepEqual([seen.sent, seen.shown], [[[CODE, { identifier: 'ada@id.example', code: 'abcdef012345GHJKMNpqrstv' }]], ['sending', 'founded ada']]);
});

test('an enrolment that another tab replaced ends the steps before anything is set', async (t) => {
    const answers = { [REDEEM]: json({ username: 'ada' }), [CODE]: json({ username: 'ada' }), [START]: json({ user: { name: 'grace' } }), [OFFER]: json({ uri: uri('grace') }) };
    for (const [press, path, doing] of [['passkey', START, 'waiting'], ['password', OFFER, 'checking']]) {
        for (const open of [
            (ports) => [link.redeeming(LINK, ports), (page) => page.redeem()],
            (ports) => [recover.regaining(ports), (page) => page.regain('ada', TYPED)],
            (ports) => [recover.regaining({ ...ports, known: 'ada' }), async () => {}],
        ]) {
            const { seen, ports } = over(t, answers);
            const [page, opens] = open(ports);
            await opens(page);
            seen.sent.length = 0;
            await page[press]('correct horse battery');
            assert.deepEqual([seen.sent.map(([to]) => to), seen.shown.slice(-2), seen.made], [[path], [doing, 'replaced'], 0]);
        }
    }
});

test('a page that was not told whose enrolment is open shows it before a passkey or a key', async (t) => {
    const { seen, ports } = over(t, { [START]: json({ user: { name: 'grace' } }), [FINISH]: json({}), [OFFER]: json({ uri: uri('grace') }) });
    await link.redeeming(null, { ...ports, credentials: async () => (seen.shown.push('device'), MADE) }).passkey('Phone');
    assert.deepEqual(seen.shown.splice(0), ['waiting', 'waiting grace', 'device', 'checking', 'done']);
    await link.redeeming(null, ports).password('correct horse battery');
    assert.deepEqual(seen.shown, ['checking', 'checking grace', `key JBSW Y3DP EHPK 3PXP JB ${uri('grace')}`]);
});

test('a start that names nobody goes no further', async (t) => {
    const { seen, ports } = over(t, { [START]: json({}) });
    await link.redeeming(null, ports).passkey('Phone');
    assert.deepEqual([seen.shown, seen.made], [['waiting', 'failed'], 0]);
});

test('a recovery page loaded again goes on with the steps a code opened, also after the skip link', async (t) => {
    const { seen } = over(t, { [CODE]: json({ username: 'ada', recovery: true }), '/api/v1/enrol/pair/finish': json({}) });
    const byId = opened(t, 'https://id.example/recover');
    Object.assign(byId('older'), { hidden: true });
    byId('identifier').value = 'ada';
    byId('recovery-code').value = TYPED;
    await import('../script/recover.ts');
    assert.equal(byId('main').dataset.view, 'start');
    byId('by-code').listeners.submit({ preventDefault: () => {} });
    await new Promise(setImmediate);
    assert.deepEqual([byId('main').dataset.view, byId('remove').checked], ['passkey', true]);
    byId('remove').checked = false;
    byId('remove').listeners.change();

    byId.follow('#main');
    byId.unload();
    byId('older').hidden = true;
    byId('remove').checked = true;
    await import('../script/recover.ts?again');
    assert.deepEqual([seen.sent.length, byId('main').dataset.view, byId('whose').slot.textContent, byId('older').hidden, byId('remove').checked], [1, 'passkey', 'ada', false, false]);
    byId('otp').value = '123456';
    byId('confirming').listeners.submit({ preventDefault: () => {} });
    await new Promise(setImmediate);
    assert.deepEqual(seen.sent.at(-1), ['/api/v1/enrol/pair/finish', { code: '123456', keep: true }]);
});

test('a recovery without the cookie begins anew when the page is loaded again, since its code is spent', async (t) => {
    const { seen } = over(t, { [CODE]: json({ username: 'ada', recovery: true }), [START]: problem('cookieless', 400) });
    const byId = opened(t, 'https://id.example/recover');
    byId('identifier').value = 'ada';
    byId('recovery-code').value = TYPED;
    await import('../script/recover.ts?cookieless');
    byId('by-code').listeners.submit({ preventDefault: () => {} });
    await new Promise(setImmediate);
    assert.equal(history.state.username, 'ada');
    byId('passkey').listeners.submit({ preventDefault: () => {} });
    await new Promise(setImmediate);
    assert.deepEqual([seen.sent.at(-1)[0], byId('main').dataset.view, byId('alert').dataset.say, history.state], [START, 'none', 'cookieless', null]);

    byId.follow('#main');
    byId.unload();
    await import('../script/recover.ts?cookieless-again');
    assert.deepEqual([seen.sent.length, byId('main').dataset.view], [2, 'start']);
});

test('a link page without the cookie keeps its choice while the address has the link, and names nobody without it', async (t) => {
    over(t, { [REDEEM]: json({ username: 'ada', recovery: true }), [START]: problem('cookieless', 400) });
    const byId = opened(t, `https://id.example/link#${LINK}`);
    const press = async (name) => {
        byId.unload();
        await import(`../script/link.ts?${name}`);
        await new Promise(setImmediate);
        byId('passkey').listeners.submit({ preventDefault: () => {} });
        await new Promise(setImmediate);
        assert.equal(byId('alert').dataset.say, 'cookieless');
    };
    await press('sent-none');
    assert.deepEqual([location.hash, history.state], [`#${LINK}`, { username: 'ada', recovery: true, keep: false }]);
    byId.follow('#main');
    await press('sent-none-again');
    assert.equal(history.state, null);
});

test('a link page keeps the name after the skip link, sees that its enrolment was replaced, and starts anew with another link', async (t) => {
    let username = 'ada';
    const { seen } = over(t, { [REDEEM]: () => json({ username })(), [OFFER]: json({ uri: uri('grace') }) });
    const byId = opened(t, `https://id.example/link#${LINK}`);
    const load = async (name) => {
        byId.unload();
        await import(`../script/link.ts?${name}`);
        await new Promise(setImmediate);
    };
    await load('first');
    byId.follow('#main');
    await load('second');
    assert.deepEqual([seen.sent.length, byId('main').dataset.view, byId('whose').slot.textContent], [1, 'passkey', 'ada']);

    byId('password').value = 'correct horse battery';
    byId('pair').listeners.submit({ preventDefault: () => {} });
    await new Promise(setImmediate);
    assert.deepEqual([seen.sent.at(-1)[0], byId('main').dataset.view, byId('whose').slot.textContent], [OFFER, 'over', 'ada']);

    byId.follow(`#${LINK}`);
    assert.equal(history.state, null);
    username = 'eve';
    await load('third');
    assert.deepEqual([byId('main').dataset.view, byId('whose').slot.textContent], ['passkey', 'eve']);
});

test('a link page loaded again keeps the choice for its account, and another account is asked anew', async (t) => {
    let username = 'ada';
    over(t, { [REDEEM]: () => json({ username, recovery: true })() });
    const byId = opened(t, `https://id.example/link#${LINK}`);
    const load = async (name) => {
        byId.unload();
        byId('remove').checked = true;
        await import(`../script/link.ts?${name}`);
        await new Promise(setImmediate);
        return byId('remove').checked;
    };
    assert.equal(await load('asks'), true);
    byId('remove').checked = false;
    byId('remove').listeners.change();
    assert.equal(await load('asks-again'), false);
    username = 'eve';
    assert.equal(await load('asks-another'), true);
});

test('a mail that is asked for has one answer', async (t) => {
    const { seen, ports } = over(t, { [MAIL]: json({}, 202) });
    await recover.regaining(ports).mail(' ada@ID.example ');
    assert.deepEqual([seen.sent, seen.shown], [[[MAIL, { email: 'ada@id.example' }]], ['sending', 'mailed']]);
});

test('a recovery that lacks something is marked and not sent', async (t) => {
    const { seen, ports } = over(t, {});
    const { regain, mail } = recover.regaining(ports);
    await regain(' ', TYPED.slice(1));
    await regain('ada', TYPED.replace('a', 'u'));
    await mail('ada');
    assert.deepEqual(seen, { sent: [], marked: [['identifier', 'recovery-code'], ['recovery-code'], ['email']], shown: ['check', 'check', 'check'], made: 0 });
});

test('a link is an id, a dot and a secret, and the whole fragment', () => {
    const at = 'https://id.example/link';
    assert.equal(link.linkOf(`${at}#${LINK}`), LINK);
    for (const rest of ['', '#', `#token=${LINK}`, `#${LINK}A`, `#${LINK.slice(1)}`, `#${LINK.replace('.', '')}`, `?${LINK}`]) assert.equal(link.linkOf(at + rest), null, rest);
});

for (const [name, first, { VIEWS }] of [['setup', 'names', setup], ['link', 'ready', link], ['recover', 'ready', recover]]) {
    test(`the ${name} page has a text for each state but those that only open a part, and a part for each view`, async () => {
        const text = ['pages/' + name, 'parts/enrolment', 'parts/key', 'parts/codes'].map((file) => readFileSync(join(import.meta.dirname, '..', `${file}.html`), 'utf8')).join('');
        const { fixtures } = await import(`../fixtures/${name}.ts`);
        const found = (pattern) => [...text.matchAll(pattern)].map((m) => m[1]).sort();
        const silent = [first, 'founded', 'key', ...(name === 'recover' ? ['mailed'] : [])];
        assert.deepEqual([...silent, ...found(/<template id="say-([a-z-]+)">/g)].sort(), Object.keys(fixtures).sort());
        assert.deepEqual([...found(/ data-part="([a-z]+)"/g), 'none'].sort(), [...new Set(Object.values(VIEWS))].sort());
    });
}
