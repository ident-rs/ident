import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { fixtures, guide, message, pictured, texts, tiles } from '../fixtures/home.ts';
import { send } from '../script/api.ts';
import { blocksOf } from '../script/prose.ts';
import { plain, sizeOf } from '../script/picture.ts';
import { deviceOf, logoAt, logoOf, pictureAt, placeOf, sectionsOf, visiting } from '../script/tiles.ts';

const read = (file) => readFileSync(join(import.meta.dirname, '..', file), 'utf8');
const ME = 'GET /api/v1/account';
const LIST = 'GET /api/v1/services';
const [PHOTOS, BOOKS] = tiles;
const NONE = { write_up: '', sections: [] };
const GUIDE = `${LIST}/${PHOTOS.id}`;

const json = (body) => () => new Response(JSON.stringify(body));
const problem = (slug, status, headers) => () => new Response(JSON.stringify({ type: `https://ident.rs/problem/${slug}`, title: 'A title', status }), { status, headers });

const page = (t, answers = {}) => {
    const host = { [ME]: json({ id: 'id-ada', name: 'Ada Lovelace', role: 'admin' }), [LIST]: json({ services: tiles }), [GUIDE]: json(guide), ...answers };
    const seen = { sent: [], shown: [], people: [], went: [], last: null };
    t.mock.method(globalThis, 'fetch', async (path, { method, headers, body }) => {
        assert.deepEqual([headers, body], [method === 'GET' ? {} : { 'Ident-Account': 'id-ada' }, null]);
        seen.sent.push(`${method} ${path}`);
        return host[`${method} ${path}`]();
    });
    const show = (state, shown) => (seen.shown.push([state, ...Object.values(shown.fields).filter(Boolean)].join(' ')), seen.people.push(shown.me?.name ?? null), (seen.last = shown));
    return { ...visiting({ request: send, show, go: (to) => seen.went.push(to) }), seen };
};

test('each place that is opened is read, with the account', async (t) => {
    const lists = [tiles, [BOOKS]];
    const { open, seen } = page(t, { [LIST]: () => json({ services: lists.shift() })() });
    await open('');
    const me = { id: 'id-ada', name: 'Ada Lovelace', admin: true };
    assert.deepEqual([seen.shown, seen.last], [['loading', 'list'], { me, tiles, texts: NONE, reminders: [], guide: null, kept: false, as: null, fields: {} }]);
    await open(PHOTOS.id);
    assert.deepEqual(seen.last, { me, tiles, texts: NONE, reminders: [], guide, kept: false, as: null, fields: {} });
    await open('');
    assert.deepEqual(seen.last, { me, tiles: [BOOKS], texts: NONE, reminders: [], guide: null, kept: false, as: null, fields: {} });
    assert.deepEqual([seen.sent, seen.shown.slice(2)], [[ME, LIST, ME, GUIDE, ME, LIST], ['reading', 'guide', 'loading', 'list']]);
});

test('what is known of a place shows while it is read', async (t) => {
    const { open, seen } = page(t);
    await open('');
    void open(PHOTOS.id);
    assert.deepEqual([seen.last.tiles, seen.last.guide], [tiles, { ...PHOTOS, write_up: '', apps: [], pictures: [] }]);
    void open('');
    assert.deepEqual([seen.last.tiles, seen.last.guide], [tiles, null]);
});

test('the texts of the page come with the services, to somebody who sees none too, and stay for nobody else', async (t) => {
    const answers = [json({ services: tiles, ...texts }), json({ services: [], write_up: texts.write_up }), json({ services: tiles, sections: texts.sections }), problem('anonymous', 403)];
    const { open, seen } = page(t, { [LIST]: () => answers.shift()() });
    const read = [];
    for (let i = 0; i < 4; i++) {
        await open('');
        read.push([seen.shown.at(-1), seen.last.texts]);
    }
    assert.deepEqual(read, [['list', texts], ['empty', { ...texts, sections: [] }], ['list', { ...texts, write_up: '' }], ['signed-out', NONE]]);
});

test('a guide has its banner and its apps in the order and with the names of the answer', async (t) => {
    const { open, seen } = page(t, { [GUIDE]: json(pictured) });
    await open(PHOTOS.id);
    assert.deepEqual(seen.last.guide, pictured);
});

test('an app has its own logo where the service has the picture, or else that of the service', () => {
    const [own, lost, none] = pictured.apps;
    const small = pictured.pictures.find(({ id }) => id === own.logo);
    assert.deepEqual([own, lost, none].map((app) => logoOf(app, pictured)), [pictureAt(PHOTOS.id, small), logoAt(PHOTOS), logoAt(PHOTOS)]);
    const { logo, ...bare } = pictured;
    assert.deepEqual([own, lost, none].map((app) => logoOf(app, bare)), [pictureAt(PHOTOS.id, small), '', '']);
});

test('a page that another person signed in under shows that person', async (t) => {
    const people = [{ id: 'id-ada', name: 'Ada Lovelace', role: 'admin' }, { id: 'id-grace', name: 'Grace Hopper', role: 'member' }];
    const lists = [tiles, [BOOKS]];
    const { open, seen } = page(t, { [ME]: () => json(people.length > 1 ? people.shift() : people[0])(), [LIST]: () => json({ services: lists.shift() })(), [GUIDE]: problem('missing', 404) });
    await open('');
    await open(PHOTOS.id);
    assert.deepEqual([seen.shown.at(-1), seen.last.me, seen.last.tiles], ['missing', { id: 'id-grace', name: 'Grace Hopper', admin: false }, [BOOKS]]);
    // nobody while it is read again, so that nothing of the first person stands
    assert.deepEqual([seen.shown, seen.people], [['loading', 'list', 'reading', 'reading', 'missing'], [null, 'Ada Lovelace', 'Ada Lovelace', null, 'Grace Hopper']]);
});

test('a session that ended shows nothing of the person', async (t) => {
    const answers = [json({ id: 'id-ada', name: 'Ada Lovelace', role: 'admin' }), problem('anonymous', 403)];
    const { open, seen } = page(t, { [ME]: () => answers.shift()(), [GUIDE]: problem('anonymous', 403) });
    await open('');
    await open(PHOTOS.id);
    assert.deepEqual([seen.shown.at(-1), seen.last.me, seen.last.tiles, seen.went], ['signed-out', null, [], ['/login']]);
});

test('services stay for nobody whose account could not be read', async (t) => {
    for (const answer of [problem('busy', 503), json({})]) {
        const answers = [json({ id: 'id-ada', name: 'Ada Lovelace', role: 'admin' }), answer];
        const { open, seen } = page(t, { [ME]: () => answers.shift()() });
        await open('');
        await open(PHOTOS.id);
        assert.deepEqual([seen.last.me, seen.last.tiles], [null, []]);
    }
});

test('a guide that is opened by its address reads the services beside it', async (t) => {
    const { open, seen } = page(t);
    await open(PHOTOS.id);
    assert.deepEqual([seen.sent, seen.shown], [[ME, LIST, GUIDE], ['reading', 'guide']]);
    assert.deepEqual(seen.last.tiles, tiles);
});

test('a guide that comes after the person left it is not shown', async (t) => {
    const { promise, resolve } = Promise.withResolvers();
    const { open, seen } = page(t, { [GUIDE]: () => promise });
    await open('');
    const late = open(PHOTOS.id);
    await open('');
    resolve(json(guide)());
    await late;
    assert.deepEqual(seen.shown, ['loading', 'list', 'reading', 'loading', 'list']);
});

test('without a session the page leads to the sign-in', async (t) => {
    const refused = problem('anonymous', 403);
    const { open, seen } = page(t, { [ME]: refused, [LIST]: refused });
    await open('');
    assert.deepEqual([seen.shown, seen.went], [['loading', 'signed-out'], ['/login']]);
});

for (const [what, answer, want] of [
    ['no service', json({ services: [] }), 'empty'],
    ['a busy host', problem('busy', 503, { 'Retry-After': '1' }), 'busy 1'],
    ['a limit', problem('limited', 429, { 'Retry-After': '60' }), 'limited 60'],
    ['a fault of the host', problem('server', 500), 'failed'],
    ['no answer', () => Promise.reject(new TypeError('no network')), 'unreachable'],
    ['an address that runs', json({ services: [{ ...BOOKS, address: 'javascript:alert(1)' }] }), 'failed'],
    ['a tile that does not say whether it has a guide', json({ services: [{ ...BOOKS, guide: undefined }] }), 'failed'],
    ['an id that is a path', json({ services: [{ ...BOOKS, id: '../account' }] }), 'failed'],
    ['a logo that is a path', json({ services: [{ ...BOOKS, logo: '../../../account?a=bcde' }] }), 'failed'],
    ['an answer that is no list', json({}), 'failed'],
    ['a text that is none', json({ services: tiles, write_up: 1 }), 'failed'],
]) {
    test(`${what} is shown as ${want.split(' ')[0]}`, async (t) => {
        const { open, seen } = page(t, { [LIST]: answer });
        await open('');
        assert.deepEqual([seen.shown, seen.went], [['loading', want], []]);
    });
}

test('what could not be read is read again', async (t) => {
    const answers = [problem('busy', 503), json({ services: tiles })];
    const { open, again, seen } = page(t, { [LIST]: () => answers.shift()() });
    await open('');
    await again();
    assert.deepEqual(seen.shown, ['loading', 'busy', 'loading', 'list']);
});

for (const [what, answer, want] of [
    ['a service that is not there', problem('missing', 404), 'missing'],
    ['an app at an address that runs', json({ ...guide, apps: [{ ...guide.apps[0], link: 'javascript:alert(1)' }] }), 'failed'],
    ['an app for a device of no name', json({ ...guide, apps: [{ ...guide.apps[0], devices: ['toaster'] }] }), 'failed'],
    ['an app with a logo that is a path', json({ ...guide, apps: [{ ...guide.apps[0], logo: '../x' }] }), 'failed'],
    ['a banner that is a path', json({ ...guide, banner: '../x' }), 'failed'],
]) {
    test(`${what} is shown as ${want}`, async (t) => {
        const { open, seen } = page(t, { [GUIDE]: answer });
        await open(PHOTOS.id);
        assert.deepEqual([seen.shown, seen.last.guide], [['reading', want], null]);
    });
}

test('another logo has another address, and a service without one has none', () => {
    const [id, logo] = [BOOKS.id, 'x'.repeat(22)];
    assert.deepEqual([logoAt({ id, logo }), logoAt({ id })], [`/api/v1/services/${id}/logo?v=${logo}`, '']);
});

test('an address names the list, a guide or neither', () => {
    const at = (hash) => placeOf(`https://id.example/${hash}`);
    assert.deepEqual(['', '#', `#${PHOTOS.id}`].map(at), ['', '', PHOTOS.id]);
    for (const hash of ['#main', `#${PHOTOS.id}a`, `#/${PHOTOS.id.slice(1)}`, '#%2e%2e']) assert.equal(at(hash), null, hash);
});

test('the services stand under their headings in the order of the host', () => {
    const [one, two, three] = tiles;
    const under = (heading, tile) => ({ ...tile, heading });
    const names = sectionsOf([under('B', one), under('', two), under('A', three), under('B', two)]).map(([heading, own]) => [heading, own.map(({ name }) => name)]);
    assert.deepEqual(names, [['B', [one.name, two.name]], ['', [two.name]], ['A', [three.name]]]);
});

test('a device is guessed from what the browser says', () => {
    const MAC = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15';
    for (const [agent, touches, device] of [
        ['Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X)', 5, 'iphone'],
        [MAC, 5, 'iphone'],
        [MAC, 0, 'mac'],
        ['Mozilla/5.0 (Linux; Android 15; Pixel 9)', 5, 'android'],
        ['Mozilla/5.0 (Windows NT 10.0; Win64; x64)', 10, 'windows'],
        ['Mozilla/5.0 (X11; Linux x86_64)', 0, 'linux'],
        ['Mozilla/5.0 (X11; Linux x86_64)', 5, 'android'],
        ['Mozilla/5.0 (X11; CrOS x86_64 14541.0.0)', 0, null],
        ['', 0, null],
    ]) assert.equal(deviceOf(agent, touches), device, agent);
});

const text = (of) => ({ kind: 'text', text: of });
const link = (of) => ({ kind: 'a', text: of });
const line = (of) => blocksOf(of)[0].items[0];

test('a write-up is headings, lists and paragraphs that end at a blank line', () => {
    assert.deepEqual(blocksOf('One\ntwo\n\nthree\n## Four\n- a\n- b\n\n1. x\n2. y\n2. z\n7. w'), [
        { kind: 'p', start: 1, items: [[text('One\ntwo')]] },
        { kind: 'p', start: 1, items: [[text('three')]] },
        { kind: 'h2', start: 1, items: [[text('Four')]] },
        { kind: 'ul', start: 1, items: [[text('a')], [text('b')]] },
        { kind: 'ol', start: 1, items: [[text('x')], [text('y')]] },
        { kind: 'ol', start: 2, items: [[text('z')]] },
        { kind: 'ol', start: 7, items: [[text('w')]] },
    ]);
    assert.deepEqual(blocksOf(' \n\n'), []);
});

const PLAN = 'planplanplanplanplan-_';

test('a line that names a picture of the service is that picture, and one from elsewhere stays text', () => {
    const of = `Before\n![A [plan] of it](picture:${PLAN})\nafter\n1. x\n![](picture:${PLAN})\n2. y`;
    assert.deepEqual(blocksOf(of), [
        { kind: 'p', start: 1, items: [[text('Before')]] },
        { kind: 'img', id: PLAN, says: 'A [plan] of it' },
        { kind: 'p', start: 1, items: [[text('after')]] },
        { kind: 'ol', start: 1, items: [[text('x')]] },
        { kind: 'img', id: PLAN, says: '' },
        { kind: 'ol', start: 2, items: [[text('y')]] },
    ]);
    for (const other of [`see ![a](picture:${PLAN})`, `![a](picture:${PLAN}x)`, '![a](picture:../../x)', '![a](/api/v1/x)', '![a](data:image/png;base64,AA)']) assert.deepEqual(blocksOf(other), [{ kind: 'p', start: 1, items: [[text(other)]] }], other);
    assert.deepEqual(line('![a](https://a.example/x.png)'), [text('![a]('), link('https://a.example/x.png'), text(')')]);
});

test('a picture is drawn whole within the bounds, and only a drawing of lines larger than it is', () => {
    assert.deepEqual([sizeOf(4000, 3000, false), sizeOf(300, 200, false), sizeOf(300, 200, true), sizeOf(1000, 48000, false), sizeOf(90000, 1, false)], [[1600, 1200], [300, 200], [1600, 1067], [100, 4800], [1600, 1]]);
});

test('a JPEG is sent without what a camera or a browser writes beside it', () => {
    const [segment, scan] = [(marker, ...data) => [0xff, marker, 0, data.length + 2, ...data], [0xff, 0xda, 0, 3, 1, 7, 0xff, 0, 0xff, 0xd9]];
    const jpeg = [0xff, 0xd8, ...segment(0xe0, 1), ...segment(0xe1, 2, 3), ...segment(0xdb, 4), ...segment(0xfe, 5), ...segment(0xc0, 6), ...scan];
    assert.deepEqual([...Buffer.concat(plain(new Uint8Array(jpeg)))], [0xff, 0xd8, ...segment(0xdb, 4), ...segment(0xc0, 6), ...scan]);
    assert.throws(() => plain(new Uint8Array(jpeg.slice(0, 12))));
});

test('what is no mark stays the text it is', () => {
    for (const of of ['<img src=x onerror=alert(1)>', '# One', '##One', '-', '- ', '1.', '1.5 litres', '* a', '**', '****', '`', 'http://a.example', 'javascript:alert(1)', '[a](javascript:alert(1))', 'https://', 'https://...', 'https://:/', 'https://münchen.example/x', 'https://a.example/Fotos/Übersicht', 'https://a.example/a[1].pdf', 'https://münchen.example/?to=https://b.example', 'https://a.example"onclick="x', 'https://good.example@evil.example/', 'https://a:b@evil.example/']) assert.deepEqual(blocksOf(of), [{ kind: 'p', start: 1, items: [[text(of)]] }], of);
});

test('strong text, code and an address of https are pieces of a line', () => {
    assert.deepEqual(line('Type `a**b**` or **now**, at https://a.example/x?y=1.'), [text('Type '), { kind: 'code', text: 'a**b**' }, text(' or '), { kind: 'strong', text: 'now' }, text(', at '), link('https://a.example/x?y=1'), text('.')]);
    assert.deepEqual(line('(https://a.example/)'), [text('('), link('https://a.example/'), text(')')]);
    assert.deepEqual(line('https://a.example/b_(c)'), [link('https://a.example/b_(c)')]);
    assert.deepEqual(line('<https://a.example/x>, "https://a.example/@me".'), [text('<'), link('https://a.example/x'), text('>, "'), link('https://a.example/@me'), text('".')]);
});

test('a write-up of 8,000 characters is read at once, whatever is in it', () => {
    const slow = `https://a${'.'.repeat(4989)}(\n${'a\n'.repeat(1499)}`;
    const began = performance.now();
    for (const of of [slow, `https://a${'.'.repeat(7000)}(`, 'https://a.b('.repeat(660), `https://a${'('.repeat(7900)}`, '**a'.repeat(2600)]) assert.equal(blocksOf(of).length, 1);
    assert.ok(performance.now() - began < 2000);
});

test('the page has a text for each state that is not its content, and no script writes HTML', () => {
    const texts = [...(read('pages/home.html') + read('parts/proof.html')).matchAll(/<template id="say-([a-z-]+)">/g)].map((m) => m[1]);
    assert.deepEqual(['list', 'empty', 'guide', 'as', 'seen', 'prove', ...texts].sort(), Object.keys(fixtures).sort());
    for (const name of ['home', 'prose', 'tiles', 'say', 'large', 'reminders', 'seeing']) assert.doesNotMatch(read(`script/${name}.ts`), /innerHTML|outerHTML|insertAdjacentHTML|DOMParser|document\.write/);
});

const DISMISS = `DELETE /api/v1/reminders/${message.id}`;
const done = () => new Response(null, { status: 204 });
const reminded = (t, answers) => page(t, { [LIST]: json({ services: tiles, reminders: [message, { kind: 'one-passkey' }] }), ...answers });

test('a dismissed message goes once the host confirms it, or has it no more, and not before', async (t) => {
    for (const answer of [done, problem('missing', 404)]) {
        const { promise, resolve } = Promise.withResolvers();
        const { open, dismiss, seen } = reminded(t, { [DISMISS]: () => promise });
        await open('');
        const pressed = [dismiss(message.id), dismiss(message.id)];
        assert.deepEqual([seen.last.reminders.length, seen.shown], [2, ['loading', 'list']]);
        resolve(answer());
        await Promise.all(pressed);
        assert.deepEqual([seen.last.reminders, seen.shown.at(-1), seen.sent], [[{ kind: 'one-passkey' }], 'list', [ME, LIST, DISMISS]]);
        t.mock.restoreAll();
    }
});

test('a dismissal that is refused leaves the message and the list, and can be pressed again', async (t) => {
    const answers = [problem('busy', 503), problem('limited', 429, { 'Retry-After': '60' }), () => Promise.reject(new TypeError('no network')), problem('server', 500), done];
    const { open, dismiss, seen } = reminded(t, { [DISMISS]: () => answers.shift()() });
    await open('');
    for (const said of ['busy', 'limited 60', 'unreachable', 'failed']) {
        await dismiss(message.id);
        assert.deepEqual([seen.shown.at(-1), seen.last.kept, seen.last.tiles, seen.last.reminders.length], [said, true, tiles, 2]);
    }
    await dismiss(message.id);
    assert.deepEqual([seen.shown.at(-1), seen.last.kept, seen.last.reminders.length], ['list', false, 1]);
});

test('a dismissal under a session that is over or somebody else\'s reads the page again', async (t) => {
    const people = [{ id: 'id-ada', name: 'Ada Lovelace', role: 'admin' }, { id: 'id-grace', name: 'Grace Hopper', role: 'member' }];
    const lists = [{ services: tiles, reminders: [message] }, { services: [BOOKS] }];
    const { open, dismiss, seen } = page(t, { [ME]: () => json(people.shift())(), [LIST]: () => json(lists.shift())(), [DISMISS]: problem('anonymous', 403) });
    await open('');
    await dismiss(message.id);
    assert.deepEqual([seen.last.me.name, seen.last.tiles, seen.last.reminders], ['Grace Hopper', [BOOKS], []]);
});

test('a dismissal that is answered while a guide shows does not leave the guide', async (t) => {
    const { promise, resolve } = Promise.withResolvers();
    const { open, dismiss, seen } = reminded(t, { [DISMISS]: () => promise });
    await open('');
    const pressed = dismiss(message.id);
    await open(PHOTOS.id);
    resolve(done());
    await pressed;
    assert.deepEqual([seen.shown.at(-1), seen.last.guide], ['guide', guide]);
});
