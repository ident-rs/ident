import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, test } from 'node:test';
import { pathToFileURL } from 'node:url';
import { fixtures as accounts } from '../fixtures/account.ts';
import { fixtures as people } from '../fixtures/admin.ts';
import { fixtures as applications } from '../fixtures/applications.ts';
import { fixtures as services } from '../fixtures/services.ts';
import { send } from '../script/api.ts';
import { placeOf as groupPlaceOf } from '../script/grouped.ts';
import { grouping } from '../script/grouping.ts';
import { logging } from '../script/logging.ts';
import { seenOf as ownSeen } from '../script/owned.ts';
import { opened } from './dom.mjs';
import { drawn, parts } from './drawn.mjs';
import { host as groupsHost } from './groups-host.mjs';
import { host as historyHost } from './history-host.mjs';

const ui = join(import.meta.dirname, '..');
const packages = join(ui, 'node_modules');
const css = readFileSync(join(ui, 'style/base.css'), 'utf8');

const scratch = mkdtempSync(join(tmpdir(), 'ui-a11y.'));
after(() => rmSync(scratch, { recursive: true, force: true }));
const { rolldown } = await import(pathToFileURL(join(packages, 'rolldown/dist/index.mjs')));
const skipBundle = await rolldown({
    input: 'skip',
    cwd: ui,
    platform: 'node',
    tsconfig: false,
    resolve: { modules: [packages] },
    transform: { jsx: { runtime: 'automatic', importSource: 'react' } },
    onLog: () => {},
    plugins: [{
        name: 'skip',
        resolveId: (id) => (id === 'skip' ? id : null),
        load: (id) => (id === 'skip' ? `export { wireSkip } from '${ui}/components/begin.tsx';` : null),
    }],
});
await skipBundle.write({ dir: scratch, format: 'es', entryFileNames: 'skip.mjs' });
await skipBundle.close();
const { wireSkip } = await import(pathToFileURL(join(scratch, 'skip.mjs')));

const { restoredFrom, afterChosen, repeatingTarget, List, Tiles, Frame, Day, blocks, Editor, markup } = await parts('a11y', [
    'components/box.tsx',
    'components/dialog.tsx',
    'components/many.tsx',
    'components/list.tsx',
    'components/tiles.tsx',
    'components/frame.tsx',
    'components/field.tsx',
    'components/prose.tsx',
    'components/editor.tsx',
]);

test('activating the skip link focuses #main without clobbering the hash fragment', () => {
    const doc = opened('<a class="skip" href="#main">Skip to the content</a><main id="main" tabindex="-1"><h1>People</h1></main>');
    wireSkip();
    const skip = doc.querySelector('a.skip');
    const prevented = !skip.dispatchEvent({ type: 'click', detail: 1 });
    assert.equal(prevented, true);
    assert.equal(doc.activeElement, doc.getElementById('main'));
});

test('navigating to #main keeps an open group open', async (t) => {
    assert.equal(groupPlaceOf('https://id.example/groups#main'), null);
    const own = groupsHost();
    let last = null;
    t.mock.method(globalThis, 'fetch', async (path, { method, body }) => {
        const { status, body: text, headers } = own.answer(method, path, body && JSON.parse(body));
        return new Response(text === undefined ? null : JSON.stringify(text), { status, headers });
    });
    const presses = grouping({ request: send, asserted: async () => ({}), draw: (shown) => (last = shown), go: () => {}, at: () => {} });
    presses.open('https://id.example/groups#group=choir');
    await presses.load();
    assert.equal(last.open, 'choir');
    presses.open('https://id.example/groups#main');
    assert.equal(last.open, 'choir');
});

test('navigating to #main keeps active history filters and open entry without refetching', async (t) => {
    const own = historyHost();
    let last = null;
    const sent = [];
    t.mock.method(globalThis, 'fetch', async (path, { method, body }) => {
        sent.push(`${method} ${path}`);
        const { status, body: text, headers } = own.answer(method, path, body && JSON.parse(body));
        return new Response(text === undefined ? null : JSON.stringify(text), { status, headers });
    });
    const presses = logging({ request: send, asserted: async () => ({}), draw: (shown) => (last = shown), go: () => {}, at: () => {}, copy: async () => {}, save: () => {} });
    presses.open('https://id.example/history#entry=54&kind=group&thing=choir');
    await presses.load();
    const before = sent.length;
    presses.open('https://id.example/history#main');
    assert.deepEqual([last.open, last.filter.kind, last.filter.thing, sent.length], [54, 'group', 'choir', before]);
});

test('tables with row checkboxes use <th scope="col"> in <thead>, never <td>', () => {
    const html = markup(List, {
        label: 'List',
        rows: [{ id: 'a', name: 'Alpha' }],
        id: (one) => one.id,
        text: (one) => one.name,
        columns: [{ head: 'Name', cell: (one) => one.name }],
        find: 'Filter',
        one: 'item',
        more: 'items',
        empty: 'None',
        again: () => {},
        ticks: { name: (one) => one.name, chosen: [], choose: () => {}, busy: false, bar: () => null },
    });
    const head = /<thead>(.*?)<\/thead>/s.exec(html)[1];
    assert.match(head, /<th scope="col" class="tick">/);
    assert.doesNotMatch(head, /<td\b/);
});

test('unnamed first service section uses h2 for its write-up headings instead of skipping to h3', () => {
    const tile = { id: 'a'.repeat(22), name: 'Photos', address: 'https://photos.example', description: '', heading: '', guide: false };
    const unnamed = markup(Tiles, { title: 'Services', tiles: [tile], texts: { write_up: '', sections: [{ heading: '', write_up: '## Getting started' }] }, asked: '', ask: () => {}, aside: null });
    assert.match(unnamed, /<h2>Getting started<\/h2>/);
    assert.doesNotMatch(unnamed, /<h3>Getting started<\/h3>/);
    const named = markup(Tiles, { title: 'Services', tiles: [{ ...tile, heading: 'Library' }], texts: { write_up: '', sections: [{ heading: 'Library', write_up: '## Getting started' }] }, asked: '', ask: () => {}, aside: null });
    assert.match(named, /<h2>Library<\/h2>.*<h3>Getting started<\/h3>/s);
});

test('section text links, detail Close links, picture buttons and account dialog triggers carry clear accessible names and dialog hints', async () => {
    const servicesHtml = await drawn('services', { ready: services.ready });
    assert.match(servicesHtml.ready, /<a[^>]*>(?:Text|Add a text)<span class="unseen"> for Library<\/span><\/a>/);

    const frameHtml = markup(Frame, { label: 'People', list: null, opened: { at: '#person=id-grace', title: 'Grace Hopper', back: '#people', children: null } });
    assert.match(frameHtml, /<a class="quiet" href="#people">Close<span class="unseen"> Grace Hopper<\/span><\/a>/);

    const pic = { p: { id: 'p'.repeat(22), at: '/pic', width: 100, height: 80 } };
    const unnamedPic = markup(() => blocks(`![](picture:${pic.p.id})`, 'h2', { [pic.p.id]: pic.p }), {});
    assert.match(unnamedPic, /aria-haspopup="dialog"[^>]*><img[^>]*alt=""[^>]*\/><span class="unseen"> Enlarge picture<\/span><\/button>/);
    const namedPic = markup(() => blocks(`![Network map](picture:${pic.p.id})`, 'h2', { [pic.p.id]: pic.p }), {});
    assert.match(namedPic, /aria-haspopup="dialog"[^>]*><img[^>]*alt="Network map"[^>]*\/><span class="unseen"> \(enlarge\)<\/span><\/button>/);

    const accountHtml = await drawn('account', { ready: ownSeen(null, 'ready', accounts.ready) }, { over: true });
    for (const label of ['Rename', 'Remove', 'Set up another device', 'End', 'End all others', 'End all, here too', 'Make new codes', 'Withdraw']) {
        assert.match(accountHtml.ready, new RegExp(`aria-haspopup="dialog"[^>]*>${label}(?:<span class="unseen">|</button>)`), label);
    }
});

test('valid editor omits aria-invalid="false" and invalid editor sets aria-invalid="true"', () => {
    const base = { id: 'msg', label: 'Message', form: 'message', most: 500, value: 'Hello', type: () => {}, settles: () => () => {} };
    const valid = markup(Editor, { ...base, wrong: false });
    assert.doesNotMatch(valid, /aria-invalid=/);
    const invalid = markup(Editor, { ...base, wrong: true });
    assert.match(invalid, /aria-invalid="true"/);
});

test('Day renders its clear button inside the date field when set and omits it when empty', () => {
    const set = markup(Day, { label: 'Last day of access', clear: 'No last day', value: '2027-06-01', type: () => {} });
    assert.match(set, /<div class="one day">.*type="date".*>No last day<\/button><\/div>/s);
    const empty = markup(Day, { label: 'Last day of access', clear: 'No last day', value: '', type: () => {} });
    assert.doesNotMatch(empty, /No last day/);
});

test('closing a dialog whose opener was removed restores focus to its own section heading before falling back to search or main', () => {
    const doc = opened('<main id="main" tabindex="-1"><section class="all"><input type="search"></section><section id="half"><header><h2 id="opened" tabindex="-1">Grace</h2></header></section><section id="own-sec"><h2 id="sess" tabindex="-1">Where you are signed in</h2></section></main>');
    assert.equal(restoredFrom(doc.getElementById('half')), doc.getElementById('opened'));
    assert.equal(restoredFrom(doc.getElementById('own-sec')), doc.getElementById('sess'));
    const gone = doc.getElementById('own-sec');
    gone.remove();
    assert.equal(restoredFrom(gone), doc.querySelector('.all input[type="search"]'));
});

test('clearing the chosen bar moves focus back to the list choose-all checkbox, search field or main', () => {
    const doc = opened('<main id="main" tabindex="-1"><div class="listing"><input class="find" type="search"><section class="bar"></section><table class="rows"><thead><tr><th scope="col" class="tick"><span class="tickbox" tabindex="0"></span></th></tr></thead></table></div></main>');
    const bar = doc.querySelector('.bar');
    assert.equal(afterChosen(bar), doc.querySelector('.rows thead .tickbox'));
    doc.querySelector('.rows').remove();
    assert.equal(afterChosen(bar), doc.querySelector('.find'));
    doc.querySelector('.find').remove();
    assert.equal(afterChosen(bar), doc.getElementById('main'));
});

test('base.css preserves h1 for screen readers in #half views, fixes dark placeholder contrast, and avoids clipping mobile focus outlines', () => {
    assert.match(css, /::placeholder\s*\{\s*color:\s*var\(--quiet\);\s*opacity:\s*1;\s*\}/);
    assert.match(css, /\.skip\s*\{[^}]*position:\s*fixed;[^}]*clip-path:\s*inset\(50%\);/);
    assert.match(css, /\.skip:focus\s*\{[^}]*clip-path:\s*none;/);
    assert.match(css, /body main:has\(#admin\.full #half:not\(\[hidden\]\)\)\s*\{[^}]*& > h1\s*\{[^}]*position:\s*absolute;/);
    assert.match(css, /body main:has\(#half:not\(\[hidden\]\)\)\s*\{[^}]*& > h1\s*\{[^}]*position:\s*absolute;/);
    assert.doesNotMatch(css, /#half:not\(\[hidden\]\)\)[^{]*\{[^}]*& > h1[^{]*display:\s*none/);
    assert.match(css, /& \.sorts\s*\{[^}]*padding:\s*4px\s+1rem\s+\.5rem;/);
});

test('removing an item from Repeating keeps focus on the remaining field or Add button instead of body', () => {
    const doc = opened('<main><div id="list"><div class="box"><select id="r1"></select></div><div class="box"><select id="r2"></select></div></div><div id="add"><button id="more">Add a role</button></div></main>');
    assert.equal(repeatingTarget(doc.getElementById('list'), doc.getElementById('add'), true), doc.getElementById('r2'));
    doc.getElementById('list').replaceChildren();
    assert.equal(repeatingTarget(doc.getElementById('list'), doc.getElementById('add'), true), doc.getElementById('more'));
});

test('admin, applications and services screens render valid heading and table structures in their fixtures', async () => {
    const [adminHtml, appsHtml] = await Promise.all([drawn('admin', { access: people.access }), drawn('applications', { open: applications.open })]);
    assert.match(adminHtml.access, /<th scope="col" class="tick">/);
    for (const [, head] of adminHtml.access.matchAll(/<thead>(.*?)<\/thead>/gs)) assert.doesNotMatch(head, /<td\b/);
    assert.match(appsHtml.open, /Add a role/);
});
