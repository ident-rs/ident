import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { me } from '../fixtures/admin.ts';
import { fixtures as homes } from '../fixtures/home.ts';
import { prose } from '../script/prose.ts';
import { build } from '../tools/build.mjs';
import { drawnIn, Element, opened } from './dom.mjs';

const out = mkdtempSync(join(tmpdir(), 'ui-editor.'));
await build(join(import.meta.dirname, '..'), out);
const html = readFileSync(join(out, 'pages/home.html'), 'utf8');
rmSync(out, { recursive: true, force: true });

const HOSTILE = '<b>bold</b> <img src=x onerror=alert(1)> javascript:alert(1) data:text/html,x http://a.example https://good.example@evil.example/';
const LINE = `${HOSTILE} https://a.example/x **strong** \`code\` **open \`open`;
const INERT = HOSTILE.replaceAll('<', '&lt;').replaceAll('>', '&gt;');
const INLINE = `${INERT} https://a.example/x <strong>strong</strong> <code>code</code> **open \`open`;
const BLOCK = `<p>${INLINE.replace('https://a.example/x', '<a href="https://a.example/x">https://a.example/x</a>')}</p>`;

const json = (body) => () => new Response(JSON.stringify(body));
const settled = () => new Promise((done) => setTimeout(done, 20));
const at = (id) => document.getElementById(id);
let answers = {};
Object.assign(globalThis, {
    addEventListener() {},
    scrollTo() {},
    ResizeObserver: class { observe() {} },
    fetch: async (path, { method }) => (answers[`${method} ${path}`] ?? (() => new Response(null, { status: 204 })))(),
});
let nth = 0;
/** The home page as the browser opens it. */
const loaded = async () => {
    answers = { 'GET /api/v1/account': json({ id: me.id, name: me.name, username: me.username, role: 'admin', groups: [], passkeys: [], pair: true }) };
    globalThis.location = Object.assign(new URL('https://sign-in.example/home'), { replace() {} });
    opened(html);
    const { show } = await import(`../script/home.ts?${nth++}`);
    await settled();
    return show;
};

/** A message as it is drawn for its readers. */
const message = (text, heading) => {
    opened('<main></main>');
    const own = new Element('div');
    own.replaceChildren(...prose(text, {}, heading));
    return drawnIn(own);
};

test('the marks of a message are drawn, and what is hostile stays text', () => assert.equal(message(LINE, 'h4'), BLOCK));

test('a heading in a message has the level of its place', () => {
    for (const level of ['h2', 'h4']) assert.equal(message('## One', level), `<${level}>One</${level}>`);
});

test('the marks of a description are drawn on the tile and in the guide, and nothing in it is a link', async () => {
    const [tile] = homes.list.tiles;
    (await loaded())('list', { ...homes.list, tiles: [{ ...tile, description: LINE }] });
    assert.equal(drawnIn(at('sections').querySelector('[data-field="description"]')), INLINE);
    (await loaded())('guide', { ...homes.guide, guide: { ...homes.guide.guide, description: LINE } });
    assert.equal(drawnIn(at('guide').querySelector('[data-field="description"]')), INLINE);
});
