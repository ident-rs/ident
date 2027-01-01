import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { build } from '../tools/build.mjs';
import { opened } from './dom.mjs';

const PAGES = ['consent', 'device', 'link', 'login', 'recover', 'setup', 'sign-out'];
const out = mkdtempSync(join(tmpdir(), 'ui-plain.'));
await build(join(import.meta.dirname, '..'), out);
const html = Object.fromEntries(PAGES.map((name) => [name, readFileSync(join(out, `pages/${name}.html`), 'utf8')]));
rmSync(out, { recursive: true, force: true });

const at = (id) => document.getElementById(id);
const settled = () => new Promise((done) => setTimeout(done, 20));

let nth = 0;
/** The page as the browser opens it, before a host that does not answer. */
const loaded = async (name) => {
    const heard = [];
    const seen = { loads: 0 };
    const tell = (type, more = {}) => { for (const [to, does] of [...heard]) if (to === type) does({ type, persisted: false, preventDefault() { seen.kept = true; }, ...more }); };
    const location = Object.assign(new URL(`https://id.example/${name}`), { replace() {}, assign() {}, reload: () => seen.loads++ });
    Object.assign(globalThis, {
        addEventListener: (...one) => heard.push(one),
        removeEventListener: (type, does) => heard.splice(0, heard.length, ...heard.filter((one) => one[0] !== type || one[1] !== does)),
        history: { state: null, replaceState() {} },
        location,
        fetch: () => Promise.reject(new TypeError('no network')),
    });
    opened(html[name]);
    const { show } = await import(`../script/${name}.ts?${nth++}`);
    await settled();
    return { show, seen, tell };
};

test('a page that the browser kept is loaded again in every view', async () => {
    for (const name of PAGES) {
        const { fixtures } = await import(`../fixtures/${name}.ts`);
        const { show, seen, tell } = await loaded(name);
        for (const [n, [state, shown]] of Object.entries(fixtures).entries()) {
            show(state, shown);
            tell('pageshow');
            assert.equal(seen.loads, n, `${name}: ${state}, opened and not kept`);
            tell('pageshow', { persisted: true });
            assert.equal(seen.loads, n + 1, `${name}: ${state}`);
        }
    }
});

test('a page that is left with recovery codes, a key or a link in sight keeps none of them', async () => {
    for (const name of ['link', 'recover', 'setup']) {
        const { fixtures } = await import(`../fixtures/${name}.ts`);
        const { show, seen, tell } = await loaded(name);
        show('codes', fixtures.codes);
        assert.match(at('list').textContent, /AAAAAA/, name);
        tell('beforeunload');
        assert.equal(seen.kept, true, `${name} asks before it drops the codes`);
        seen.kept = false;
        tell('pagehide', { persisted: true });
        tell('beforeunload');
        assert.deepEqual([at('list').textContent, seen.kept], ['', false], `${name} loads again without a question`);
        show('key', fixtures.key);
        assert.notEqual(at('key').textContent, '');
        tell('pagehide', { persisted: true });
        assert.equal(at('key').textContent, '', name);
    }
});

test('no id stands twice in a page', () => {
    for (const name of PAGES) {
        const ids = [...html[name].matchAll(/ id="([^"]+)"/g)].map((m) => m[1]);
        assert.deepEqual(ids.filter((id, n) => ids.indexOf(id) !== n), [], name);
    }
});
