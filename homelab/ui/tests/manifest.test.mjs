import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';
import { test } from 'node:test';
import { build } from '../tools/build.mjs';

const ui = join(import.meta.dirname, '..');

test('the manifest is what the host reads', (t) => {
    const out = mkdtempSync(join(tmpdir(), 'ui-manifest.'));
    t.after(() => rmSync(out, { recursive: true, force: true }));
    build(ui, out);
    const manifest = JSON.parse(readFileSync(join(out, 'manifest.json'), 'utf8'));
    assert.ok(Array.isArray(manifest) && manifest.length > 0, 'no entry was read');
    for (const entry of manifest) {
        assert.deepEqual(Object.keys(entry).sort(), ['file', 'path', 'sha256', 'type']);
        assert.match(entry.path, /^\/(?:|[a-z][a-z-]*|ui\/[0-9a-f]{16}\/[a-z][a-z0-9-]*\.(?:css|js|woff2))$/);
    }
    assert.equal(manifest.find(({ path }) => path === '/')?.file, 'pages/home.html');
    const host = readFileSync(join(ui, '../ident-host/src/bundle.rs'), 'utf8');
    const read = new Set([...host.matchAll(/"(text\/[a-z]+; charset=utf-8|font\/[a-z0-9]+)"/g)].map((m) => m[1]));
    assert.deepEqual([...new Set(manifest.map((entry) => entry.type))].sort(), [...read].sort());
    const [, root] = /^const ROOT: &str = r#"(.+)"#;$/m.exec(host);
    const [, service] = /^const SERVICE: &str = "(.+)";$/m.exec(host);
    const page = (name) => readFileSync(join(out, `pages/${name}.html`), 'utf8');
    for (const name of ['link', 'setup', 'recover', 'login']) assert.ok([root, service].every((mark) => page(name).includes(mark)), name);
    const fonts = manifest.filter(({ type }) => type === 'font/woff2');
    for (const { file } of fonts) assert.ok(readFileSync(join(out, file)).equals(readFileSync(join(ui, 'font', basename(file)))), `${file}: not the bytes of homelab/ui/font/`);
});
