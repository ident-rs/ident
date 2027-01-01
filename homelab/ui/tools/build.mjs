#!/usr/bin/env node
// usage: build.mjs <out> <node_modules>; <out> is replaced. The bytes depend on the files beside this folder and on the packages, and on nothing else.
// The pages in screens/ have scripts of their own, under a digest of their own: the other pages are the same bytes without them.
// Comments go only where they have their lines to themselves, and a template literal of several lines would lose its blanks.
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { stripTypeScriptTypes } from 'node:module';
import { dirname, join, resolve } from 'node:path';
import { Fault, screens } from './screens.mjs';

const TYPES = { html: 'text/html; charset=utf-8', css: 'text/css; charset=utf-8', js: 'text/javascript; charset=utf-8', woff2: 'font/woff2', svg: 'image/svg+xml' };
const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');

const names = (src, dir, extension) =>
    readdirSync(join(src, dir)).filter((file) => file !== 'LICENSE').sort().map((file) => {
        const name = /^([a-z][a-z0-9-]*)\.([a-z0-9]+)$/.exec(file);
        if (name?.[2] !== extension) throw new Error(`homelab/ui/${dir}/${file}: not a <name>.${extension}`);
        return name[1];
    });

const digestOf = (assets) => sha256(JSON.stringify(assets.map(([name, body]) => [name, sha256(body)]))).slice(0, 16);

/** Reads each `import` and `export`, in a comment too: nothing else can load a module, and neither word can be written with an escape. One route of the host has the word in its name. */
export const linked = (file, code, extension, each) =>
    code.replace(/^export const |^(?:import|export) \{[\w, ]*\} from '\.\/([a-z][a-z0-9-]*)\.([jt]s)';$|'\/api\/v1\/admin\/export'|\b(?:import|export)\b.*/gm, (said, name, kind) => {
        if (said === 'export const ' || said.startsWith("'/")) return said;
        if (kind !== extension) throw new Fault(`${file}: has \`${said}\`, not \`import { ... } from './<name>.${extension}';\` or \`export const\``);
        each(name);
        return `${said.slice(0, -4)}js';`;
    });

const compile = (file, source, scripts) => {
    const needs = [];
    const code = linked(file, stripTypeScriptTypes(source), 'ts', (name) => {
        if (!scripts.includes(name)) throw new Fault(`${file}: imports ./${name}.ts, which is not in homelab/ui/script/`);
        needs.push(name);
    });
    return { needs, code: code.replace(/^[ \t]*(?:\/\/.*|\/\*\*(?:(?!\*\/)[^])*\*\/)$/gm, '').replace(/^[ \t]+|[ \t]+$/gm, '').replace(/\n{2,}/g, '\n').trimStart() };
};

const reach = (scripts, name, seen = new Set()) => {
    for (const next of scripts.get(name).needs) if (!seen.has(next)) reach(scripts, next, seen.add(next));
    return seen;
};

/** What a screen loads besides its own script: what it shares with the others, and scripts of script/ with what those need. */
const loaded = (scripts, files, at, their) => {
    const ours = files.filter((file) => file.startsWith(at)).map((path) => path.slice(at.length + 1, -3));
    return [...files.filter((file) => !file.startsWith(at)).map((file) => `${their}/${file}`), ...[...new Set(ours.flatMap((name) => [name, ...reach(scripts, name)]))].map((name) => `${at}/${name}.js`)];
};

/** The bar of a page, and what it and nearly every page read. */
const barOf = (links) => `<link rel="preload" as="fetch" href="/api/v1/account" crossorigin>\n<link rel="preload" as="fetch" href="/api/v1/services" crossorigin>\n<nav class="top" aria-label="Pages">${links}</nav>`;

const fill = (layout, slots) => {
    const used = new Set();
    const text = layout.replace(/\{\{(.*?)\}\}/g, (slot, name) => {
        if (!Object.hasOwn(slots, name)) throw new Error(`homelab/ui/layout.html: no slot is named ${slot}`);
        used.add(name);
        return slots[name];
    });
    for (const name of Object.keys(slots)) if (!used.has(name)) throw new Error(`homelab/ui/layout.html: the slot {{${name}}} is missing`);
    return text;
};

/** Without `packages` it leaves out the pages that need them. Gives the names of the packages that are in the scripts. */
export async function build(src, out, packages) {
    const read = (...path) => readFileSync(join(src, ...path), 'utf8');
    if (existsSync(out) && readdirSync(out).length > 0 && !existsSync(join(out, 'manifest.json'))) throw new Error(`${out}: holds something else than a build of the pages`);

    const sources = names(src, 'script', 'ts');
    const scripts = new Map(sources.map((name) => [name, compile(`homelab/ui/script/${name}.ts`, read('script', `${name}.ts`), sources)]));
    const assets = [
        ...[...scripts].map(([name, { code }]) => [`${name}.js`, code]),
        ...names(src, 'style', 'css').map((name) => [`${name}.css`, read('style', `${name}.css`)]),
        ...names(src, 'font', 'woff2').map((name) => [`${name}.woff2`, readFileSync(join(src, 'font', `${name}.woff2`))]),
        ...names(src, 'icon', 'svg').map((name) => [`${name}.svg`, read('icon', `${name}.svg`)]),
    ];
    const at = `/ui/${digestOf(assets)}`;
    const files = assets.map(([name, body]) => ({ path: `${at}/${name}`, file: `${at.slice(1)}/${name}`, body }));

    const drawn = packages === undefined ? null : await screens(src, packages, at, (name) => (scripts.has(name) ? [name, ...reach(scripts, name)].map((one) => [one, scripts.get(one).code]) : []));
    const beside = drawn === null ? [] : [...drawn.scripts, ['screens.css', drawn.style]];
    const their = `/ui/${digestOf(beside)}`;
    files.push(...beside.map(([name, body]) => ({ path: `${their}/${name}`, file: `${their.slice(1)}/${name}`, body })));
    const isScreen = (name) => existsSync(join(src, 'screens', `${name}.tsx`));
    const layout = read('layout.html');
    for (const name of names(src, 'pages', 'html')) {
        if (isScreen(name) && drawn === null) continue;
        const page = /^<title>([^<]+)<\/title>\n(\{\{bar\}\}\n)?(.*\S)\s*$/s.exec(read('pages', `${name}.html`));
        if (!page) throw new Error(`homelab/ui/pages/${name}.html: does not start with a line \`<title>...</title>\` and go on with its content`);
        const bar = page[2] ? barOf(drawn.bar) : '';
        const content = page[3].replace(/^\{\{([a-z-]+)\}\}$/gm, (_, part) => read('parts', `${part}.html`).trimEnd());
        if ((page[1] + bar + content).includes('{{')) throw new Error(`homelab/ui/pages/${name}.html: a slot is a line of its own, and a part has none`);
        if (scripts.has(name) === isScreen(name)) throw new Error(`homelab/ui/pages/${name}.html: needs one of homelab/ui/script/${name}.ts and homelab/ui/screens/${name}.tsx`);
        const own = isScreen(name) ? their : at;
        const wants = isScreen(name) ? loaded(scripts, drawn.loads.get(name), at, their) : [...reach(scripts, name)].map((need) => `${at}/${need}.js`);
        const tags = wants.sort().map((path) => `<link rel="modulepreload" href="${path}">`);
        if (isScreen(name)) tags.unshift(`<link rel="stylesheet" href="${their}/screens.css">`);
        tags.push(`<script type="module" src="${own}/${name}.js"></script>`);
        files.push({ path: name === 'home' ? '/' : `/${name}`, file: `pages/${name}.html`, body: fill(layout, { title: page[1], assets: at, scripts: tags.join('\n'), bar, says: isScreen(name) ? '' : read('parts', 'says.html').trimEnd(), content }) });
    }

    rmSync(out, { recursive: true, force: true });
    for (const { file, body } of files) {
        mkdirSync(dirname(join(out, file)), { recursive: true });
        writeFileSync(join(out, file), body);
    }
    const manifest = files.map(({ path, file, body }) => ({ path, file, type: TYPES[file.split('.').pop()], sha256: sha256(body) }));
    writeFileSync(join(out, 'manifest.json'), `${JSON.stringify(manifest, null, 2)}\n`);
    return drawn?.packages ?? [];
}

if (import.meta.main) {
    if (process.argv.length !== 4) {
        console.log('usage: build.mjs <out> <node_modules>');
        process.exit(2);
    }
    try {
        await build(resolve(import.meta.dirname, '..'), resolve(process.argv[2]), resolve(process.argv[3]));
    } catch (e) {
        console.log(`ui-build: ${e.message}`);
        process.exit(1);
    }
}
