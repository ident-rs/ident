#!/usr/bin/env node
// usage: preview.mjs <build> <port>. Each page is under the policy that homelab/ident-host/src/headers.rs gives it, and no host is behind it.
import { readdirSync, readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { join, resolve } from 'node:path';

const UI = resolve(import.meta.dirname, '..');
const HTML = 'text/html; charset=utf-8';
const SCRIPT = 'text/javascript; charset=utf-8';

const answers = async (out) => {
    const manifest = JSON.parse(readFileSync(join(out, 'manifest.json'), 'utf8'));
    const read = (file, type) => (type === HTML ? readFileSync(join(out, file), 'utf8').replace('<html lang="en">', '<html lang="en" data-passwords data-mails>') : readFileSync(join(out, file)));
    const served = new Map(manifest.map(({ path, file, type }) => [path, [type, read(file, type)]]));
    const links = manifest.filter(({ type }) => type === HTML).map(({ path }) => path).filter((path) => path !== '/');
    for (const file of readdirSync(join(UI, 'fixtures')).sort()) {
        const page = file.replace(/\.ts$/, '');
        const { fixtures } = await import(join(UI, 'fixtures', file));
        const from = manifest.find(({ file }) => file === `pages/${page}.html`).path;
        const script = manifest.find(({ path }) => path.endsWith(`/${page}.js`)).path;
        for (const [state, fields] of Object.entries(fixtures)) {
            const at = `/fixtures/${page}/${state}`;
            served.set(at, [HTML, served.get(from)[1].toString().replace('</head>', `<script type="module" src="${at}.js"></script>\n</head>`)]);
            served.set(`${at}.js`, [SCRIPT, `import { show } from '${script}';\nshow('${state}', ${JSON.stringify(fields)});\n`]);
            links.push(at);
        }
    }
    const list = links.map((path) => `<li><a href="${path}">${path}</a></li>`).join('\n');
    return served.set('/', [HTML, `<!doctype html>\n<html lang="en">\n<title>Preview of the pages</title>\n<h1>Preview of the pages</h1>\n<ul>\n${list}\n</ul>\n</html>\n`]);
};

export const preview = async (out, port) => {
    const served = await answers(out);
    const { drawings, LOGO, tiles } = await import(join(UI, 'fixtures/home.ts'));
    const policies = readFileSync(join(UI, '../ident-host/src/headers.rs'), 'utf8');
    const policy = (name) => new RegExp(`^const ${name}: &str = "([^"]+)"`, 'm').exec(policies)[1];
    const [every, drawing] = ['POLICY', 'DRAWING_POLICY'].map(policy);
    const headers = {
        'X-Content-Type-Options': 'nosniff',
        'Referrer-Policy': 'no-referrer',
        'Cache-Control': 'no-store, no-transform',
    };
    const server = createServer(({ method, url }, response) => {
        const [path, query] = url.split('?');
        if (path.endsWith('/logo')) return void response.writeHead(200, { ...headers, 'Content-Type': 'image/png' }).end(LOGO, 'base64');
        if (path === '/api/v1/services') return void response.writeHead(200, { ...headers, 'Content-Type': 'application/json' }).end(JSON.stringify({ services: tiles }));
        if (path.endsWith('/picture')) return void response.writeHead(200, { ...headers, 'Content-Type': 'image/svg+xml' }).end(drawings[query?.slice(2)]);
        if (path.startsWith('/api/')) return;
        const found = method === 'GET' ? served.get(path) : undefined;
        response.writeHead(found ? 200 : 404, { ...headers, 'Content-Security-Policy': /^(\/fixtures)?\/services(\/|$)/.test(path) ? drawing : every, 'Content-Type': found?.[0] ?? 'text/plain; charset=utf-8' }).end(found?.[1] ?? 'not in the preview\n');
    });
    await new Promise((listening, failed) => server.once('error', failed).listen(port, '127.0.0.1', listening));
    return server;
};

if (import.meta.main) {
    const [out, port] = process.argv.slice(2);
    if (out === undefined || !/^\d{1,5}$/.test(port ?? '')) {
        console.log('usage: preview.mjs <build> <port>');
        process.exit(2);
    }
    try {
        const { port: bound } = (await preview(resolve(out), Number(port))).address();
        console.log(`http://127.0.0.1:${bound}/ lists the pages and their states; Ctrl-C stops it, and a changed page needs a new run`);
    } catch (e) {
        console.log(`${e.message}`);
        process.exit(1);
    }
}
