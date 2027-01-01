// Parts and screens as React draws them before any effect, without a browser.
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after } from 'node:test';
import { pathToFileURL } from 'node:url';

const ui = join(import.meta.dirname, '..');
const packages = join(ui, 'node_modules');
const { rolldown } = await import(pathToFileURL(join(packages, 'rolldown/dist/index.mjs')));
const scratch = mkdtempSync(join(tmpdir(), 'ui-drawn.'));
after(() => rmSync(scratch, { recursive: true, force: true }));

// what lies over the page is drawn by a browser alone, and here in its place
const OVER = `import { createElement } from 'react';
const over = (props, ...more) => createElement('dialog', null, createElement('h2', null, props.title), props.children, ...more);
export const Dialog = (props) => over(props);
export const Large = (props) => over(props, props.until);
export const Whole = (props) => over(props);
export const Question = (props) => over(props, createElement('button', { className: props.look ?? 'away' }, props.act));
`;

/** What these files of components/ and screens/ export, with what draws it. `over` draws what lies over the page too. */
export const parts = async (name, files, over = false) => {
    const bundle = await rolldown({
        input: name,
        cwd: ui,
        platform: 'node',
        tsconfig: false,
        resolve: { modules: [packages] },
        transform: { jsx: { runtime: 'automatic', importSource: 'react' } },
        onLog: () => {},
        plugins: [{
            name,
            resolveId: (id) => (id === name ? id : over && id.endsWith('/dialog.tsx') ? 'over' : null),
            load: (id) => (id === 'over' ? OVER : id === name ? `${files.map((file) => `export * from '${ui}/${file}';`).join('\n')}\nexport { createElement } from 'react'; export { renderToStaticMarkup } from 'react-dom/server';` : null),
        }],
    });
    await bundle.write({ dir: scratch, format: 'es', entryFileNames: `${name}.mjs` });
    await bundle.close();
    globalThis.addEventListener ??= () => {};
    const made = await import(pathToFileURL(join(scratch, `${name}.mjs`)));
    return { ...made, markup: (part, props) => made.renderToStaticMarkup(made.createElement(part, props)) };
};

/** The states of a screen. */
export const drawn = async (name, fixtures, { hash = '', over = false } = {}) => {
    globalThis.location = { hash, href: `https://id.example/${hash}` };
    const { page, Telling, markup } = await parts(name, [`screens/${name}.tsx`, 'components/said.tsx'], over);
    return Object.fromEntries(Object.entries(fixtures).map(([state, shown]) => [state, markup(Telling, { children: page.draw(shown, {}) })]));
};
