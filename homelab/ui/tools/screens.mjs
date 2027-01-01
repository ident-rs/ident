// The pages, drawn by React: screens/<name>.tsx for each, with the parts of components/.
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { pathToFileURL } from 'node:url';

export class Fault extends Error {}

/** All that a screen may write itself, and without an attribute. components/jsx-runtime.ts says the same to the types. */
const WORDS = new Set(['br', 'code', 'dd', 'dl', 'dt', 'h3', 'li', 'ol', 'p', 'small', 'strong', 'ul']);
const GIVEN = new Set(['Array', 'Map', 'Math', 'Number', 'Object', 'Set', 'String', 'undefined']);
const HOOKS = new Set(['useState']);
const NEVER = new Set(['className', 'dangerouslySetInnerHTML', 'ref', 'style']);
const DRAWS = /\b(?:document|globalThis|window|self|HTML\w*Element)\b/;

const under = (node) => Object.values(node).flat().filter((one) => typeof one?.type === 'string');
const bound = (pattern) => {
    if (pattern === null) return [];
    if (pattern.type === 'Identifier') return [pattern.name];
    if (pattern.type === 'ObjectPattern') return pattern.properties.flatMap((one) => bound(one.type === 'RestElement' ? one.argument : one.value));
    if (pattern.type === 'ArrayPattern') return pattern.elements.flatMap(bound);
    return bound(pattern.left ?? pattern.argument);
};
const declared = (node) => {
    const own = node.type === 'VariableDeclarator' ? bound(node.id) : /^Import\w*Specifier$/.test(node.type) ? [node.local.name] : /Function/.test(node.type) ? [...(node.id ? [node.id.name] : []), ...node.params.flatMap(bound)] : [];
    return [...own, ...under(node).flatMap(declared)];
};

/** Refuses a screen that holds anything but our parts and words, or that reaches for the page around it. `drawing` names what does so of all that a script brings with it. */
export const strict = (file, source, parse, drawing) => {
    const fault = (node, what) => {
        throw new Fault(`${file}:${source.slice(0, node.start).split('\n').length}: ${what}; a screen has parts of components/ and words, and what it needs besides becomes a part`);
    };
    const pragma = /@jsx\w*/.exec(source);
    if (pragma !== null) fault({ start: pragma.index }, `has ${pragma[0]}`);
    const program = parse(source, { lang: 'tsx' });
    const own = declared(program);
    const names = new Set([...GIVEN, ...own]);
    // what can stand in <...>: an import or a function of the screen that stays what it is, and no other thing of that name
    const made = (node) => (node.type === 'VariableDeclaration' && node.kind !== 'const' ? [] : /^Import\w*Specifier$/.test(node.type) ? [node.local.name] : node.type === 'VariableDeclarator' && node.init?.type === 'ArrowFunctionExpression' ? [node.id.name] : under(node).flatMap(made));
    const drawn = new Set(made(program).filter((name) => own.indexOf(name) === own.lastIndexOf(name)));
    const imported = (node) => {
        const from = node.source.value;
        const script = /^\.\.\/script\/([a-z][a-z0-9-]*)\.ts$/.exec(from)?.[1];
        if (script !== undefined) {
            const by = node.importKind === 'type' ? undefined : drawing(script);
            if (by !== undefined) fault(node, `imports from ${from}, and ${by}.ts works on the page`);
        } else if (from === 'react' ? !node.specifiers.every(({ imported }) => HOOKS.has(imported?.name)) : !/^\.\.\/components\/[a-z][a-z0-9-]*\.tsx$/.test(from)) fault(node, `imports from ${from}`);
    };
    const see = (node) => {
        if (node.type === 'ImportDeclaration') return imported(node);
        if (node.type === 'ImportExpression' || (node.type.startsWith('Export') && node.source)) fault(node, 'loads a module in another way');
        if (/^TS(?:As|Satisfies|NonNull)Expression$/.test(node.type)) return see(node.expression);
        if (node.type.startsWith('TS')) return;
        if (node.type === 'Identifier' && !names.has(node.name)) fault(node, `has ${node.name}`);
        if (node.type === 'JSXSpreadAttribute') fault(node, 'has attributes without their names');
        if (node.type === 'JSXAttribute' && NEVER.has(node.name.name)) fault(node, `has ${node.name.name}=`);
        if (node.type === 'JSXOpeningElement') {
            const { name } = node.name;
            if (typeof name !== 'string' || (/^[a-z]/.test(name) ? !WORDS.has(name) : !drawn.has(name))) fault(node, `has <${source.slice(node.name.start, node.name.end)}>`);
            const more = WORDS.has(name) ? node.attributes.find((one) => one.name?.name !== 'key') : undefined;
            if (more !== undefined) fault(more, `has ${source.slice(more.start, more.end)} at <${name}>`);
        }
        for (const one of under(node)) {
            const named = (one === node.property || one === node.key) && !node.computed && one.type === 'Identifier';
            if (!named) see(one);
        }
    };
    see(program);
};

const AS = { platform: 'browser', tsconfig: false, transform: { jsx: { runtime: 'automatic', importSource: 'react' }, define: { 'process.env.NODE_ENV': '"production"' } } };
// "use client" is for a server that draws, and there is none
const onLog = (level, { code, message }) => { if (level !== 'debug' && code !== 'MODULE_LEVEL_DIRECTIVE') throw new Fault(message); };

/** What stands in the pages from the first byte, without a script: the bar before anybody is known, and what a screen without one shows `first`. */
const before = async (src, packages, rolldown, single) => {
    const text = `import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server.edge';
import { Links } from ${JSON.stringify(join(src, 'components/bar.tsx'))};
${single.map((name, n) => `import { page as page${n} } from ${JSON.stringify(join(src, 'screens', `${name}.tsx`))};\n`).join('')}
const first = ({ first, draw }) => (first === undefined ? '' : renderToStaticMarkup(draw(first, {})));
export const bar = renderToStaticMarkup(createElement(Links, { me: null, here: '', home: false, mine: [] }));
export const firsts = [${single.map((name, n) => `[${JSON.stringify(name)}, first(page${n})]`).join(', ')}];
`;
    const bundle = await rolldown({ ...AS, input: 'before', cwd: src, resolve: { modules: [packages], symlinks: false }, plugins: [{ name: 'before', resolveId: (source) => (source === 'before' ? source : null), load: (id) => (id === 'before' ? text : null) }], onLog });
    const { output: [{ code }] } = await bundle.generate({ format: 'es' });
    await bundle.close();
    const { bar, firsts } = await import(`data:text/javascript;base64,${Buffer.from(code).toString('base64')}`);
    // as homelab/ident-host/src/bundle.rs looks for it, and without the styles of Base UI, which the policy forbids in a page and a script sets
    return { bar, first: new Map(firsts.map(([name, html]) => [name, html.replaceAll(' data-service=""', ' data-service').replaceAll(/ style="[^"]*"/g, '')])) };
};

/** Gives the files of the screens, for each screen those that it loads, and what stands in each before its script runs. `at` is where the scripts of script/ are, and `brings` gives one of them with all that it imports. */
export const screens = async (src, packages, at, brings) => {
    const names = readdirSync(join(src, 'screens')).filter((file) => file.endsWith('.tsx')).map((file) => file.slice(0, -4)).sort();
    const from = (path) => import(pathToFileURL(join(packages, 'rolldown/dist', path)));
    const [{ rolldown }, { parseAst }] = await Promise.all([from('index.mjs'), from('parse-ast-index.mjs')]);
    const drawing = (script) => brings(script).find(([, code]) => DRAWS.test(code))?.[0];
    for (const name of names) strict(`homelab/ui/screens/${name}.tsx`, readFileSync(join(src, 'screens', `${name}.tsx`), 'utf8'), parseAst, drawing);
    const within = (id) => names.filter((name) => readFileSync(join(src, 'pages', `${name}.html`), 'utf8').includes(`<div id="${id}"`));
    const single = within('single');
    const [forAdmins, alone] = [within('admin'), single].map((some) => new Set(some.map((name) => `start:${name}`)));

    const ours = {
        name: 'ours',
        resolveId: (source) => {
            if (source.startsWith('start:')) return source;
            const name = /^\.\.\/script\/([a-z][a-z0-9-]*)\.ts$/.exec(source)?.[1];
            if (name === undefined) return null;
            if (!existsSync(join(src, 'script', `${name}.ts`))) throw new Fault(`${source} is not in homelab/ui/script/`);
            return { id: `${at}/${name}.js`, external: true };
        },
        load: (id) => (id.startsWith('start:') ? `import { start } from ${JSON.stringify(join(src, 'components', alone.has(id) ? 'single.tsx' : 'start.tsx'))};\nimport { page } from ${JSON.stringify(join(src, 'screens', `${id.slice(6)}.tsx`))};\nexport const show = start(page);\n` : null),
    };
    const bundle = await rolldown({
        ...AS,
        input: Object.fromEntries(names.map((name) => [name, `start:${name}`])),
        preserveEntrySignatures: 'allow-extension',
        cwd: src,
        // or the paths to script/ would tell how deep the folder is that this is built in
        makeAbsoluteExternalsRelative: false,
        resolve: { modules: [packages], symlinks: false },
        plugins: [ours],
        onLog,
    });
    // what loads a module: pages, and a part that is asked for only once it is needed, such as the editor
    const roots = (id, graph, seen = new Set([id])) => {
        for (const one of graph.getModuleInfo(id).importers) if (!seen.has(one)) roots(one, graph, seen.add(one));
        return [...seen].filter((one) => one.startsWith('start:') || graph.getModuleInfo(one).dynamicImporters.length > 0);
    };
    // what the sign-in needs, what another page without a bar can need too, what only those of somebody who is signed in do, and what only the administrators' do: nobody else loads that. What has one root alone stays with it
    const chunkOf = (id, graph) => {
        const by = id.startsWith('start:') ? [] : roots(id, graph);
        const pages = by.filter((one) => one.startsWith('start:'));
        return by.length < 2 || pages.length === 0 ? null : pages.every((one) => forAdmins.has(one)) ? 'admins' : by.includes('start:login') ? 'parts' : pages.some((one) => alone.has(one)) ? 'more' : 'signed-in';
    };
    const { output } = await bundle.generate({
        format: 'es',
        minify: true,
        entryFileNames: '[name].js',
        chunkFileNames: '[name].js',
        codeSplitting: { includeDependenciesRecursively: false, groups: [{ name: chunkOf, debugName: 'parts' }] },
    });
    await bundle.close();
    const chunks = new Map(output.map((one) => [one.fileName, one]));
    const loads = (file, seen = new Set()) => {
        for (const next of chunks.get(file)?.imports ?? []) if (!seen.has(next)) loads(next, seen.add(next));
        return seen;
    };
    return {
        scripts: output.map(({ fileName, code }) => [fileName, code]),
        ...(await before(src, packages, rolldown, single)),
        style: readFileSync(join(src, 'components/screens.css'), 'utf8'),
        loads: new Map(names.map((name) => [name, [...loads(`${name}.js`)]])),
        packages: [...new Set(output.flatMap(({ modules }) => Object.keys(modules)).flatMap((id) => (id.startsWith('\0rolldown/') ? 'rolldown' : id.startsWith(packages) ? /^(?:@[^/]+\/)?[^/]+/.exec(relative(packages, id)) : [])))].sort(),
    };
};
