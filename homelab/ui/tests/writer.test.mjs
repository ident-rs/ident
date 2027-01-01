import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, test } from 'node:test';
import { pathToFileURL } from 'node:url';
import { adding } from '../script/adding.ts';
import { MOST_PICTURES } from '../script/form.ts';
import { textOf } from '../script/messages.ts';
import { blocksOf } from '../script/prose.ts';
import { opened, parsed } from './dom.mjs';

const ui = join(import.meta.dirname, '..');
const packages = join(ui, 'node_modules');
const scratch = mkdtempSync(join(tmpdir(), 'ui-writer.'));
after(() => rmSync(scratch, { recursive: true, force: true }));
const { rolldown } = await import(pathToFileURL(join(packages, 'rolldown/dist/index.mjs')));
const bundle = await rolldown({
    input: 'writer',
    cwd: ui,
    platform: 'node',
    tsconfig: false,
    resolve: { modules: [packages] },
    onLog: () => {},
    plugins: [{
        name: 'writer',
        resolveId: (id) => (id === 'writer' || id === './dialog.tsx' ? id : null),
        load: (id) => ({
            'writer': `export * from '${ui}/components/writer.ts'; export { Editor, Room } from '${ui}/components/editor.tsx'; export * as lexical from 'lexical'; export * as list from '@lexical/list'; export { createElement } from 'react'; export { renderToStaticMarkup } from 'react-dom/server';`,
            // the real one is drawn by a browser alone
            './dialog.tsx': `import { createElement } from 'react'; export const Large = ({ until, children }) => createElement('dialog', null, children, until);`,
        })[id] ?? null,
    }],
});
await bundle.write({ dir: scratch, format: 'es', entryFileNames: 'writer.mjs' });
await bundle.close();
opened('<main></main>');
const { writing, lexical, list, Editor, Room, createElement, renderToStaticMarkup } = await import(pathToFileURL(join(scratch, 'writer.mjs')));
const { $createLineBreakNode, $createParagraphNode, $createTabNode, $createTextNode, $getRoot, $getSelection, COPY_COMMAND, FORMAT_TEXT_COMMAND, INSERT_LINE_BREAK_COMMAND, INSERT_PARAGRAPH_COMMAND, PASTE_COMMAND, UNDO_COMMAND } = lexical;

const PLAN = 'p'.repeat(22);
/** An editor without a page around it, as somebody uses it who sees nothing. */
const editor = (text = '', form = 'text') => {
    const told = { changed: [], seen: null, files: [] };
    const writer = writing(form, 'h2', { changed: (to) => told.changed.push(to), seen: (to) => (told.seen = to), linking: () => {}, files: (files) => told.files.push(...files), has: (id) => id === PLAN });
    writer.put(text);
    const change = (does) => writer.editor.update(does, { discrete: true });
    const press = (command, payload) => {
        change(() => { if ($getSelection() === null) $getRoot().selectEnd(); });
        writer.editor.dispatchCommand(command, payload);
        change(() => {});
    };
    const texts = () => $getRoot().getAllTextNodes();
    return {
        ...writer, told, change, press, turn: writer.press,
        /** Chooses the words, wherever they stand. */
        choose: (words) => change(() => {
            const node = texts().find((one) => one.getTextContent().includes(words));
            const from = node.getTextContent().indexOf(words);
            node.select(from, from + words.length);
        }),
        end: () => change(() => $getRoot().selectEnd()),
        type: (words) => { for (const letter of words) change(() => $getSelection().insertText(letter)); },
        paste: (types, files = []) => press(PASTE_COMMAND, { clipboardData: { getData: (type) => types[type] ?? '', files }, composedPath: () => [], target: null, preventDefault() {} }),
    };
};

/** What readers are shown of a text, letter by letter. An empty line ends a paragraph, and a space at the start of a line counts for nothing. */
const shown = (text) =>
    blocksOf(text).flatMap((block) => {
        if (block.kind === 'img') return [block];
        const letters = block.items.map((pieces) => pieces.flatMap(({ kind, text }) => [...text].map((letter) => (letter === '\n' ? letter : `${letter}${kind === 'strong' || kind === 'code' ? kind : ''}`))));
        if (block.kind !== 'p') return [{ kind: block.kind, start: block.start, items: letters }];
        const lines = [[]];
        for (const letter of letters.flat()) if (letter === '\n') lines.push([]); else lines.at(-1).push(letter);
        const parts = [[]];
        for (const line of lines) if (line.every((letter) => letter.trim() === '')) parts.push([]); else parts.at(-1).push(line.slice(line.findIndex((letter) => !letter.startsWith(' '))));
        return parts.filter((part) => part.length > 0).map((lines) => ({ kind: 'p', lines }));
    });

// numbers that are the same each time
const random = (seed) => () => ((seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0) / 2 ** 32);
const PARTS = ['a', 'Open the app', ' ', '  ', '\n', '\n', '\n\n', '\n\n\n', '**', '**bold**', '*', '`', '`code`', '**a `b** c`', '\n## ', '\n## Set up', '\n- ', '\n- one\n- two', '\n- one\n\n- two', '\n1. ', '\n1. one\n2. two', '\n7. one\n\n1. two', '\n999. last', 'https://a.example/x', ' https://a.example/x?y=(z). ', 'https://x@y.example', `\n![A plan](picture:${PLAN})\n`, `![x](picture:${PLAN})`, '\n![a [b](c)](https://a.example/x.png)', '\t', 'é', '\u{1f600}', '<b>x</b>', '&amp;', '#', '-', '1.', '_i_'];

test('20,000 random texts come back byte for byte unless they are edited, and then as readers saw them', () => {
    const next = random(20_000);
    const here = editor();
    for (let n = 0; n < 20_000; n++) {
        const text = Array.from({ length: 1 + Math.floor(next() * 12) }, () => PARTS[Math.floor(next() * PARTS.length)]).join('');
        here.put(text);
        assert.equal(here.text(), text);
        here.change(() => $getRoot().getFirstChildOrThrow().insertBefore($createParagraphNode().append($createTextNode('Edited.'))));
        assert.deepEqual(shown(here.text()), [{ kind: 'p', lines: [[...'Edited.']] }, ...shown(text)], JSON.stringify(text));
    }
});

test('a text that is edited and taken back is the one that came', () => {
    const came = '##  Set up \n\n\n* one\n007. two  ';
    const here = editor(came);
    here.end();
    assert.deepEqual(here.told.changed, []);
    here.type('x');
    assert.notEqual(here.text(), came);
    here.press(UNDO_COMMAND);
    assert.deepEqual([here.text(), here.told.changed.at(-1)], [came, came]);
});

test('no key and no script brings a format that is not ours', () => {
    const here = editor('one **two** `three`');
    for (const format of ['italic', 'underline', 'strikethrough', 'subscript', 'superscript', 'highlight', 'lowercase', 'uppercase', 'capitalize']) {
        here.choose('one');
        here.press(FORMAT_TEXT_COMMAND, format);
        here.change(() => $getRoot().getAllTextNodes()[0].toggleFormat(format));
        assert.equal(here.editor.read(() => $getRoot().getAllTextNodes()[0].getFormat()), 0, format);
    }
    here.change(() => {
        const [first] = $getRoot().getAllTextNodes();
        first.setStyle('color: red').setMode('token');
        first.getParent().setFormat('center').setIndent(3).setStyle('color: red');
        first.insertBefore($createTabNode());
    });
    here.editor.read(() => {
        const block = $getRoot().getFirstChild();
        assert.deepEqual([block.getFormatType(), block.getIndent(), block.getStyle()], ['', 0, '']);
        for (const one of block.getChildren()) assert.deepEqual([one.getType(), one.getStyle(), one.getMode()], ['text', '', 'normal']);
    });
    assert.equal(here.text(), '\tone **two** `three`');
});

test('a script cannot put a list into a list, or a block into an entry', () => {
    const here = editor('- one');
    here.change(() => {
        const entry = $getRoot().getFirstChild().getFirstChild();
        entry.append(list.$createListNode('check').append(list.$createListItemNode(true).append($createTextNode('two'))));
        entry.insertAfter(list.$createListItemNode().append($createTextNode('three'), $createLineBreakNode(), $createTextNode('four')));
        $getRoot().append($createParagraphNode().append($createTextNode('five'), $createParagraphNode().append($createTextNode('six'))));
    });
    assert.equal(here.text(), '- one\n- two\n- three\n- four\n\nfive\nsix');
});

test('bold and code take the place of each other, and a second press takes the mark away', () => {
    const here = editor('one two');
    here.choose('one');
    here.press(FORMAT_TEXT_COMMAND, 'bold');
    assert.deepEqual([here.text(), here.told.seen.pressed], ['**one** two', ['strong']]);
    here.press(FORMAT_TEXT_COMMAND, 'code');
    assert.equal(here.text(), '`one` two');
    here.press(FORMAT_TEXT_COMMAND, 'code');
    assert.equal(here.text(), 'one two');
    here.change(() => $getRoot().getAllTextNodes()[0].setFormat(lexical.IS_BOLD | lexical.IS_CODE));
    assert.equal(here.text(), '`one two`');
});

test('what is typed looks at once as readers will see it', () => {
    for (const [typed, want] of [
        ['a **b** c', 'a **b** c'],
        ['a `b` c', 'a `b` c'],
        ['## Set up', '## Set up'],
        ['- one', '- one'],
        ['7. one', '7. one'],
        ['see https://a.example/x', 'see https://a.example/x'],
    ]) {
        const here = editor();
        here.end();
        here.type(typed);
        assert.equal(here.text(), want);
        const left = here.editor.read(() => $getRoot().getTextContent());
        assert.doesNotMatch(left, /[*`#]|^-|^7/, typed);
    }
});

test('a mark ends at its own sign, which is kept beside it', () => {
    const here = editor('**one**');
    here.end();
    here.type('*two');
    assert.equal(here.text(), '**one***two');
    const other = editor('x');
    other.change(() => $getRoot().getFirstChild().append($createTextNode('a`b').setFormat('code')));
    assert.deepEqual(shown(other.text()), shown('x`a```b`'));
});

test('a line of a paragraph that reads as another block keeps what it is', () => {
    const here = editor('a');
    here.change(() => $getRoot().getFirstChild().append($createLineBreakNode(), $createTextNode('- b')));
    assert.deepEqual(blocksOf(here.text()).map(({ kind }) => kind), ['p']);
});

test('Enter goes on with a list and leaves it at an empty entry, and a new line in one is a new entry', () => {
    const here = editor('3. one');
    here.end();
    here.press(INSERT_PARAGRAPH_COMMAND);
    here.type('two');
    here.press(INSERT_LINE_BREAK_COMMAND, false);
    here.type('three');
    here.press(INSERT_PARAGRAPH_COMMAND);
    here.press(INSERT_PARAGRAPH_COMMAND);
    here.type('four');
    here.press(INSERT_LINE_BREAK_COMMAND, false);
    here.type('five');
    assert.equal(here.text(), '3. one\n4. two\n5. three\n\nfour\nfive');
});

test('the buttons turn blocks into one kind and back', () => {
    const here = editor('one\ntwo\n\nthree');
    const all = () => here.change(() => $getRoot().select(0, $getRoot().getChildrenSize()));
    for (const [kind, want] of [['list', '- one\n- two\n- three'], ['steps', '1. one\n2. two\n3. three'], ['heading', '## one\n\n## two\n\n## three'], ['heading', 'one\n\ntwo\n\nthree'], ['steps', '1. one\n2. two\n3. three'], ['steps', 'one\n\ntwo\n\nthree']]) {
        all();
        here.turn(kind);
        assert.equal(here.text(), want, kind);
    }
});

const WORD = `<html><head><style>p { color: red }</style><title>Mail</title></head><body><!--StartFragment-->
<h1 style="color: red">Set <i>up</i></h1><p>A <b>bold</b> <em>slanted</em> <u>line</u> <span style="color:red">in red</span>
with <code>code</code> and <a href="javascript:alert(1)">a link</a>.<br>Next</p><script>alert(1)</script><img src="https://evil.example/x.png" alt="Logo">
<table><tr><th>Name</th><td>Ada</td></tr><tr><th>Role</th><td>Admin</td></tr></table>
<ol start="3"><li>One<ul><li><p>Below</p></li></ul></li><li>Two</li></ol><!--EndFragment--></body></html>`;

test('a paste from elsewhere brings its words and our marks, and nothing else', () => {
    const given = [];
    document.implementation = { createHTMLDocument: () => ({ body: Object.assign(new Element('body'), { setHTML(html) { given.push(html); this.replaceChildren(...parsed(html).childNodes); } }) }) };
    Element.prototype.setHTML = () => {};
    const here = editor();
    here.paste({ 'text/html': WORD, 'text/plain': 'not this' });
    assert.equal(here.text(), '## Set up\n\nA **bold** slanted line in red with `code` and a link.\nNext\n\nName Ada\n\nRole Admin\n\n3. One\n\n- Below\n\n4. Two');
    here.paste({ 'text/html': '<b id="docs-internal"><p>All</p><p>of it</p></b>' });
    assert.ok(!here.text().includes('**All') && here.text().endsWith('4. TwoAll\n\nof it'), here.text());
    here.put('');
    here.paste({ 'text/html': '<ul><li>x<ul><li>y</li></ul></li><li>z</li></ul>' });
    assert.equal(here.text(), '- x\n- y\n- z');
    here.put('');
    here.paste({ 'text/html': '<p title="> style=" style="color: red">a style=b</p><p STYLE="x">c</p>' });
    assert.equal(here.text(), 'a style=b\n\nc');
    assert.doesNotMatch(given.at(-1), /<[^>]*[\s"]style\s*=\s*["x]/i);
    delete Element.prototype.setHTML;
    const plain = editor();
    plain.paste({ 'text/html': WORD, 'text/plain': '## One\r\n- **two**\r\nhttps://a.example' });
    assert.equal(plain.text(), '## One\n\n- **two**\n\nhttps://a.example');
    const line = editor('Photos', 'line');
    line.end();
    line.paste({ 'text/plain': ' of\n\n- **us**' });
    assert.equal(line.text(), 'Photos of **us**');
});

test('a picture comes into a text only where it is to be had', async () => {
    const here = editor();
    here.paste({ 'text/plain': `![A plan](picture:${PLAN})\n![Lost](picture:${'q'.repeat(22)})` });
    assert.equal(here.text(), `![A plan](picture:${PLAN})\n\nLost`);
    const files = [{ name: 'x.png' }];
    here.paste({}, files);
    await null;
    assert.deepEqual(here.told.files, files);
});

test('what is copied comes back as it was, and elsewhere as our marks', () => {
    const copied = {};
    const here = editor(`## One\n\n1. two **three** four\n2. five\n\n![A plan](picture:${PLAN})`);
    const copy = () => here.press(COPY_COMMAND, { clipboardData: { setData: (type, text) => (copied[type] = text) }, composedPath: () => [], target: null, preventDefault() {} });
    Object.defineProperty(Element.prototype, 'innerHTML', { configurable: true, get() { return 'drawn'; } });
    here.change(() => $getRoot().select(0, $getRoot().getChildrenSize()));
    copy();
    assert.equal(copied['text/plain'], here.text());
    const other = editor();
    other.paste(copied);
    assert.equal(other.text(), here.text());
    here.choose('three');
    copy();
    assert.equal(copied['text/plain'], '**three**');
});

test('a description is one line without blocks', () => {
    for (const text of ['- one', '## two', '1. three', 'a **b** `c`', `![x](picture:${PLAN})`]) {
        const here = editor(text, 'line');
        here.end();
        here.type('!');
        here.press(INSERT_PARAGRAPH_COMMAND);
        here.press(INSERT_LINE_BREAK_COMMAND, false);
        assert.equal(here.text(), `${text}!`);
    }
});

test('a picture moves past the block beside it, and goes', () => {
    const here = editor(`a\n\n![A plan](picture:${PLAN})\n\n- b\n- c`);
    const [{ key, first, last }] = here.told.seen.pictures;
    assert.deepEqual([first, last], [false, false]);
    here.move(key, 1);
    assert.equal(here.text(), `a\n\n- b\n- c\n\n![A plan](picture:${PLAN})`);
    assert.equal(here.told.seen.pictures[0].last, true);
    here.move(key, -1);
    here.move(key, -1);
    here.say(key, 'The [new]\nplan');
    assert.equal(here.text(), `![The [new] plan](picture:${PLAN})\n\na\n\n- b\n- c`);
    here.remove(key);
    assert.equal(here.text(), 'a\n\n- b\n- c');
});

test('a link is a whole address with room around it', () => {
    const here = editor('see');
    here.end();
    for (const address of ['a.example', 'http://a.example', 'https://x@y.example', 'https://a.example and']) assert.equal(here.link(address), false, address);
    assert.ok(here.link('https://a.example/x'));
    assert.equal(here.text(), 'see https://a.example/x ');
});

const file = (name, type = 'image/png') => ({ name, type });
/** An editor that is given files. Each is drawn once the test says so, or not at all where its name says that. */
const given = (text, stored = 0) => {
    const here = editor(text);
    here.end();
    const waits = [];
    const said = [];
    const pictures = { all: {}, drawn: (drawing) => drawing, named: () => Array.from({ length: stored + here.told.seen.pictures.length }, (_, n) => `${n}`) };
    const added = adding({ pictures: () => pictures, draw: ({ name }) => new Promise((done) => waits.push(() => done(name.startsWith('bad') ? null : { id: name.padEnd(22, '-') }))), place: here.place, put: here.picture, say: (says) => said.push(says) });
    const draw = async () => { await new Promise(setImmediate); waits.shift()?.(); await new Promise(setImmediate); };
    return { ...here, ...added, draw, said, order: () => blocksOf(here.text()).map((block) => (block.kind === 'img' ? block.id.replace(/-+$/, '') : block.items.flat().map(({ text }) => text).join(''))) };
};

test('pictures given together stand in their order, where the caret was when they were given', async () => {
    for (const [text, want] of [['one\n\ntwo', ['one', 'a', 'b', 'c', 'two, and more']], ['', ['a', 'b', 'c', ', and more']]]) {
        const here = given(text);
        here.change(() => $getRoot().getFirstChild().selectEnd());
        const first = [];
        here.take(['a', 'b', 'c'].map((name) => file(name)), (key) => first.push(key));
        await here.draw();
        here.end();
        here.type(', and more');
        await here.draw();
        await here.draw();
        assert.deepEqual(here.order(), want);
        assert.deepEqual(first, [here.told.seen.pictures[0].key]);
    }
});

test('of files given together those come in that have room, with what is still drawn, and the others are said at once', async () => {
    const here = given('', MOST_PICTURES - 3);
    here.take([file('a'), file('b')]);
    here.take([file('c'), file('d')]);
    assert.match(here.said.at(-1), /^There can be no more than 12 pictures/);
    for (let n = 0; n < 4; n++) await here.draw();
    assert.deepEqual([here.order(), await here.done()], [['a', 'b', 'c'], true]);
});

test('a save waits for the pictures, and is held back only by a fault that comes while it waits', async () => {
    const here = given('');
    here.take([file('bad.png'), file('a')]);
    assert.equal(here.said.at(-1), 'Reading the picture.');
    let done = null;
    void here.done().then((to) => (done = to));
    await here.draw();
    assert.deepEqual([done, here.said.at(-1)], [null, 'bad.png is no picture this browser can read. Reading the picture.']);
    await here.draw();
    assert.deepEqual([done, here.said.at(-1), here.order()], [false, 'bad.png is no picture this browser can read.', ['a']]);
    assert.deepEqual([await here.done(), here.said.at(-1)], [true, '']);
    here.take([file('bad.png'), file('notes.txt', 'text/plain')]);
    assert.equal(here.said.at(-1), 'notes.txt is no picture this browser can read. Reading the picture.');
    await here.draw();
    assert.equal(await here.done(), true);
});

test('what the editor says stands in the large editor while that is open', () => {
    const drawn = (large) => renderToStaticMarkup(createElement(Room, { large, until: ', then Send', says: 'too many' }, 'text'));
    assert.match(drawn(true), /<dialog>texttoo many, then Send<\/dialog>/);
    assert.equal(drawn(false), 'texttoo many');
});

test('a message has every mark but no picture, and says its rule where it is empty', () => {
    const drawn = (more) => renderToStaticMarkup(createElement(Editor, { id: 'm-text', label: 'Message', form: 'message', most: 500, rule: '1 to 500 characters.', heading: 'h3', value: '', type() {}, settles: () => () => {}, ...more }));
    const tools = (html) => [...html.matchAll(/<button[^>]*?(?: aria-label="([^"]+)"[^>]*)?>(.*?)<\/button>/g)].map(([, label, words]) => label ?? words);
    const every = ['Heading', 'Bulleted list', 'Numbered list', 'Bold', 'Code', 'Link'];
    assert.deepEqual(tools(drawn({})), [...every, 'Open large']);
    assert.deepEqual(tools(drawn({ form: 'text', pictures: { all: {}, named: () => [] } })), [...every, 'Picture', 'Open large']);
    assert.deepEqual([false, true].map((wrong) => drawn({ wrong }).includes('1 to 500 characters.')), [false, true]);
});

test('a picture given to a message is refused with a word, and one pasted as a mark is only its words', () => {
    const said = [];
    const nothing = () => assert.fail('a message takes no picture');
    const added = adding({ pictures: () => undefined, draw: nothing, place: nothing, put: nothing, say: (says) => said.push(says) });
    added.take([file('a')]);
    assert.deepEqual(said, ['There are no pictures in this text.']);
    const here = editor();
    here.paste({ 'text/plain': `![A plan](picture:${'q'.repeat(22)})` });
    assert.equal(here.text(), 'A plan');
});

test('the editor of a message says from the 501st character on that it is too long, whatever the character', () => {
    const drawn = (value) => renderToStaticMarkup(createElement(Editor, { id: 'm-text', label: 'Message', form: 'message', most: 500, value, type() {}, settles: () => () => {} }));
    for (const letter of ['a', '\u{1f600}']) assert.deepEqual([500, 501].map((n) => /At most 500 characters\. 1 too many\./.test(drawn(`\n${letter.repeat(n)} `))), [false, true]);
});

test('words of a message that look like a mark are sent as words, and are still words in the editor', () => {
    for (const words of ['- one', '## two', '1. three']) {
        const here = editor();
        here.change(() => $getRoot().getFirstChild().append($createTextNode('x')));
        here.end();
        here.type(words);
        here.change(() => $getRoot().getFirstChild().getFirstChild().spliceText(0, 1, ''));
        const sent = textOf(here.text());
        assert.deepEqual(blocksOf(sent).map(({ kind }) => kind), ['p'], sent);
        assert.equal(sent.trim(), words);
        const again = editor(sent);
        again.end();
        again.type('!');
        assert.equal(textOf(again.text()), `${sent}!`);
    }
});
