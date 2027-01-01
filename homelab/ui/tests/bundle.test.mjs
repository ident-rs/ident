import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { cpSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, test } from 'node:test';
import { pathToFileURL } from 'node:url';
import { fixtures as people } from '../fixtures/admin.ts';
import { fixtures as applications } from '../fixtures/applications.ts';
import { fixtures as groups } from '../fixtures/groups.ts';
import { fixtures as history } from '../fixtures/history.ts';
import { fixtures as services } from '../fixtures/services.ts';
import { build } from '../tools/build.mjs';
import { strict } from '../tools/screens.mjs';

const ui = join(import.meta.dirname, '..');
const packages = join(ui, 'node_modules');
const from = (path) => import(pathToFileURL(join(packages, 'rolldown/dist', path)));
const { parseAst } = await from('parse-ast-index.mjs');
const { rolldown } = await from('index.mjs');
const scratch = mkdtempSync(join(tmpdir(), 'ui-screens.'));
after(() => rmSync(scratch, { recursive: true, force: true }));

const filesIn = (out) => new Map(JSON.parse(readFileSync(join(out, 'manifest.json'), 'utf8')).map(({ path, file, sha256 }) => [path, { sha256, text: readFileSync(join(out, file), 'utf8') }]));
const built = async (name, from) => {
    const out = join(scratch, name);
    const names = await build(ui, out, from);
    return { names, files: filesIn(out) };
};
const all = await built('all', packages);
const sums = ({ files }) => [...files].map(([path, { sha256 }]) => `${path} ${sha256}`);

test('the same files come from another folder, and the second time', async () => {
    const other = join(scratch, "components/and it's/deeper");
    cpSync(ui, other, { recursive: true, dereference: true, filter: (path) => !path.includes('node_modules') });
    assert.deepEqual(sums(await built('again', packages)), sums(all));
    const out = join(scratch, 'moved');
    execFileSync(process.execPath, [join(other, 'tools/build.mjs'), out, packages], { cwd: other, stdio: 'pipe' });
    assert.deepEqual(sums({ files: filesIn(out) }), sums(all));
});

test('a plain page is the same bytes without the screens, and loads nothing of them', async () => {
    const plain = await built('plain');
    assert.ok(plain.files.has('/login') && !plain.files.has('/groups'));
    assert.deepEqual(sums(all).filter((sum) => sums(plain).includes(sum)), sums(plain));
    const theirs = [...all.files.keys()].filter((path) => !plain.files.has(path) && path.startsWith('/ui/')).map((path) => path.split('/').pop()).sort();
    for (const [path, { text }] of plain.files) for (const name of theirs) assert.ok(!text.includes(`/${name}`), `${path} names ${name}`);
});

test('the editor is a script of its own, which no page loads and the scripts ask for only by name', () => {
    const scripts = [...all.files].filter(([path]) => path.endsWith('.js'));
    const holds = scripts.filter(([, { text }]) => text.includes('application/x-ident-text')).map(([path]) => path.split('/').pop());
    assert.deepEqual(holds, ['editor.js']);
    const named = [...all.files].filter(([, { text }]) => text.includes('/editor.js')).map(([path, { text }]) => [path.split('/').pop(), text.match(/.{7}.\.?\/editor\.js/g)]);
    assert.deepEqual(named, [['parts.js', ['import(`./editor.js']]]);
    for (const [path, { text }] of all.files) if (!path.endsWith('editor.js')) assert.ok(!/createEditor|LexicalEditor|COPY_COMMAND/.test(text), path);
});

test('NOTICES.md names every package that is shipped, and no other', () => {
    const [, said] = /The scripts of the administrators' pages hold(.*?)\n## /s.exec(readFileSync(join(ui, '../../NOTICES.md'), 'utf8'));
    const named = [...said.matchAll(/^- .*$/gm)].flatMap(([line]) => [...line.matchAll(/`([^`]+)`/g)].map((one) => one[1]));
    assert.deepEqual(named.sort(), all.names);
});

test('the lock has the versions that package.json asks for', () => {
    const [asked, lock] = ['package.json', 'package-lock.json'].map((name) => JSON.parse(readFileSync(join(ui, name), 'utf8')));
    for (const kind of ['dependencies', 'devDependencies']) assert.deepEqual(lock.packages[''][kind], asked[kind]);
});

const screen = (body, head = '') => `${head}\nimport { List } from '../components/list.tsx';\nexport const page = ({ rows }) => ${body};\n`;
const check = (source) => strict('a.tsx', source, parseAst, (name) => (name === 'say' ? name : undefined));

test('a screen holds our parts and words, and nothing else', () => {
    check(screen('<><List rows={rows} /><p>{rows.length} <strong>people</strong></p><ul>{rows.map((one) => <li key={one.id}>{one.name}</li>)}</ul></>'));
    const refused = {
        'a table': '<table><tbody /></table>',
        'a dialog': '<dialog open />',
        'a button': '<button type="button">Go</button>',
        'an input': '<input />',
        'a list of divs': '<div>{rows.map((one) => <div key={one.id}>{one.name}</div>)}</div>',
        'a look': '<p style={{ color: "red" }}>Red</p>',
        'a look at a part': '<List rows={rows} style={{ color: "red" }} />',
        'a class': '<p className="row">Row</p>',
        'an act on a word': '<p onClick={() => rows.pop()}>Go</p>',
        'attributes without names': '<List {...rows} />',
        'the document': 'document.createElement("table")',
        'the window': 'globalThis.document.body',
        'a tag behind a name': '(() => { const Tag = "table"; return <Tag />; })()',
        'a tag behind the name of a part': '(() => { const List = "table"; return <List />; })()',
        'a tag that changes': '(() => { let Tag = () => null; Tag = "table"; return <Tag />; })()',
        'a tag that is given': '(({ Tag }) => <Tag />)({ Tag: "table" })',
    };
    for (const [what, body] of Object.entries(refused)) assert.throws(() => check(screen(body)), /a\.tsx:\d+: has /, what);
    for (const head of ["import { createElement } from 'react';", "import { Dialog } from '@base-ui/react/dialog';", "import { byId } from '../script/say.ts';", "import './own.css';"]) assert.throws(() => check(screen('<p />', head)), /a\.tsx:\d+: imports from /, head);
    assert.throws(() => check(screen('<p />', '/** @jsxImportSource react */')), /@jsxImportSource/);
});

test('a screen gets nothing that works on the page through another script', async () => {
    const other = join(scratch, 'through');
    cpSync(ui, other, { recursive: true, dereference: true, filter: (path) => !path.includes('node_modules') });
    writeFileSync(join(other, 'script/rows.ts'), "import { byId } from './say.ts';\nexport const rows = (): void => byId('admin').append('a row');\n");
    const groups = join(other, 'screens/groups.tsx');
    writeFileSync(groups, `import { rows } from '../script/rows.ts';\n${readFileSync(groups, 'utf8')}`);
    await assert.rejects(build(other, join(scratch, 'refused'), packages), /groups\.tsx:1: imports from \.\.\/script\/rows\.ts, and say\.ts works on the page/);
});

/** A screen as React draws it before any effect; what lies over the page, such as a question, is not in it. */
const drawn = async (name, fixtures, hash = '') => {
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
            resolveId: (id) => (id === name ? id : null),
            load: (id) => (id === name ? `export { page } from '${ui}/screens/${name}.tsx'; export { Telling } from '${ui}/components/said.tsx'; export { createElement } from 'react'; export { renderToStaticMarkup } from 'react-dom/server';` : null),
        }],
    });
    await bundle.write({ dir: join(scratch, 'drawn'), format: 'es', entryFileNames: `${name}.mjs` });
    await bundle.close();
    globalThis.addEventListener = () => {};
    globalThis.location = { hash };
    const { page, Telling, createElement, renderToStaticMarkup } = await import(pathToFileURL(join(scratch, `drawn/${name}.mjs`)));
    return Object.fromEntries(Object.entries(fixtures).map(([state, shown]) => [state, renderToStaticMarkup(createElement(Telling, null, page.draw(shown, {})))]));
};

test('the page Groups says its state under any question', async () => {
    const html = await drawn('groups', groups);
    const says = {
        loading: /role="status">Reading\./,
        ready: />6 groups<.*<caption[^>]*>List of groups<.*href="#group=household".*Nextcloud, Grafana, Notes/,
        empty: /There are no groups yet\./,
        unread: /role="alert">This could not be read\.<.*>Read again</,
        'signed-out': /You are signed out\. <a href="\/login">/,
        forbidden: /Only an administrator can see this page\./,
        unproven: /Not confirmed, so nothing is changed\./,
        open: /aria-current="true">household<.*<h2[^>]*>household<.*Applications that household opens.*>Rename<.*>Remove</,
        following: /People still follow the last rename or removal\..*the change holds for everybody already\. Do not go back to an older version until it is over\./,
        partly: /Some people could not be read/,
        nobody: /Nobody is in this group\..*None\..*None\./,
        role: /Applications that finance opens.*Grafana gives a role by this group\./,
        declared: /stands in the applications file/,
        gone: /This group is not here<.*It was removed or renamed\./,
    };
    for (const [state, want] of Object.entries(says)) assert.match(html[state], want, state);
    assert.doesNotMatch(html.declared, />Rename</);
    for (const [state, text] of Object.entries(html)) assert.doesNotMatch(text, /<style|<script/, state);
});

test('the page History says its state under any question', async () => {
    const html = await drawn('history', history);
    const says = {
        loading: /role="status">Reading\./,
        ready: />Export as CSV<.*<button[^>]*>Filter<small>Everything<.*>13 entries, and older ones\. The file holds all.*href="#entry=54">Change the groups of Alan Turing \(alan\)<.*Groups: guests → choir, guests<.*Grace Hopper \(grace\)<.*>Done<.*An entry is missing here<.*This entry cannot be read<.*The operator&#x27;s command<.*>Show older</,
        all: /Each entry stays for a year\./,
        empty: /Nothing here\. What administrators do is noted from this version on\./,
        unread: /role="alert">This could not be read\.<.*>Read again</,
        'signed-out': /You are signed out\. <a href="\/login">/,
        forbidden: /Only an administrator can see this page\./,
        searching: /<small>Delete somebody<.*>Show everything<.*role="status">Reading\./,
        nothing: /<small>Signing keys, from .*Nothing fits this filter\./,
        'of-a-group': /<small>Groups, choir<.*Rename the group singers</,
        'of-a-person': /<small>Alan Turing \(alan\)</,
        changed: /aria-current="true">Change the groups of Alan Turing \(alan\)<.*<h2[^>]*>Change the groups of Alan Turing \(alan\)<.*>Done<.*href="\/admin#person=id-grace">Grace Hopper \(grace\)<.*Safari on iPhone<.*<caption>What was changed<.*>Before<.*>After<.*>guests<\/td>.*>choir, guests<\/td>.*>request-54<.*>Show only this<.*href="\/admin#person=id-alan"/,
        unsure: />Not known<\/span> Set out to do this\. Whether it was done is not known\.<.*Group household, Grace Hopper</,
        refused: />Refused<\/span> There has to be an administrator\./,
        values: /Changed too, without the value here: address, text\./,
        missing: /<h2[^>]*>An entry is missing here<.*deleted from outside, or lost/,
        damaged: /<h2[^>]*>This entry cannot be read<.*damaged, or a later version wrote it/,
        operator: /<dd>The operator&#x27;s command<\/dd>.*Keys that leaked</,
        gone: /<h2[^>]*>This entry is not here<.*An entry goes after a year\./,
        'look-unread': /<h2[^>]*>Entry 7<.*This could not be read\./,
    };
    for (const [state, want] of Object.entries(says)) assert.match(html[state], want, state);
    for (const [state, text] of Object.entries(html)) assert.doesNotMatch(text, /<style|<script/, state);
});

test('the page Applications says its state under any question', async () => {
    const html = await drawn('applications', applications);
    const says = {
        loading: /role="status">Reading\./,
        ready: />6 applications<.*>Export as CSV<.*The file holds everybody.*aria-label="Choose Grafana".*<a class="in-row" href="\/groups#group=finance">finance<\/a>, .*<span class="missing">Nobody</,
        empty: /There are no applications yet\./,
        waiting: /The signing keys are being prepared\. Applications can be added from [^<]+\.<.*There are no applications yet\./,
        'waiting-new': /The signing keys are being prepared\. Applications can be added within an hour and a half\.<.*<option(?![^>]*disabled)[^>]*>RS256</s,
        unread: /role="alert">This could not be read\.<.*>Read again</,
        open: /<p><span class="mono">grafana<.*Who can enter.*Through household.*Groups that can enter.*Passkey only.*>New secret<.*>Remove</,
        partly: /Who can enter<.*Some people could not be read.*>Read again<.*Through household/,
        file: /<a class="in-row" href="\/groups#group=network-keepers">network-keepers<\/a>.*<code>ident cloudflare deploy --clients.*<dt>Redirect addresses<\/dt><dd>https:\/\/wiki\.example\/callback</,
        nobody: /Nobody can enter\. Pick a group below\..*Nobody can enter\. Pick at least one group\./,
        untold: /Not told that somebody signed out<|Not told that Grace Hopper signed out</,
        mend: /Nobody can sign in to it\.<.*Not saved\. Save it again to repair it\./,
        unreadable: /An application that cannot be read<.*Remove it, and add it again\./,
        gone: /This application is not here<.*It was removed\./,
        typed: /Not saved\. \d+ (?:person|people) can no longer enter\.<.*>Save</,
        group: /role="alert"[^>]*>Small letters, digits and -/,
        anew: /it begins anew, as if it were removed and added again/,
        undecided: /Another administrator changed this application while you were editing<.*<caption>Differences<.*It stays signed in by itself<small>Another administrator changed this<.*>Keep editing mine<.*>Discard mine and load theirs</,
        over: /It stays signed in by itself is taken over from another administrator.*>Save mine over theirs</,
        'known-unread': /could not be read\.<.*>Read again</,
        'ready-settings': /Its address<.*Filled in for Immich<.*>Add</s,
        secret: /Enter this in Grafana<.*The client secret is shown only now.*vGm2Zr0b3uJ8dN5qXyT7kLwE1sHfRc9aPoUi4BtMgVQ.*Copy<span class="unseen"> Client secret<.*>I have entered the secret</,
        entered: /What to enter in Grafana<.*https:\/\/id\.example\/\.well-known\/openid-configuration<.*What to do in Grafana</,
        chosen: /aria-label="Acts on the applications chosen"><p[^>]*>4 applications chosen<.*aria-haspopup="dialog"[^>]*>Groups</,
    };
    for (const [state, want] of Object.entries(says)) assert.match(html[state], want, state);
    assert.doesNotMatch(html.file, />New secret<|>Remove<|>Save</);
    assert.doesNotMatch(html.entered, /vGm2Zr0b/);
    assert.match(html['partly-list'], /Some people could not be read.*>Read again<.*>6 applications</);
    for (const state of ['partly', 'partly-list']) assert.doesNotMatch(html[state], /\d+ (?:person|people)[<,]|Nobody can enter\.|>People<\/th>|<td class="wide">\d+</, state);
    for (const [state, text] of Object.entries(html)) assert.doesNotMatch(text, /<style|<script|>Everybody</, state);
});

test('the page Services says its state under any question', async () => {
    const html = await drawn('services', services);
    const says = {
        loading: /role="status">Reading\./,
        ready: />7 services<.*>Text of the home page<.*<caption[^>]*>List of services<.*<th scope="rowgroup"[^>]*>[^<]*<a[^>]*>(?:Text|Add a text)<.*>Move Photos<.*<td class="wide"><span class="missing">Nobody</,
        empty: /Text of the home page<.*There are no services yet\./,
        unread: /role="alert">This could not be read\.<.*>Read again</,
        'signed-out': /You are signed out\. <a href="\/login">/,
        forbidden: /Only an administrator can see this page\./,
        partly: /Some people could not be read/,
        open: /<h2[^>]*>Photos<.*<p><span class="mono">https:\/\/.*>Logo<.*>Name<.*>Section<.*>Address<.*Who sees it<.*>Guide<small>Banner, Text, 3 apps<.*>Apps<.*>Remove</,
        reading: /<h2[^>]*>Photos<.*role="status">Reading\./,
        'one-unread': /<h2[^>]*>Photos<.*could not be read\.<.*>Read again</,
        nobody: /Seen by nobody, as they are in no group: .*Nobody sees it, as it is in no group\..*>Nobody shall see it<.*Nobody sees it\. Pick at least one group\./,
        typed: /Not saved\. 2 people do not see it any more\. 2 more people see it\.<.*>Save</,
        check: /role="alert"[^>]*>1 to 64 characters\..*A whole address with https:\/\/.*Small letters, digits and -.*Pick a device\./,
        'lost-picture': /role="alert">The banner is missing\..*role="alert">The logo is missing\./,
        page: /<h2[^>]*>Text of the home page</,
        written: /<h2[^>]*>Text of Household</,
        adrift: /<h2[^>]*>Text of Household</,
        undecided: /Another administrator changed this service while you were editing<.*<caption>Differences<.*>Keep editing mine<.*>Discard mine and load theirs</,
        over: /is taken over from another administrator.*>Save mine over theirs</,
        chosen: /aria-label="Acts on the services chosen"><p[^>]*>4 services chosen<.*aria-haspopup="dialog"[^>]*>Groups</,
    };
    for (const [state, want] of Object.entries(says)) assert.match(html[state], want, state);
    assert.doesNotMatch(html.hidden, />Nobody shall see it<|Seen by nobody, as/);
    assert.doesNotMatch(html.open, />Nobody shall see it</);
    assert.match(html.undecided, /\*\*backed up\*\*/);
    for (const [state, text] of Object.entries(html)) assert.doesNotMatch(text, /<style|<script|>Everybody</, state);
});

test('the page People says its state under any question', async () => {
    const html = await drawn('admin', people);
    const says = {
        loading: /role="status">Reading\./,
        ready: />42 people<.*aria-label="Show".*aria-pressed="true"[^>]*>All<small>42<.*>Administrators<small>2<.*>No account<small>1<.*Last backup: .*<caption[^>]*>List of people<.*aria-label="Choose Ada Lovelace".*href="#person=id-ada">Ada Lovelace<\/a><small>ada@id\.example<.*>No account</,
        empty: /There is nobody yet\./,
        partly: /Some people could not be read.*>Read again<.*The backup is overdue/,
        unread: /role="alert">This could not be read\. Reference: abcdefghijkl<.*>Read again</,
        'signed-out': /You are signed out\. <a href="\/login">/,
        forbidden: /Only an administrator can see this page\./,
        unproven: /Not confirmed, so nothing is changed\./,
        chosen: /aria-label="Acts on the people chosen"><p[^>]*>5 people chosen<.*>Groups<.*>Last day<.*>Turn off<.*>Sign out<.*>Choose nobody</,
        held: /A restore holds \d+ accounts<.*>Open all</,
        access: /<h2[^>]*>Grace Hopper<.*<span class="mono">grace<\/span> grace@id\.example<.*>Status<.*>Last here<.*>In 2 places<.*>Access<.*>Sign-in<.*>History<.*>Account<.*>Copy groups from a person<.*>Last day of access<.*Can enter<.*Through household/,
        typed: /Not saved\. Opens Accounts\.<.*>Save</,
        wrong: /role="alert"[^>]*>At most 96 groups\..*role="alert"[^>]*>Today or later\./,
        conflict: /Mary Somerville changed this person while you were editing<.*>Keep editing mine<.*>Discard mine and load Mary Somerville&#x27;s</,
        kept: />Save mine over Mary Somerville&#x27;s</,
        'sign-in': />Phone<.*Recovery codes<.*8 left<.*removed, unless they keep them\..*>Make a recovery link<.*Firefox on Linux<.*with the passkey Phone\..*>Sign out there<span class="unseen"> Firefox on Linux<.*with a password and a code.*>Sign out everywhere</,
        locked: /Locked until .* after wrong tries\. A passkey still works\.<.*No passkey\..*None left/,
        invited: /Invitation<.*Invitation open until .*>Send again by mail<.*>Make an invitation link</,
        link: /The link\. It works once, for seven days, and is shown only now\.<.*https:\/\/id\.example\/link#/,
        'sessions-unread': /Signed in<.*Could not be read<.*could not be read\.<.*>Read again</,
        'ways-unread': /It is not known whether they are locked.*Ways to sign in<.*could not be read\.<.*>Read again<.*Nowhere\./,
        'administrator-history': /Asked to open the account of Alan Turing<.*is noted before it is done/,
        history: /Asked to open the account of Alan Turing<.*The groups were changed<.*by Ada Lovelace<.*Something else<.*by the operator&#x27;s command<.*>Show older</,
        account: />Name<.*>Email address<.*Account id\. The logs name a person by it\.<.*>id-grace<.*Address not confirmed<.*>Confirm<.*>Member<.*>Make administrator<.*>Turn off<.*>Delete</,
        readdressed: /I know that this address is theirs<.*Not saved\. They are signed out here\./,
        administrator: /This is your own account\. You can lock yourself out here\.<.*An administrator has no last day\./,
        disabled: /Sign-in is off<.*>Turn on</,
        'held-one': /A restore holds this account<.*>Open<.*>Once open<.*>Active</,
        cut: /was cut short\. Delete this\..*>Delete</,
        gone: /This person is not here<.*They have no account here any more\./,
        invite: /One person<.*A list of people<.*>Username<.*>Make a link<.*>Send by mail</,
        checked: /1 of 4 lines can be sent<.*Nothing is sent yet\..*An account has this address already<.*>Send 1 invitation</,
        messages: />Groups and people<.*Sent<.*To everybody, by Ada Lovelace.*the group household.*>Remove</,
        'message-typed': />Groups<.*>People<.*Selected: Alan Turing</,
        'messages-none': /Nothing sent\./,
        crowded: /There are 8 messages, and no more can stand\. Remove one first\./,
    };
    for (const [state, want] of Object.entries(says)) assert.match(html[state], want, state);
    assert.doesNotMatch(html.partly, /\d+ people<|<small>\d+<\/small>/, 'no number that may be wrong');
    assert.doesNotMatch(html['sign-in'], />Send again by mail</);
    assert.doesNotMatch(html.administrator, />Last day of access</);
    for (const [state, text] of Object.entries(html)) assert.doesNotMatch(text, /<style|<script/, state);
});

test('a person, a group, an application and a service lead to their own history', async () => {
    for (const [name, { open, declared }, want] of [
        ['groups', groups, /href="\/history#history&amp;kind=group&amp;thing=(?:household|network-keepers)"/],
        ['applications', applications, /href="\/history#history&amp;kind=application&amp;thing=[gw]{43}"/],
        ['services', services, /href="\/history#history&amp;kind=service&amp;thing=[\w-]{22}"/],
        ['admin', { open: people.history }, /href="\/history#history&amp;person=id-[a-z]+"/],
    ]) for (const [state, text] of Object.entries(await drawn(name, { open, ...(declared && { declared }) }))) assert.match(text, want, `${name} ${state}`);
});

test('services move only while they stand as arranged', async () => {
    const moves = async (hash) => {
        const { ready } = await drawn('services', { ready: services.ready }, hash);
        return [/draggable="true"/.test(ready), />Move Photos</.test(ready), /To move services, clear the search and the sorting\./.test(ready)];
    };
    assert.deepEqual(await moves('#services'), [true, true, false]);
    for (const hash of ['#services&sort=name', '#services&sort=-section', '#services&find=photos']) assert.deepEqual(await moves(hash), [false, false, true], hash);
});

test('a table, a dialog and an input each come from one part', () => {
    const owners = { 'list.tsx': /<table\b/, 'dialog.tsx': /<dialog\b|@base-ui\/react\/(?:alert-)?dialog'/, 'field.tsx': /<(?:input|select|textarea)\b|@base-ui\/react\/(?:field|input|checkbox|radio)'/ };
    for (const file of readdirSync(join(ui, 'components')).filter((name) => name.endsWith('.tsx'))) {
        const source = readFileSync(join(ui, 'components', file), 'utf8');
        for (const [owner, what] of Object.entries(owners)) assert.equal(what.test(source), file === owner, `${file} ${what}`);
    }
});

test('the page of a screen is its frame', () => {
    for (const name of readdirSync(join(ui, 'screens')).filter((file) => file.endsWith('.tsx'))) {
        const page = name.replace('.tsx', '.html');
        assert.match(readFileSync(join(ui, 'pages', page), 'utf8'), /^<title>[^<]+<\/title>\n\{\{bar\}\}\n(?:<link rel="preload" as="fetch" href="[^"]+" crossorigin>\n)*<div id="admin"><\/div>\n(?:\{\{[a-z-]+\}\}\n)*$/, page);
    }
});

test('no part writes a style, and those of Base UI are off', () => {
    for (const file of readdirSync(join(ui, 'components')).filter((name) => name.endsWith('.tsx'))) assert.doesNotMatch(readFileSync(join(ui, 'components', file), 'utf8'), /<style|\bstyle=/, file);
    assert.match(readFileSync(join(ui, 'components/start.tsx'), 'utf8'), /<CSPProvider disableStyleElements>/);
});
