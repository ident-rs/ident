import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { drawn } from '../script/reminders.ts';
import { remindersOf } from '../script/tiles.ts';
import { drawnIn, opened } from './dom.mjs';

const page = () => {
    opened(`<body><main id="main"></main>${readFileSync(join(import.meta.dirname, '../parts/reminders.html'), 'utf8')}</body>`);
    const pressed = [];
    const [main, box] = ['main', 'reminders'].map((id) => document.getElementById(id));
    return { main, box, pressed, draw: (...reminders) => drawn(reminders, (id) => pressed.push(id)) };
};
const message = (id, text = 'Hello') => ({ kind: 'message', id, text, sent: 1_798_675_200 });
const [PASSKEY, BACKUP, KEK, PEPPER] = ['one-passkey', 'backup-overdue', 'rotate-kek', 'rotate-pepper'].map((kind) => ({ kind }));

test('a message is drawn with its marks, its link says its whole address, and what is hostile stays text', () => {
    const { box, draw } = page();
    const said = (text) => (draw(message('a', text)), drawnIn(box.querySelector('.said')));
    assert.equal(said('Who has the key?'), '<p>Who has the key?</p>');
    assert.equal(said('## One\n**two** `three`\n- https://a.example/x?y=1.'), '<h2>One</h2><p><strong>two</strong> <code>three</code></p><ul><li><a href="https://a.example/x?y=1">https://a.example/x?y=1</a>.</li></ul>');
    for (const hostile of ['<b>bold</b>', '<img src=x onerror=alert(1)>', 'javascript:alert(1)', 'data:text/html,x', 'http://a.example', 'https://good.example@evil.example/', '[bank](https:evil.example)', '**open', '`open'])
        assert.equal(said(hostile), `<p>${hostile.replaceAll('<', '&lt;').replaceAll('>', '&gt;')}</p>`);
});

test('a kind that is not known and a missing list draw nothing, and what is known keeps its order', () => {
    const { box, draw } = page();
    draw(...remindersOf({ services: [] }), ...remindersOf({ reminders: [{ kind: 'a-new-kind', id: 1 }, {}] }));
    assert.equal(box.children.length, 0);
    const all = [message('a'), BACKUP, KEK, PEPPER, PASSKEY];
    assert.deepEqual(remindersOf({ reminders: [all[0], { kind: 'a-new-kind' }, ...all.slice(1)] }), all);
});

test('the services that nobody sees are named, and each name leads to its service', () => {
    const { box, draw } = page();
    const [radio, tea] = ['Radio', '<b>Tea</b>'].map((name, i) => ({ id: `${i}`.repeat(22), name }));
    draw(...remindersOf({ reminders: [{ kind: 'unseen-services', services: [radio, tea] }] }));
    assert.equal(box.querySelector('p').childNodes.map((one) => one.textContent).slice(0, 2).join(''), 'Seen by nobody, as they are in no group: Radio, <b>Tea</b>');
    assert.deepEqual(box.querySelectorAll('a').map(({ href }) => href), [`/services#service=${radio.id}`, `/services#service=${tea.id}`, '/services']);
});

test('an id that is a path is no reminder', () => {
    assert.throws(() => remindersOf({ reminders: [message('../account')] }));
    assert.throws(() => remindersOf({ reminders: [{ kind: 'unseen-services', services: [{ id: '../account', name: 'Radio' }] }] }));
});

test('the reminder of one passkey has its words, and its link says its name whole', () => {
    const { box, draw } = page();
    draw(PASSKEY);
    assert.equal(box.querySelector('p').textContent, 'You have one passkeySet up a second device, in case you lose the first.');
    const link = box.querySelector('a');
    assert.deepEqual([link.textContent, link.href], ['Add a second device', '/account']);
});

test('the reminder of a rotation that waits names the command that goes on with it', () => {
    const { box, draw } = page();
    draw(...remindersOf({ reminders: [KEK, PEPPER] }));
    const said = [...box.children].map((row) => [row.querySelector('p').textContent.split(' fully ')[0], row.querySelector('code').textContent]);
    assert.deepEqual(said, [
        ['The key-encryption key is not', 'ident cloudflare rotate kek'],
        ['The pepper is not', 'ident cloudflare rotate pepper'],
    ]);
});

test('the focus of a message that goes moves to the next button, or else to the main part', () => {
    const { main, box, draw, pressed } = page();
    const [one, two] = [message('a'), message('b')];
    draw(one, two, PASSKEY);
    const [first, second] = box.querySelectorAll('button');
    first.focus();
    first.dispatchEvent(new Event('click'));
    assert.deepEqual([pressed, document.activeElement === first], [['a'], true]);
    draw(two, PASSKEY);
    assert.ok(document.activeElement === second);
    draw(PASSKEY);
    assert.ok(document.activeElement === box.querySelector('a'));
    draw();
    assert.ok(document.activeElement === main);
});

test('the focus stays where it is when another message goes', () => {
    const { box, draw } = page();
    draw(message('a'), message('b'), message('c'));
    const last = box.querySelectorAll('button')[2];
    last.focus();
    draw(message('b'), message('c'));
    assert.ok(document.activeElement === last && box.contains(last));
});
