import assert from 'node:assert/strict';
import { test } from 'node:test';
import { remindersOf } from '../script/tiles.ts';
import { parts } from './drawn.mjs';

const { Reminders, markup } = await parts('reminders', ['components/reminders.tsx']);
const draw = (...all) => markup(Reminders, { all, dismiss: () => {} });
const message = (id, text = 'Hello') => ({ kind: 'message', id, text, sent: 1_798_675_200 });
const [PASSKEY, BACKUP, KEK, PEPPER] = ['one-passkey', 'backup-overdue', 'rotate-kek', 'rotate-pepper'].map((kind) => ({ kind }));
const textOf = (html) => html.replace(/<[^>]+>/g, '');

test('a message is drawn with its marks, its link says its whole address, and what is hostile stays text', () => {
    const said = (text) => /<div class="said">(.*?)<\/div>/s.exec(draw(message('a', text)))[1];
    assert.equal(said('Who has the key?'), '<p>Who has the key?</p>');
    assert.equal(said('## One\n**two** `three`\n- https://a.example/x?y=1.'), '<h2>One</h2><p><strong>two</strong> <code>three</code></p><ul><li><a href="https://a.example/x?y=1">https://a.example/x?y=1</a>.</li></ul>');
    for (const hostile of ['<b>bold</b>', '<img src=x onerror=alert(1)>', 'javascript:alert(1)', 'data:text/html,x', 'http://a.example', 'https://good.example@evil.example/', '[bank](https:evil.example)', '**open', '`open'])
        assert.equal(said(hostile), `<p>${hostile.replaceAll('<', '&lt;').replaceAll('>', '&gt;')}</p>`);
});

test('a kind that is not known and a missing list draw nothing, and what is known keeps its order', () => {
    assert.match(draw(...remindersOf({ services: [] }), ...remindersOf({ reminders: [{ kind: 'a-new-kind', id: 1 }, {}] })), /^<div class="box reminders"[^>]*><\/div>$/);
    const all = [message('a'), BACKUP, KEK, PEPPER, PASSKEY];
    assert.deepEqual(remindersOf({ reminders: [all[0], { kind: 'a-new-kind' }, ...all.slice(1)] }), all);
});

test('the services that nobody sees are named, and each name leads to its service', () => {
    const [radio, tea] = ['Radio', '<b>Tea</b>'].map((name, i) => ({ id: `${i}`.repeat(22), name }));
    const html = draw(...remindersOf({ reminders: [{ kind: 'unseen-services', services: [radio, tea] }] }));
    assert.match(textOf(html), /^Seen by nobody, as they are in no group: Radio, &lt;b&gt;Tea&lt;\/b&gt;Each/);
    assert.deepEqual([...html.matchAll(/href="([^"]+)"/g)].map(([, to]) => to), [`/services#service=${radio.id}`, `/services#service=${tea.id}`, '/services']);
});

test('an id that is a path is no reminder', () => {
    assert.throws(() => remindersOf({ reminders: [message('../account')] }));
    assert.throws(() => remindersOf({ reminders: [{ kind: 'unseen-services', services: [{ id: '../account', name: 'Radio' }] }] }));
});

test('the reminder of one passkey has its words, and its link says its name whole', () => {
    const html = draw(PASSKEY);
    assert.match(textOf(html), /^You have one passkeySet up a second device, in case you lose the first\.Add a second device$/);
    assert.match(html, /<a href="\/account"/);
});

test('the reminder of a rotation that waits names the command that goes on with it', () => {
    const html = draw(...remindersOf({ reminders: [KEK, PEPPER] }));
    assert.match(html, /The key-encryption key is not fully.*<code>ident cloudflare rotate kek<\/code>.*The pepper is not fully.*<code>ident cloudflare rotate pepper<\/code>/s);
});
