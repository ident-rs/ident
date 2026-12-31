import assert from 'node:assert/strict';
import { test } from 'node:test';
import { renaming } from '../script/rename.ts';

const page = (t) => {
    const at = Object.fromEntries(['name', 'named', 'naming', 'rename'].map((id) => [id, Object.assign(new EventTarget(), { hidden: id === 'naming', value: '', setAttribute() {}, select() {}, focus() {} })]));
    globalThis.document = { getElementById: (id) => at[id] ?? null };
    t.after(() => delete globalThis.document);
    const sent = [];
    const press = (id, type, more = {}) => at[id].dispatchEvent(Object.assign(new Event(type), more));
    return { at, sent, press, ...renaming((name) => sent.push(name)) };
};

test('the name that shows is sent too, since the account may have another by now, and the field closes once it is saved', (t) => {
    const { at, sent, press, called, saved } = page(t);
    called('Ada', '1');
    press('rename', 'click');
    press('naming', 'submit');
    called('Ada', '1');
    assert.deepEqual([sent, at.naming.hidden, at.named.hidden], [['Ada'], false, true]);
    saved();
    assert.deepEqual([at.naming.hidden, at.named.hidden], [true, false]);
});

test('Escape closes the field and sends nothing', (t) => {
    const { at, sent, press, called } = page(t);
    called('Ada', '1');
    press('rename', 'click');
    press('naming', 'keydown', { key: 'Escape' });
    assert.deepEqual([sent, at.naming.hidden], [[], true]);
});
