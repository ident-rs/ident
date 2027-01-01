import assert from 'node:assert/strict';
import { test } from 'node:test';
import { messages } from '../fixtures/admin.ts';
import { draftOf, faults, holds, messagesOf, textOf } from '../script/messages.ts';
import { endOf } from '../script/people.ts';
import { blocksOf } from '../script/prose.ts';

const typed = (more) => ({ to: 'everybody', groups: [], people: [], text: 'Hello', day: '', ...more });
const pad = (n) => String(n).padStart(2, '0');
const dayAt = (days) => {
    const at = new Date(Date.now() + days * 86_400_000);
    return `${at.getFullYear()}-${pad(at.getMonth() + 1)}-${pad(at.getDate())}`;
};

test('a message is sent as the host spells it, with the end after its last day', () => {
    assert.deepEqual(draftOf(typed({ text: ' \n\nHello\n\tyou \n', groups: ['guests'], people: ['id-ada'] })), { to: 'everybody', text: 'Hello\n\tyou' });
    assert.deepEqual(draftOf(typed({ to: 'some', groups: ['guests'], day: '2030-01-31' })), { to: { group: 'guests' }, text: 'Hello', until: new Date(2030, 1, 1).getTime() / 1000 });
    assert.deepEqual(draftOf(typed({ to: 'some', people: ['id-ada'] })).to, { person: 'id-ada' });
    assert.deepEqual(draftOf(typed({ to: 'some', groups: ['household', 'guests'], people: ['id-ada'] })).to, { several: { groups: ['guests', 'household'], people: ['id-ada'] } });
});

test('a first line that only looks like a mark is sent as words, and a mark as a mark', () => {
    for (const line of ['- one', '## two', '1. three', `![four](picture:${'p'.repeat(22)})`]) {
        assert.deepEqual(blocksOf(textOf(` \n  ${line}\n`)), [{ kind: 'p', start: 1, items: [[{ kind: 'text', text: `  ${line}` }]] }]);
        assert.equal(textOf(textOf(` ${line}`)), ` ${line}`);
        assert.equal(textOf(`\n${line} \n`), line);
    }
});

test('what the host would refuse is marked', () => {
    for (const [more, want] of [
        [{}, []],
        [{ text: ' \n\t ' }, ['m-text']],
        [{ text: '\u{1f600}'.repeat(500) }, []],
        [{ text: '\u{1f600}'.repeat(501) }, ['m-text']],
        [{ text: `\n${'a'.repeat(500)} \n` }, []],
        [{ text: 'a'.repeat(501) }, ['m-text']],
        [{ text: 'a\u0007' }, ['m-text']],
        [{ text: 'a\u0085b' }, ['m-text']],
        [{ to: 'some' }, ['m-to']],
        [{ to: 'some', people: Array.from({ length: 129 }, String) }, ['m-to']],
        [{ groups: ['guests'] }, []],
        [{ day: dayAt(0) }, []],
        [{ day: dayAt(-1) }, ['m-day']],
        [{ day: '9999-01-01' }, ['m-day']],
        [{ day: 'none' }, ['m-day']],
    ]) assert.deepEqual(faults(typed(more)), want, JSON.stringify(more).slice(0, 60));
});

test('the messages are read as the host sends them, and an answer that is not the host\'s is none', () => {
    const told = messages.map(({ until, ...one }) => ({ ...one, ...(until === null ? {} : { until }) }));
    assert.deepEqual(messagesOf({ messages: told }), messages);
    for (const wrong of [{ id: '../users' }, { to: 'nobody' }, { to: {} }, { sent: '1' }, { text: 1 }]) assert.equal(messagesOf({ messages: [{ ...told[0], ...wrong }] }), null);
    assert.equal(messagesOf({}), null);
});

test('a message is in the list when all that was typed and its sender are the same', () => {
    const [one] = messages;
    const draft = { to: one.to, text: one.text };
    assert.ok(holds(messages, draft, one.by));
    for (const other of [{ text: 'x' }, { to: { group: 'household' } }, { until: endOf('2030-01-31') }]) assert.ok(!holds(messages, { ...draft, ...other }, one.by));
    assert.ok(!holds(messages, draft, 'id-grace'));
    const several = { ...one, to: { several: { groups: ['b', 'a'], people: ['y', 'x'] } } };
    assert.ok(holds([several], { ...draft, to: { several: { groups: ['a', 'b'], people: ['x', 'y'] } } }, one.by));
});
