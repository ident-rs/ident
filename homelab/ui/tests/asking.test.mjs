import assert from 'node:assert/strict';
import { test } from 'node:test';
import { asking } from '../script/asking.ts';

const tab = (t) => {
    const entries = [{ state: null, hash: '' }];
    let at = 0;
    let heard;
    const move = (by) => {
        at += by;
        heard();
    };
    const now = {
        addEventListener: (_, on) => (heard = on),
        location: { get hash() { return entries[at].hash; } },
        history: {
            get state() { return entries[at].state; },
            pushState: (state) => entries.splice(++at, Infinity, { state, hash: entries[at - 1].hash }),
            back: () => move(-1),
        },
    };
    for (const [name, value] of Object.entries(now)) {
        const before = Object.getOwnPropertyDescriptor(globalThis, name);
        Object.defineProperty(globalThis, name, { value, configurable: true });
        t.after(() => (before === undefined ? delete globalThis[name] : Object.defineProperty(globalThis, name, before)));
    }
    return {
        back: () => move(-1),
        follow: (hash) => {
            entries.splice(++at, Infinity, { state: null, hash });
            heard();
        },
        at: () => at,
    };
};

test('Back closes a question and stays on the page', (t) => {
    const { back, at } = tab(t);
    let closed = 0;
    const question = asking(() => (closed++, question(false)));
    question(false);
    assert.equal(at(), 0);
    question(true);
    question(true);
    assert.equal(at(), 1);
    back();
    assert.deepEqual([closed, at()], [1, 0]);
});

test('a question that is over leaves no entry behind and is not closed again', (t) => {
    const { at } = tab(t);
    let closed = 0;
    const question = asking(() => closed++);
    question(true);
    question(false);
    assert.deepEqual([closed, at()], [0, 0]);
});

test('while something runs the question stays, and Back closes it later', (t) => {
    const { back, at } = tab(t);
    let runs = true;
    let closed = 0;
    const question = asking(() => runs || (closed++, question(false)));
    question(true);
    back();
    assert.deepEqual([closed, at()], [0, 1]);
    runs = false;
    back();
    assert.deepEqual([closed, at()], [1, 0]);
});

test('a link within the page closes nothing, and neither does the way back from it', (t) => {
    const { back, follow, at } = tab(t);
    let closed = 0;
    const question = asking(() => (closed++, question(false)));
    question(true);
    follow('#main');
    back();
    assert.deepEqual([closed, at()], [0, 1]);
    back();
    assert.deepEqual([closed, at()], [1, 0]);
});
