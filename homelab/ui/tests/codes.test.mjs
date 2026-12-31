import assert from 'node:assert/strict';
import { test } from 'node:test';
import { keeping, list } from '../script/codes.ts';

const page = (t, href) => {
    class Template {}
    const node = (more = {}) => Object.assign(new EventTarget(), { textContent: '' }, more);
    const slots = ['page', 'username', 'day'].map((field) => node({ dataset: { field } }));
    let lines = [];
    const at = {
        sheet: node({ querySelectorAll: () => slots }),
        code: Object.assign(new Template(), { content: null }),
        list: node({ replaceChildren: (...copies) => (lines = copies.map(({ line }) => line)) }),
        ...Object.fromEntries(['copy', 'print', 'kept'].map((id) => [id, node()])),
    };
    const importNode = () => {
        const line = node({ append: (code) => (line.textContent = code) });
        return { line, querySelector: () => line };
    };
    const copied = [];
    const world = {
        HTMLTemplateElement: Template,
        addEventListener: () => {},
        removeEventListener: () => {},
        location: new URL(href),
        navigator: { clipboard: { writeText: async (text) => void copied.push(text) } },
        document: { getElementById: (id) => at[id] ?? null, importNode, querySelectorAll: (selector) => (selector === '#sheet span, #list li' ? [...slots, ...lines] : []) },
    };
    for (const [name, value] of Object.entries(world)) {
        const before = Object.getOwnPropertyDescriptor(globalThis, name);
        Object.defineProperty(globalThis, name, { value, configurable: true });
        t.after(() => (before === undefined ? delete globalThis[name] : Object.defineProperty(globalThis, name, before)));
    }
    return { copied, press: (id) => at[id].dispatchEvent(new Event('click')) };
};

test('Copy writes where the codes are typed, for whom they are and from when, then the codes', (t) => {
    t.mock.timers.enable({ apis: ['Date'], now: new Date(2026, 11, 28, 23, 30) });
    // a link's secret is in the address of the page and on no sheet
    const { copied, press } = page(t, 'https://id.example:8443/link?a=b#secret');
    keeping(() => {}, () => {});
    list('AAAAAA BBBBBB', 'ada');
    press('copy');
    const day = new Date(2026, 11, 28).toLocaleDateString([], { dateStyle: 'long' });
    assert.match(day, /28/);
    assert.deepEqual(copied, [['https://id.example:8443/recover', 'ada', day, 'AAAAAA', 'BBBBBB'].join('\n')]);
});
