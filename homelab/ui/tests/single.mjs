// The script of a page without a bar, in a browser that is nobody's, and its states as text.
import { posting } from '../script/answer.ts';
import { send } from '../script/api.ts';
import { parts } from './drawn.mjs';

export const post = posting(send);
export const settled = () => new Promise((done) => setTimeout(done, 5));

/** Opens an address. `load` runs the script of the page there, as often as the page is loaded, and `follow` goes to another fragment as a link does. */
export const opened = (t, href) => {
    let heard = [];
    const seen = { went: [], led: [], copied: [], loads: 0 };
    const world = {
        addEventListener: (type, run) => heard.push([type, run]),
        history: { state: null, replaceState: (state, _, to = '') => ((history.state = state), to !== '' && (location.href = new URL(to, location.href).href)) },
        location: Object.assign(new URL(href), { reload: () => seen.loads++ }),
    };
    const before = Object.keys(world).map((name) => [name, Object.getOwnPropertyDescriptor(globalThis, name)]);
    t.after(() => before.forEach(([name, was]) => (was ? Object.defineProperty(globalThis, name, was) : delete globalThis[name])));
    for (const [name, value] of Object.entries(world)) Object.defineProperty(globalThis, name, { value, configurable: true });
    const load = async (acts, more = {}) => {
        heard = [];
        const page = { seen: null };
        page.presses = acts({
            request: send,
            created: async () => ({ id: 'BBBB', type: 'public-key' }),
            asserted: async () => ({ made: 'assertion' }),
            way: 'ready',
            draw: (shown) => (page.seen = shown),
            go: (to) => seen.went.push(to),
            lead: (to) => seen.led.push(to),
            copy: async (text) => void seen.copied.push(text),
            ...more,
        });
        await page.presses.load();
        await settled();
        return page;
    };
    const follow = (hash) => {
        location.hash = hash;
        history.state = null;
        for (const [type, run] of heard) if (type === 'popstate') run({});
    };
    return { seen, load, follow };
};

export const wordsOf = (html) => html.replace(/<[^>]+>/g, ' ').replaceAll('&lt;', '<').replaceAll('&gt;', '>').replaceAll('&#x27;', "'").replace(/\s+/g, ' ').replace(/ ([.,:?])/g, '$1').trim();

/** Without the places that are hidden, which keep what somebody typed there. */
export const inSight = (html) => {
    const at = html.indexOf('<div class="place" hidden="">');
    if (at < 0) return html;
    let [deep, end] = [0, at];
    for (const { 0: tag, index } of html.slice(at).matchAll(/<\/?div\b[^>]*>/g)) {
        deep += tag.startsWith('</') ? -1 : 1;
        if (deep === 0) { end = at + index + tag.length; break; }
    }
    return inSight(html.slice(0, at) + html.slice(end));
};

/** What draws something shown by a screen. */
export const drawing = async (name) => {
    const { page, markup } = await parts(name, [`screens/${name}.tsx`]);
    return { page, draw: (shown) => markup(() => page.draw(shown, {})) };
};
/** Every state of a screen that its script can show. */
export const states = async (t, name, acts, fixtures) => {
    const { page, draw } = await drawing(name);
    const { load } = opened(t, `https://id.example/${name}`);
    t.mock.method(globalThis, 'fetch', () => Promise.reject(new TypeError('no network')));
    const all = {};
    for (const [state, shown] of Object.entries(fixtures)) {
        const one = await load(acts);
        one.presses.show(state, shown);
        all[state] = { seen: one.seen, heading: page.heading?.(one.seen), html: draw(one.seen) };
    }
    return all;
};
/** Each state has the words that its page says, without a style or a script. */
export const saysOf = (all) => Object.fromEntries(Object.entries(all).map(([state, { html }]) => [state, wordsOf(/<p id="status"[^>]*>(.*?)<\/p><div id="alert"[^>]*>(.*?)<\/div>/s.exec(html).slice(1).join(' '))]));
