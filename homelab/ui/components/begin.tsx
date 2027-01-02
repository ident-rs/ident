/** @jsxImportSource react */
import { CSPProvider } from '@base-ui/react/csp-provider';
import type { ReactNode } from 'react';
import { flushSync } from 'react-dom';
import { createRoot } from 'react-dom/client';
import { send } from '../script/api.ts';
import { created, standing, supported } from '../script/ceremony.ts';
import { asserted } from '../script/proof.ts';
import type { Browser } from '../script/saying.ts';

/** An open question has an entry of its own in the tab's history, which has to be gone before the page goes elsewhere. */
export const then = (move: () => void): void => {
    if (history.state === 'question') addEventListener('popstate', () => setTimeout(move), { once: true });
    else move();
};
export const placeOf = (selector: string): HTMLElement => {
    const found = document.querySelector<HTMLElement>(selector);
    if (found === null) throw new Error(`no ${selector}`);
    return found;
};

/** What was typed before the script ran is typed again. */
const typing = (place: HTMLElement): (() => void) => {
    const own = [...place.querySelectorAll('input')].filter(({ value }) => value !== '').map(({ type, autocomplete, value }) => [`input[type="${type}"][autocomplete="${autocomplete}"]`, value] as const);
    const held = document.activeElement instanceof HTMLInputElement ? `input[type="${document.activeElement.type}"][autocomplete="${document.activeElement.autocomplete}"]` : null;
    return () => {
        for (const [which, value] of own) {
            const field = place.querySelector<HTMLInputElement>(which);
            // past the setter of React, which would take it for its own
            Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set?.call(field, value);
            field?.dispatchEvent(new Event('input', { bubbles: true }));
        }
        if (held !== null) place.querySelector<HTMLInputElement>(held)?.focus();
    };
};

/** Moves focus to `#main` on activating the skip link without clobbering the current hash route. */
export const wireSkip = (): void => {
    document.querySelector<HTMLAnchorElement>('a.skip[href="#main"]')?.addEventListener('click', (event) => {
        event.preventDefault();
        placeOf('#main').focus();
    });
};

type Acts = { load: () => Promise<void>; forget?: () => void };
/** What draws a screen in its page, and what else a script has of the browser. `act` makes what answers its buttons, and `whole` is all that is drawn of something shown. */
export const begin = <S, P extends Acts>(view: string, act: (browser: Browser<S> & { able: boolean }) => P, whole: (shown: S, presses: P) => ReactNode, before: (shown: S) => void): { presses: P; draw: (shown: S) => void } => {
    const place = placeOf('#main > [data-screen]');
    const root = createRoot(place);
    let drawn = false;
    const draw = (shown: S): void => {
        before(shown);
        place.dataset['view'] = view;
        // no style element, which the policy of the pages forbids: the rules that one would hold stand in screens.css
        const all = <CSPProvider disableStyleElements>{whole(shown, presses)}</CSPProvider>;
        if (drawn) return root.render(all);
        drawn = true;
        const typed = typing(place);
        // the build has drawn the same there
        place.replaceChildren();
        flushSync(() => root.render(all));
        typed();
    };
    wireSkip();
    // one of a page that was loaded again is over
    if (history.state === 'question') history.replaceState(null, '');
    const forget = (): void => flushSync(() => presses.forget?.());
    const able = supported(globalThis.PublicKeyCredential);
    const presses = act({
        request: send,
        created,
        asserted,
        able,
        way: standing(able, document.documentElement.dataset['passwords'] !== undefined, navigator),
        draw,
        go: (to) => then(() => location.replace(to)),
        lead: (to) => {
            forget();
            location.assign(to);
        },
        copy: async (text) => navigator.clipboard.writeText(text),
    });
    addEventListener('pagehide', ({ persisted }) => {
        forget();
        // the browser may keep the page, but nobody in it: somebody else may be signed in when it comes back
        if (persisted) document.body.style.visibility = 'hidden';
    });
    // and what it shows is old by then
    addEventListener('pageshow', (event) => { if (event.persisted) location.reload(); });
    return { presses, draw };
};

/** What draws one of the states of a screen, for the preview. */
export const shower = <S,>({ presses, draw }: { presses: object; draw: (shown: S) => void }) => (state: string, shown: never): void => ('show' in presses && typeof presses.show === 'function' ? presses.show(state, shown) : draw(shown));
