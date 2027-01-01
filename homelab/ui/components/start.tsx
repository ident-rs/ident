/** @jsxImportSource react */
import { CSPProvider } from '@base-ui/react/csp-provider';
import type { ReactNode } from 'react';
import { createPortal, flushSync } from 'react-dom';
import { createRoot } from 'react-dom/client';
import { send } from '../script/api.ts';
import type { Answer } from '../script/api.ts';
import { created, supported } from '../script/ceremony.ts';
import { carried, placed } from '../script/look.ts';
import { asserted } from '../script/proof.ts';
import type { Me } from '../script/tiles.ts';
import { Bar, renewed } from './bar.tsx';
import type { Standing } from './bar.tsx';
import { Telling } from './said.tsx';

/** What a screen can ask of the browser. */
export type Ports<S> = {
    request: (method: string, path: string, body?: unknown, account?: string) => Promise<Answer>;
    created: (options: unknown) => Promise<unknown>;
    asserted: (options: unknown) => Promise<unknown>;
    /** Whether the browser has passkeys. */
    able: boolean;
    draw: (shown: S) => void;
    go: (to: string) => void;
    /** `instead` takes the place of the address that is there. */
    at: (hash: string, instead?: boolean) => void;
    copy: (text: string) => Promise<void>;
    save: (name: string, text: string) => void;
    renewed: () => void;
};
type Bars = Standing & { title?: string | undefined };
/** What a screen gives: its path, whether what it shows `follows` the whole address and not the place alone, what it shows, who answers its buttons, and what the bar says where that is more than who is signed in. */
export type Page<S, P> = { path: string; follows?: boolean; acts: (ports: Ports<S>) => P; bar?: (shown: S) => Bars; draw: (shown: S, acts: P) => ReactNode };
type Acts = { load: () => Promise<void>; open: (address: string) => void; forget?: () => void };

/** An open question has an entry of its own in the tab's history, which has to be gone before the page goes elsewhere. */
const then = (move: () => void): void => {
    if (history.state === 'question') addEventListener('popstate', () => setTimeout(move), { once: true });
    else move();
};
const at = (hash: string, instead = false): void =>
    then(() => {
        if (placed(location.hash) === hash) return;
        const to = carried(location.hash, hash);
        if (instead) history.replaceState(history.state, '', to);
        else location.hash = to;
    });
/** Gives the browser a file to keep. */
const save = (name: string, text: string): void => {
    const link = document.createElement('a');
    link.href = URL.createObjectURL(new Blob([text], { type: 'text/csv;charset=utf-8' }));
    link.download = name;
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 60_000);
};
const placeOf = (selector: string): HTMLElement => {
    const found = document.querySelector<HTMLElement>(selector);
    if (found === null) throw new Error(`no ${selector}`);
    return found;
};

/** Draws a screen in its page and reads it. Gives what draws one of its states, for the preview. */
export const start = <S extends { me: Me | null }, P extends Acts>({ path, follows = false, acts, bar = ({ me }) => ({ me, here: path }), draw }: Page<S, P>): ((state: string, shown: never) => void) => {
    const [nav, place] = [placeOf('.top'), placeOf('#main > [data-screen]')];
    const root = createRoot(place);
    const title = document.title;
    const go = (to: string): void => then(() => location.replace(to));
    let drawn = false;
    const show = (shown: S): void => {
        const { title: own = title, ...standing } = bar(shown);
        document.title = own;
        place.dataset['view'] = path.slice(1);
        // what the page has of the bar before its script runs is the same, drawn by the build
        if (!drawn) nav.replaceChildren();
        // no style element, which the policy of the pages forbids: the rules that one would hold stand in screens.css
        const all = <CSPProvider disableStyleElements><Telling>{createPortal(<Bar {...standing} home={path === '/'} request={send} go={go} />, nav)}{draw(shown, presses)}</Telling></CSPProvider>;
        if (drawn) root.render(all);
        else flushSync(() => root.render(all));
        drawn = true;
    };
    // one of a page that was loaded again is over
    if (history.state === 'question') history.replaceState(null, '');
    const presses = acts({ request: send, created, asserted, able: supported(globalThis.PublicKeyCredential), draw: show, go, at, copy: async (text) => navigator.clipboard.writeText(text), save, renewed });
    addEventListener('hashchange', ({ oldURL }) => {
        // a link of the page leads to a place, and the list beside it stays as it is looked at
        history.replaceState(history.state, '', carried(new URL(oldURL).hash, follows ? location.hash : placed(location.hash)));
        presses.open(location.href);
    });
    addEventListener('pagehide', ({ persisted }) => {
        flushSync(() => presses.forget?.());
        // the browser may keep the page, but nobody in it: somebody else may be signed in when it comes back
        if (persisted) document.body.style.visibility = 'hidden';
    });
    // and what it shows is old by then
    addEventListener('pageshow', (event) => { if (event.persisted) location.reload(); });
    presses.open(location.href);
    void presses.load();
    return (state, shown) => ('show' in presses && typeof presses.show === 'function' ? presses.show(state, shown) : show(shown));
};
