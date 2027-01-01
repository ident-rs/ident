/** @jsxImportSource react */
import { CSPProvider } from '@base-ui/react/csp-provider';
import type { ReactNode } from 'react';
import { flushSync } from 'react-dom';
import { createRoot } from 'react-dom/client';
import type { Ports } from '../script/administering.ts';
import { send } from '../script/api.ts';
import { bar, renewed } from '../script/bar.ts';
import { carried, placed } from '../script/look.ts';
import type { Me } from '../script/people.ts';
import { asserted } from '../script/proof.ts';
import { byId } from '../script/say.ts';
import { Telling } from './said.tsx';

/** What a screen gives: its path, whether what it shows `follows` the whole address and not the place alone, what it shows, and who answers its buttons. */
export type Page<S, P> = { path: string; follows?: boolean; acts: (ports: Ports<S> & { renewed: () => void }) => P; draw: (shown: S, acts: P) => ReactNode };
type Acts = { load: () => Promise<void>; open: (address: string) => void; forget?: () => void };

/** An open question has an entry of its own in the tab's history, which has to be gone before another one comes. */
const at = (hash: string, instead = false): void => {
    const move = (): void => {
        if (placed(location.hash) === hash) return;
        const to = carried(location.hash, hash);
        if (instead) history.replaceState(history.state, '', to);
        else location.hash = to;
    };
    if (history.state === 'question') addEventListener('popstate', () => setTimeout(move), { once: true });
    else move();
};
/** Gives the browser a file to keep. */
const save = (name: string, text: string): void => {
    const link = document.createElement('a');
    link.href = URL.createObjectURL(new Blob([text], { type: 'text/csv;charset=utf-8' }));
    link.download = name;
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 60_000);
};

/** Draws a screen in its page and reads it. Gives what draws one of its states, for the preview. */
export const start = <S extends { me: Me | null }, P extends Acts>({ path, follows = false, acts, draw }: Page<S, P>): ((state: string, shown: S) => void) => {
    const root = createRoot(byId('admin'));
    const show = (shown: S): void => {
        byId('admin').dataset['view'] = path.slice(1);
        bar(shown.me, path);
        // no style element, which the policy of the pages forbids: the rules that one would hold stand in screens.css
        root.render(<CSPProvider disableStyleElements><Telling>{draw(shown, presses)}</Telling></CSPProvider>);
    };
    const presses = acts({ request: send, asserted, draw: show, go: (to) => location.replace(to), at, copy: async (text) => navigator.clipboard.writeText(text), save, renewed });
    addEventListener('hashchange', ({ oldURL }) => {
        // a link of the page leads to a place, and the list beside it stays as it is looked at
        history.replaceState(history.state, '', carried(new URL(oldURL).hash, follows ? location.hash : placed(location.hash)));
        presses.open(location.href);
    });
    addEventListener('pagehide', () => flushSync(() => presses.forget?.()));
    // the browser may keep the page, but what it shows is old by then
    addEventListener('pageshow', (event) => { if (event.persisted) location.reload(); });
    presses.open(location.href);
    void presses.load();
    return (_, shown) => show(shown);
};
