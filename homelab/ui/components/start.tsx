/** @jsxImportSource react */
import type { ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { send } from '../script/api.ts';
import type { Answer } from '../script/api.ts';
import { carried, placed } from '../script/look.ts';
import type { Me } from '../script/tiles.ts';
import { Bar, renewed } from './bar.tsx';
import type { Standing } from './bar.tsx';
import { begin, placeOf, shower, then } from './begin.tsx';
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

/** Draws a screen and the bar in its page and reads it. Gives what draws one of its states, for the preview. */
export const start = <S extends { me: Me | null }, P extends Acts>({ path, follows = false, acts, bar = ({ me }) => ({ me, here: path }), draw }: Page<S, P>): ((state: string, shown: never) => void) => {
    const nav = placeOf('.top');
    const title = document.title;
    const go = (to: string): void => then(() => location.replace(to));
    let first = true;
    const begun = begin<S, P>(path.slice(1), (browser) => acts({ ...browser, at, save, renewed }), (shown, presses) => {
        const { title: _, ...standing } = bar(shown);
        return <Telling>{createPortal(<Bar {...standing} home={path === '/'} request={send} go={go} />, nav)}{draw(shown, presses)}</Telling>;
    }, (shown) => {
        document.title = bar(shown).title ?? title;
        // what the page has of the bar before its script runs is the same, drawn by the build
        if (first) nav.replaceChildren();
        first = false;
    });
    const { presses } = begun;
    addEventListener('hashchange', ({ oldURL }) => {
        if (location.hash === '#main') return;
        // a link of the page leads to a place, and the list beside it stays as it is looked at
        history.replaceState(history.state, '', carried(new URL(oldURL).hash, follows ? location.hash : placed(location.hash)));
        presses.open(location.href);
    });
    presses.open(location.href);
    void presses.load();
    return shower(begun);
};
