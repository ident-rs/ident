/** @jsxImportSource react */
import type { ReactNode } from 'react';
import type { Browser } from '../script/saying.ts';
import { begin, shower } from './begin.tsx';

/** What a screen of one narrow column gives, for somebody who is not signed in or is asked a single thing: what it shows `first`, which the build draws into the page, who answers its buttons, and its heading where that is not the title of the page. */
export type Page<S, P> = { first?: S; acts: (browser: Browser<S>) => P; heading?: (shown: S) => string | undefined; draw: (shown: S, presses: P) => ReactNode };
type Acts = { load: () => Promise<void>; open: (address: string) => void; forget?: () => void };

/** Draws it in its page. Gives what draws one of its states, for the preview. */
export const start = <S, P extends Acts>({ acts, heading = () => undefined, draw }: Page<S, P>): ((state: string, shown: never) => void) => {
    const { title } = document;
    const begun = begin<S, P>('single', acts, draw, (shown) => {
        document.title = heading(shown) ?? title;
        for (const one of document.querySelectorAll('h1')) one.textContent = document.title;
    });
    addEventListener('hashchange', () => begun.presses.open(location.href));
    void begun.presses.load();
    return shower(begun);
};
