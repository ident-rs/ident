/** @jsxImportSource react */
import { useEffect, useRef } from 'react';
import type { ReactNode } from 'react';
import { Box } from './box.tsx';
import { Choice } from './button.tsx';

/** What the heading of a place has, which takes the focus of whoever comes there. */
export const COMES = { id: 'comes', tabIndex: -1 } as const;

/** A place of the page that a link of it leads to. The focus goes along once somebody has `moved`: to the heading of the place, or on the way back to the link of the tile that they went by. There is none where `at` is null. */
export const Places = ({ at, moved, children }: { at: string | null; moved: boolean; children: ReactNode }) => {
    const before = useRef<string | null>(null);
    const last = useRef('');
    useEffect(() => {
        const from = before.current;
        before.current = at;
        if (at === null || at === from) return;
        const comes = document.getElementById(COMES.id);
        if (comes?.tagName === 'H1') scrollTo(0, 0);
        if (moved) (comes ?? [...document.querySelectorAll<HTMLElement>('.sections a')].find((one) => one.getAttribute('href') === last.current) ?? document.getElementById('main'))?.focus();
        last.current = at;
    }, [at]);
    return <>{children}</>;
};
/** What one address of a page shows. One that is not `on` keeps what somebody did in it. */
export const Place = ({ on = true, children }: { on?: boolean; children: ReactNode }) => <div className="place" hidden={!on}>{children}</div>;
/** One that asks or says a single thing, with a heading where it is a place of its own. */
export const Only = ({ title, children }: { title?: string; children: ReactNode }) => (title === undefined ? <div className="only">{children}</div> : <section className="place only" aria-labelledby={COMES.id}><h2 {...COMES}>{title}</h2>{children}</section>);
/** Says by whose eyes the page is seen, with the ways on. */
export const Seen = ({ name, children }: { name: string; children: ReactNode }) => <Box><div><p {...COMES}>As <strong>{name}</strong> sees it<small>Without guides and reminders.</small></p><Choice>{children}</Choice></div></Box>;
