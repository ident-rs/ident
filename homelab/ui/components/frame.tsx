/** @jsxImportSource react */
import { useEffect, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import { Button } from './button.tsx';
import { Mark } from './mark.tsx';

/** Gives the focus to the heading of what is open, to what it `rests` on, or to the page. */
export const headed = (): void => (document.getElementById('opened') ?? document.querySelector<HTMLElement>('[data-rests]') ?? document.getElementById('main'))?.focus();
/** The same once something is no longer `on`, and its button that had the focus is gone with it. */
export const useHeaded = (on: boolean): void => {
    const was = useRef(on);
    useEffect(() => {
        if (was.current && !on && document.activeElement === document.body) headed();
        was.current = on;
    }, [on]);
};

/** The list on the left and what is open on the right, whose heading takes the focus. `at` is its address, the one that its row in the list leads to. `acts` stand beside the title of the page. What has an `id` of its own shows it, and what is said `beside` it, with its logo or the first letters of its name; those of a person are round. */
export const Frame = ({ label, acts, list, opened }: { label: string; acts?: ReactNode; list: ReactNode; opened?: { at: string; title: string; id?: string | undefined; beside?: string; logo?: string | null; back: string; children: ReactNode } | null }) => {
    const [full, widen] = useState(false);
    const [heading, before] = [useRef<HTMLHeadingElement>(null), useRef<string | undefined>(undefined)];
    const all = useRef<HTMLElement>(null);
    const at = opened?.at ?? '';
    useEffect(() => {
        const was = before.current;
        before.current = at;
        if (was === undefined || was === at) return;
        if (at !== '') heading.current?.focus();
        else {
            widen(false);
            const rows = [...document.querySelectorAll<HTMLElement>('#admin > :is(.head, .all) a')];
            (rows.find((one) => one.getAttribute('href') === was) ?? all.current?.querySelector<HTMLElement>('input[type="search"]') ?? document.getElementById('main'))?.focus();
        }
    }, [at]);
    useEffect(() => void document.getElementById('admin')?.classList.toggle('full', full && at !== ''), [full, at]);
    return (
        <>
            <div className="head">{acts}</div>
            <section className="all" ref={all} aria-label={label}>{list}</section>
            {opened && <section id="half" aria-labelledby="opened">
                <div className="tools"><Button look="quiet" does={() => widen(!full)}>{full ? 'Show the list' : 'Full page'}</Button><a className="quiet" href={opened.back}>Close<span className="unseen"> {opened.title}</span></a></div>
                <header>
                    {opened.id !== undefined && <Mark name={opened.title} at={opened.logo ?? ''} round={opened.logo === null} />}
                    <div><h2 id="opened" ref={heading} tabIndex={-1}>{opened.title}</h2>{opened.id !== undefined && <p><span className="mono">{opened.id}</span>{opened.beside !== undefined && <> {opened.beside}</>}</p>}</div>
                </header>
                {opened.children}
            </section>}
        </>
    );
};
