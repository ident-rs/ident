/** @jsxImportSource react */
import { Collapsible } from '@base-ui/react/collapsible';
import { createContext, useEffect, useId, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import { Button } from './button.tsx';
import { headed, useHeaded } from './frame.tsx';

/** One that is not `on` any more goes, with the button that was pressed. */
export const Box = ({ on = true, children }: { on?: boolean; children: ReactNode }) => {
    useHeaded(on);
    return on ? <div className="box">{children}</div> : null;
};
/** Where focus goes after adding or removing an item in `Repeating`. */
export const repeatingTarget = (list: HTMLElement | null, button: HTMLElement | null, removed: boolean): HTMLElement | null => {
    const field = [...(list?.children ?? [])].at(-1)?.querySelector<HTMLElement>('select, input, textarea') ?? null;
    return removed ? (field ?? button?.querySelector<HTMLElement>('button') ?? null) : field;
};

/** A few boxes that grow or shrink at a press. Adding moves the focus to the first field of the new one, and removing keeps it nearby. */
export const Repeating = ({ count, add, more, children }: { count: number; add: string; more: () => void; children: ReactNode }) => {
    const list = useRef<HTMLDivElement>(null);
    const button = useRef<HTMLDivElement>(null);
    const before = useRef(count);
    useEffect(() => {
        if (count === before.current + 1 && button.current?.contains(document.activeElement)) repeatingTarget(list.current, button.current, false)?.focus();
        if (count < before.current && document.activeElement === document.body) repeatingTarget(list.current, button.current, true)?.focus();
        before.current = count;
    }, [count]);
    return <><div ref={list}>{children}</div><div ref={button}><Button does={more}>{add}</Button></div></>;
};
/** A line of a box: what it is about, and the button for it. */
export const Line = ({ name, small, children }: { name: ReactNode; small?: string; children?: ReactNode }) => <div><div>{name}{small !== undefined && <small>{small}</small>}</div>{children}</div>;
/** Things line by line, each with what can be done with it. */
export const Lines = ({ all }: { all: readonly { id: string; name: ReactNode; small?: ReactNode; acts?: ReactNode }[] }) => <ul className="box">{all.map(({ id, name, small, acts }) => <li key={id}><div>{name}{small !== undefined && <small>{small}</small>}</div>{acts}</li>)}</ul>;
/** What the heading of a place has, which takes the focus of whoever comes there. */
export const COMES = { id: 'comes', tabIndex: -1 } as const;
/** A part of a page with its heading. That of one that `rests` takes the focus where the button that had it is gone, and that of one that `comes` the focus of whoever goes there. One stands `apart` from what is before it. */
export const Section = ({ title, rests = false, comes = false, apart = false, notes = [], children }: { title: ReactNode; rests?: boolean; comes?: boolean; apart?: boolean; notes?: readonly string[]; children?: ReactNode }) => {
    const own = useId();
    const id = comes ? COMES.id : own;
    return <section className={apart ? 'apart' : undefined} aria-labelledby={id}><h2 id={id} tabIndex={-1} data-rests={rests || undefined}>{title}</h2>{notes.map((one) => <p key={one} className="note">{one}</p>)}{children}</section>;
};
/** What holds a form or a text with a title: `Dialog` over the page, or `Step` in the place of what the page had. */
export type Within = (held: { title: ReactNode; held?: boolean; close?: () => void; children: ReactNode }) => ReactNode;
export const Step: Within = ({ title, children }) => <Section comes title={title}>{children}</Section>;
/** A few things by name, with the word for none. */
export const Names = <T extends { id: string }>({ all, none, each }: { all: readonly T[]; none: string; each: (one: T) => ReactNode }) =>
    (all.length === 0 ? <p className="note">{none}</p> : <ul className="box">{all.map((one) => <li key={one.id}>{each(one)}</li>)}</ul>);
export const Dot = ({ is, children }: { is: 'good' | 'pending' | 'held' | 'off'; children: string }) => <span className={`dot ${is === 'good' ? '' : is}`}>{children}</span>;
/** An application, and what tells it from one that took its name. A name may run from right to left, and is kept apart from what stands around it. */
export const Client = ({ of: { client, beside }, strong = false }: { of: { client: string; beside: string }; strong?: boolean }) => <><bdi>{strong ? <strong>{client}</strong> : client}</bdi>{beside !== '' && <span className="beside"> {beside}</span>}</>;
/** What keeps people out. */
export const Missing = ({ children }: { children: ReactNode }) => <span className="missing">{children}</span>;
/** A value to be taken elsewhere, with its button. */
export const Value = ({ name, value, copy }: { name: string; value: string; copy: (what: string, text: string) => void }) => (
    <div><div><small>{name}</small><span className="mono">{value}</span></div><Button about={name} does={() => copy(name, value)}>Copy</Button></div>
);
/** What something has, line by line, or `short` beside each other. */
export const Facts = ({ all, short = false }: { all: readonly { name: string; lines: readonly ReactNode[] }[]; short?: boolean }) => <dl className={short ? undefined : 'facts'}>{all.map(({ name, lines }) => <div key={name}><dt>{name}</dt>{lines.map((line, n) => <dd key={n}>{line}</dd>)}</div>)}</dl>;
/** Opens what something stands in, so that it can take the focus. */
export const Unfold = createContext(() => {});
/** What is seldom needed. It opens by itself for something in it that is wrong, and then stays open. One that is not `on` any more goes, with what had the focus in it. */
export const Fold = ({ name, small = '', must = false, on = true, children }: { name: string; small?: string; must?: boolean; on?: boolean; children: ReactNode }) => {
    const [open, turn] = useState(must);
    const held = useRef(false);
    useEffect(() => { if (!on && held.current && document.activeElement === document.body) headed(); }, [on]);
    if (must && !open) turn(true);
    if (!on) return null;
    return (
        <Collapsible.Root className="fold" open={open} onOpenChange={turn} onFocus={() => { held.current = true; }} onBlur={({ relatedTarget }) => { if (relatedTarget !== null) held.current = false; }}>
            <Collapsible.Trigger className="quiet">{name}{small !== '' && <small>{small}</small>}</Collapsible.Trigger>
            <Collapsible.Panel keepMounted><Unfold value={() => turn(true)}>{children}</Unfold></Collapsible.Panel>
        </Collapsible.Root>
    );
};
