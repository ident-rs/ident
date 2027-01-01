/** @jsxImportSource react */
import { Collapsible } from '@base-ui/react/collapsible';
import { createContext, useId, useState } from 'react';
import type { ReactNode } from 'react';
import { Button } from './button.tsx';
import { useHeaded } from './frame.tsx';

/** One that is not `on` any more goes, with the button that was pressed. */
export const Box = ({ on = true, children }: { on?: boolean; children: ReactNode }) => {
    useHeaded(on);
    return on ? <div className="box">{children}</div> : null;
};
/** A line of a box: what it is about, and the button for it. */
export const Line = ({ name, small, children }: { name: ReactNode; small?: string; children?: ReactNode }) => <div><div>{name}{small !== undefined && <small>{small}</small>}</div>{children}</div>;
/** Things line by line, each with what can be done with it. */
export const Lines = ({ all }: { all: readonly { id: string; name: ReactNode; small?: ReactNode; acts?: ReactNode }[] }) => <ul className="box">{all.map(({ id, name, small, acts }) => <li key={id}><div>{name}{small !== undefined && <small>{small}</small>}</div>{acts}</li>)}</ul>;
/** A part of a page with its heading. That of one that `rests` takes the focus where the button that had it is gone. */
export const Section = ({ title, rests = false, notes = [], children }: { title: string; rests?: boolean; notes?: readonly string[]; children?: ReactNode }) => {
    const id = useId();
    return <section aria-labelledby={id}><h2 id={id} tabIndex={-1} data-rests={rests || undefined}>{title}</h2>{notes.map((one) => <p key={one} className="note">{one}</p>)}{children}</section>;
};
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
/** What is seldom needed. It opens by itself for something in it that is wrong, and then stays open. */
export const Fold = ({ name, small = '', must = false, children }: { name: string; small?: string; must?: boolean; children: ReactNode }) => {
    const [open, turn] = useState(must);
    if (must && !open) turn(true);
    return (
        <Collapsible.Root className="fold" open={open} onOpenChange={turn}>
            <Collapsible.Trigger className="quiet">{name}{small !== '' && <small>{small}</small>}</Collapsible.Trigger>
            <Collapsible.Panel keepMounted><Unfold value={() => turn(true)}>{children}</Unfold></Collapsible.Panel>
        </Collapsible.Root>
    );
};
