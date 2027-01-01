/** @jsxImportSource react */
import type { ReactNode } from 'react';
import { useEffect, useRef } from 'react';
import { Button } from './button.tsx';
import { useDrag } from './drag.tsx';
import { Mark } from './pictures.tsx';

export type Card = { id: number; name: string; at: string; children: ReactNode };

/** A few things, each with fields of its own, in the order that somebody gives them. One that is added takes the focus to its first field. */
export const Cards = ({ label, all, add, most, move, remove, more }: { label: string; all: readonly Card[]; add: string; most: number; move: (from: number, to: number) => void; remove: (n: number) => void; more: () => void }) => {
    const list = useRef<HTMLUListElement>(null);
    const button = useRef<HTMLDivElement>(null);
    const before = useRef(all.length);
    useEffect(() => {
        if (all.length === before.current + 1 && button.current?.contains(document.activeElement)) list.current?.querySelector<HTMLElement>(':scope > li:last-child input[type="text"]')?.focus();
        if (all.length < before.current && document.activeElement === document.body) (button.current?.querySelector('button') ?? null)?.focus();
        before.current = all.length;
    }, [all.length]);
    const at = (id: string): number => all.findIndex((one) => String(one.id) === id);
    const drag = useDrag([['', all.map(({ id }) => String(id))]], (moved, to) => { if ('id' in moved && at(moved.id) !== to.at) move(at(moved.id), to.at); });
    return (
        <>
            <ul className="cards" aria-label={label} ref={list}>{all.map(({ id, name, at, children }, n) => (
                <li key={id} {...drag.to({ heading: '', id: String(id) })}>
                    <div className="line" {...drag.from({ id: String(id) }, name)}>
                        <Mark name={name} at={at} /><h4>{name}</h4>
                        <div className="tools">
                            <Button look="quiet" about={name} busy={n === 0} does={() => move(n, n - 1)}>Up</Button>
                            <Button look="quiet" about={name} busy={n === all.length - 1} does={() => move(n, n + 1)}>Down</Button>
                            <Button look="quiet" about={name} does={() => remove(n)}>Remove</Button>
                        </div>
                    </div>
                    <div role="group" aria-label={name}>{children}</div>
                </li>
            ))}</ul>
            <div ref={button}>{all.length < most && <Button does={more}>{add}</Button>}</div>
        </>
    );
};
