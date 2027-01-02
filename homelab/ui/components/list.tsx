/** @jsxImportSource react */
import { useEffect, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import { found, ordered, shownOf } from '../script/listed.ts';
import type { Moved, Spot } from '../script/listed.ts';
import { looked, lookIn, turnedBy } from '../script/look.ts';
import type { Look } from '../script/look.ts';
import { Button } from './button.tsx';
import { useDrag } from './drag.tsx';
import { Find, Tick } from './field.tsx';
import { State } from './state.tsx';

/** The first column names the row. One that is not `always` gives way in a narrow place, where `under` stands below the name. */
export type Column<T> = { head: string; cell: (one: T) => ReactNode; sort?: (one: T) => string; always?: boolean };
/** Those of a kind, which a press shows alone. One that nobody is of is not offered. */
export type Kind<T> = { id: string; name: string; fits: (one: T) => boolean };
/** What is chosen stays so while the search hides it. `bar` stands above the rows as long as something is. */
export type Ticks<T> = { name: (one: T) => string; chosen: readonly string[]; choose: (ids: readonly string[]) => void; busy: boolean; bar: (hidden: number) => ReactNode };

/** The order that somebody gives the rows, in sections. It stands until a header is pressed. Only while all are in sight is anything moved, by a menu or by hand; else the list says that it is `still`. */
export type Arranged<T> = {
    of: (one: T) => string;
    /** What the head of a section says, or nothing where it needs none. */
    head: (heading: string) => ReactNode;
    named: (heading: string) => string;
    menu: (what: T | string, at: { n: number; count: number }) => ReactNode;
    move: (moved: Moved, to: Spot) => void;
    still: string;
};

/** A table with a search, headers that sort, and the number of what is shown. `rows` is a word while there are none to show. The list of a page has its search and its order in the address: it is `kept`. */
export const List = <T,>({ label, rows, id, text, columns, under, find, one, more, also = '', whole = true, empty, again, kept = false, kinds = [], ticks, tools, note, arranged }: {
    label: string;
    rows: readonly T[] | 'reading' | 'unread';
    id: (one: T) => string;
    /** What the search looks in. */
    text: (one: T) => string;
    columns: readonly Column<T>[];
    under?: (one: T) => string;
    find: string;
    one: string;
    more: string;
    /** Goes on after the number of all. */
    also?: string;
    /** Whether these are all. Else no number is said. */
    whole?: boolean;
    empty: string;
    again: () => void;
    kept?: boolean;
    kinds?: readonly Kind<T>[];
    ticks?: Ticks<T>;
    tools?: ReactNode;
    note?: string;
    arranged?: Arranged<T>;
}) => {
    const heads = columns.filter(({ sort }) => sort !== undefined).map(({ head }) => head);
    const [look, turn] = useState<Look>(() => lookIn(kept ? location.hash : '', heads, arranged !== undefined, kinds.map(({ id }) => id)));
    const all = typeof rows === 'string' || arranged === undefined ? [] : [...Map.groupBy(rows, arranged.of)];
    const drag = useDrag(all.map(([heading, own]) => [heading, own.map(id)]), (moved, to) => arranged?.move(moved, to));
    const see = (more: Partial<Look>): void => {
        const next = { ...look, ...more };
        turn(next);
        if (kept) history.replaceState(history.state, '', looked(location.hash || '#', next, heads, arranged !== undefined));
    };
    if (typeof rows === 'string') return <State is={rows} again={again} />;
    if (rows.length === 0) return <State is="empty">{empty}</State>;
    const fitting = (kind: string): readonly T[] => (kind === '' ? rows : rows.filter((one) => kinds.find(({ id }) => id === kind)?.fits(one)));
    const shown = ordered(found(fitting(look.show), text, look.find), columns.find(({ head }) => head === look.by)?.sort, look.down);
    const ids = shown.map(id);
    const ticked = ticks?.chosen.filter((one) => ids.includes(one)).length ?? 0;
    const turned = (those: readonly string[], on: boolean): string[] => [...(ticks?.chosen ?? []).filter((one) => !those.includes(one)), ...(on ? those : [])];
    const free = arranged !== undefined && look.show === '' && look.by === '' && look.find.trim() === '';
    const line = (row: T, n: number, count: number): ReactNode => {
        const of = ticks?.name(row) ?? id(row);
        const ends = free && { ...drag.from({ id: id(row) }, of), ...drag.to({ heading: arranged.of(row), id: id(row) }) };
        return (
            <tr key={id(row)} {...ends}>
                {ticks !== undefined && <td className="tick"><Tick name={`Choose ${of}`} busy={ticks.busy} on={ticks.chosen.includes(id(row))} turn={(on) => ticks.choose(turned([id(row)], on))} /></td>}
                {columns.map(({ head, cell, always }, n) => (n === 0
                    ? <th key={head} scope="row">{cell(row)}{under !== undefined && <small className="under">{under(row)}</small>}</th>
                    : <td key={head} className={always ? undefined : 'wide'}>{cell(row)}</td>))}
                {free && <td className="acts">{arranged.menu(row, { n, count })}</td>}
            </tr>
        );
    };
    const sections = arranged !== undefined && look.by === '' ? [...Map.groupBy(shown, arranged.of)].map(([heading, own], n, { length }) => {
        const head = arranged.head(heading);
        return (
            <tbody key={heading} {...(free && drag.to({ heading }, true))}>
                {head !== null && <tr className="heading" {...(free && { ...drag.from({ heading }, arranged.named(heading)), ...drag.to({ heading }) })}>
                    <th scope="rowgroup" colSpan={ticks === undefined ? 1 : 2}>{head}</th>
                    {columns.slice(1).map(({ head, always }) => <td key={head} className={always ? undefined : 'wide'} />)}
                    {free && <td className="acts">{arranged.menu(heading, { n, count: length })}</td>}
                </tr>}
                {own.map((row, n) => line(row, n, own.length))}
            </tbody>
        );
    }) : <tbody>{shown.map((row, n) => line(row, n, shown.length))}</tbody>;
    return (
        <div className="listing">
            <div className="narrow">
                <Find label={find} value={look.find} type={(find) => see({ find })} />
                <p className="many" aria-live="polite" aria-atomic="true">{whole && shownOf(shown.length, rows.length, one, more)}{whole && shown.length === rows.length && also}</p>
                {tools !== undefined && <div className="aside">{tools}</div>}
            </div>
            {kinds.length > 0 && <div className="sorts" role="group" aria-label="Show">{[{ id: '', name: 'All' }, ...kinds].map(({ id, name }) => {
                const n = fitting(id).length;
                return n === 0 && id !== look.show ? null : <Button key={id} look="quiet" pressed={id === look.show} does={() => see({ show: id })}>{name}{whole && <small>{n}</small>}</Button>;
            })}</div>}
            {arranged !== undefined && !free && <p className="note">{arranged.still}</p>}
            {note !== undefined && <p className="note">{note}</p>}
            {ticks !== undefined && ticks.chosen.length > 0 && ticks.bar(ticks.chosen.length - ticked)}
            {shown.length === 0 ? <State is="empty">Nothing matches.</State> : (
                <table className="rows">
                    <caption className="unseen">{label}</caption>
                    <thead><tr>
                        {ticks !== undefined && <th scope="col" className="tick"><Tick name={`Choose all ${more} shown`} busy={ticks.busy} on={ticked === ids.length} some={ticked > 0 && ticked < ids.length} turn={(on) => ticks.choose(turned(ids, on))} /></th>}
                        {columns.map(({ head, sort, always }, n) => (
                            <th key={head} scope="col" className={n > 0 && !always ? 'wide' : undefined} aria-sort={head === look.by ? (look.down ? 'descending' : 'ascending') : undefined}>
                                {sort === undefined ? head : <Button look="quiet" does={() => see(turnedBy(look, head, arranged !== undefined))}>{head}</Button>}
                            </th>
                        ))}
                        {free && <th scope="col" className="acts"><span className="unseen">Move</span></th>}
                    </tr></thead>
                    {sections}
                </table>
            )}
        </div>
    );
};

/** What comes after the last row: the button for more, or once all is there its `end`, which takes the focus that the button had. */
export const More = ({ on, end, busy, does }: { on: boolean; end: string; busy: boolean; does: () => void }) => {
    const [last, was] = [useRef<HTMLParagraphElement>(null), useRef(on)];
    useEffect(() => {
        if (was.current && !on && document.activeElement === document.body) last.current?.focus();
        was.current = on;
    }, [on]);
    return on ? <div className="choice"><Button busy={busy} does={does}>Show older</Button></div> : <p ref={last} tabIndex={-1}>{end}</p>;
};

/** Two versions side by side: one row for each thing in which they differ. */
export const Versions = ({ label, heads, rows }: { label: string; heads: readonly [string, string, string]; rows: readonly { name: string; small: string; cells: readonly [ReactNode, ReactNode] }[] }) => (
    <table className="versions">
        <caption>{label}</caption>
        <thead><tr>{heads.map((head) => <th key={head} scope="col">{head}</th>)}</tr></thead>
        <tbody>{rows.map(({ name, small, cells }) => <tr key={name}><th scope="row">{name}<small>{small}</small></th>{cells.map((cell, n) => <td key={heads[n + 1]}><small className="says" aria-hidden="true">{heads[n + 1]}</small>{cell}</td>)}</tr>)}</tbody>
    </table>
);
