/** @jsxImportSource react */
import { useEffect, useRef } from 'react';
import { changedBy, taken, WHO } from '../script/differs.ts';
import type { By, Difference, Line } from '../script/differs.ts';
import { counted } from '../script/told.ts';
import { Fold } from './box.tsx';
import { Button, Choice } from './button.tsx';
import { headed } from './frame.tsx';
import { Versions } from './list.tsx';
import { Mark } from './pictures.tsx';

type At = (picture: string) => string;
const Lines = ({ all, whose, at }: { all: readonly Line[]; whose: string; at: At }) =>
    (all.length === 0 ? <span className="nothing">Nothing here</span> : <ul>{all.map(({ text, only, picture }, n) => <li key={n}>{picture !== undefined && <Mark name={text} at={at(picture)} />}{only ? <mark>{text}<span className="unseen"> (only in {whose})</span></mark> : text}</li>)}</ul>);
const Table = ({ by, all, at }: { by: By; all: readonly Difference[]; at: At }) => (
    <Versions label="Differences" heads={['Field', 'Yours, not saved', `${WHO.their(by)} version, saved`]}
        rows={all.map((one) => ({ name: one.name, small: changedBy(by, one.by), cells: [<Lines key="mine" all={one.mine} whose="yours" at={at} />, <Lines key="theirs" all={one.theirs} whose={WHO.whose(by)} at={at} />] }))} />
);

/** Somebody else has saved what is being edited. Nothing is sent until one of the two versions is chosen. A press on Save that meets it, the `met`-th, brings the focus here. `at` is where a picture is. */
export const Conflict = ({ thing, by, all, met, busy, keep, discard, at = () => '' }: { thing: string; by: By; all: readonly Difference[]; met: number; busy: boolean; keep: () => void; discard: () => void; at?: At }) => {
    const heading = useRef<HTMLHeadingElement>(null);
    useEffect(() => { if (met > 0) heading.current?.focus(); }, [met]);
    const over = all.filter((one) => one.by === 'theirs').map(({ name }) => name);
    return (
        <section className="clash" role="status" aria-labelledby="clash">
            <h3 id="clash" ref={heading} tabIndex={-1}>{WHO.title(by)} changed this {thing} while you were editing</h3>
            <p>Nothing of yours is saved yet. These fields differ:</p>
            <Table by={by} all={all} at={at} />
            <p>The other fields are the same.{over.length > 0 && ` If you go on with yours, ${over.join(', ')} ${over.length === 1 ? 'is' : 'are'} taken over, since you have not changed ${over.length === 1 ? 'it' : 'them'}.`}</p>
            <Choice><Button look="main" busy={busy} does={() => { keep(); headed(); }}>Keep editing mine</Button><Button look="away" busy={busy} does={() => { discard(); headed(); }}>Discard mine and load {WHO.whose(by)}</Button></Choice>
        </section>
    );
};
/** After the choice to go on with the own version. */
export const Kept = ({ by, took, left, at = () => '' }: { by: By; took: readonly Difference[]; left: readonly Difference[]; at?: At }) => (
    <section className="clash" aria-label="What was taken over">
        {taken(by, took).map((one) => <p key={one}>{one}</p>)}
        {left.length > 0 && <Fold name={`${WHO.their(by)} version differs in ${counted(left.length, 'field', 'fields')}`}><Table by={by} all={left} at={at} /></Fold>}
    </section>
);
