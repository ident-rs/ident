/** @jsxImportSource react */
import { Fieldset } from '@base-ui/react/fieldset';
import { useState } from 'react';
import type { ReactNode } from 'react';
import type { Option } from '../script/group.ts';
import { found } from '../script/listed.ts';
import { counted } from '../script/told.ts';
import { Fold } from './box.tsx';
import { Button } from './button.tsx';
import { Either } from './either.tsx';
import { Field, Find, Note, Whether, Wrong } from './field.tsx';

const few = (names: readonly string[]): string => (names.length > 12 ? `${names.slice(0, 12).join(', ')} and ${names.length - 12} more` : names.join(', '));

/** What can be picked, in words. */
export type Kind = { one: string; more: string };
const GROUP: Kind = { one: 'group', more: 'groups' };
const nameOf = ({ id, name }: Option): string => name ?? id;

/** Groups to tick, or what else the `kind` says. What is ticked stays in sight while the search hides the rest, and the order never changes by a tick. `fresh` can name one that is not there yet. */
export const Picker = ({ label, kind = GROUP, options, picked, pick, none, wrong = '', fresh }: {
    label: string;
    kind?: Kind;
    options: readonly Option[];
    picked: readonly string[];
    pick: (ids: string[]) => void;
    none: ReactNode;
    wrong?: string;
    fresh?: { value: string; type: (to: string) => void; add: () => void; rule: string; wrong: string };
}) => {
    const [asked, ask] = useState('');
    const fits = found(options, (one) => `${nameOf(one)} ${one.id}`, asked).map(({ id }) => id);
    const shown = options.filter(({ id }) => fits.includes(id) || picked.includes(id));
    const missing = options.filter((one) => one.missing && picked.includes(one.id)).map(({ id }) => id);
    return (
        <Fieldset.Root className="picker">
            <Fieldset.Legend render={<legend />}>{label}</Fieldset.Legend>
            {options.length > 10 && <Find label={`Find a ${kind.one}`} value={asked} type={ask} />}
            <Note>{`${counted(fits.length, kind.one, kind.more)}${asked.trim() === '' ? '' : ' found'}, ${picked.length} selected`}</Note>
            {picked.length > 0 && <p className="note">Selected: {few(options.filter(({ id }) => picked.includes(id)).map(nameOf))}</p>}
            {missing.length > 0 && <p className="missing">{missing.join(', ')}: there is no such group, so it opens nothing. You can keep it. Once you take it out and save, it cannot be chosen again.</p>}
            {shown.length > 0 && <div className="box picks">{shown.map(({ id, name, small, missing }) => <Whether key={id} mono={name === undefined} label={name ?? id} small={small} missing={missing === true} on={picked.includes(id)} turn={(on) => pick(on ? [...picked, id] : picked.filter((one) => one !== id))} />)}</div>}
            {fits.length === 0 && <p className="note">{none}</p>}
            <Wrong says={wrong} />
            {fresh !== undefined && (
                <Fold name="New group" must={fresh.wrong !== ''}>
                    <Field label="Name of the new group" kind="name" rule={fresh.rule} wrong={fresh.wrong} value={fresh.value} type={fresh.type} enter={fresh.add} />
                    <Button does={fresh.add}>Add</Button>
                </Fold>
            )}
        </Fieldset.Root>
    );
};
/** One of many. What is picked stays in sight while the search hides the rest. */
export const PickOne = ({ label, kind, options, value, pick, none, wrong = '' }: { label: string; kind: Kind; options: readonly Option[]; value: string; pick: (id: string) => void; none: string; wrong?: string }) => {
    const [asked, ask] = useState('');
    const fits = found(options, nameOf, asked);
    const shown = options.filter((one) => fits.includes(one) || one.id === value);
    return (
        <div className="picker">
            <Find label={`Find a ${kind.one}`} value={asked} type={ask} />
            <Note>{fits.length === 0 ? none : counted(fits.length, kind.one, kind.more)}</Note>
            {shown.length > 0 && <Either label={label} long options={shown.map((one) => ({ id: one.id, name: nameOf(one), small: one.small }))} value={value} pick={pick} />}
            <Wrong says={wrong} />
        </div>
    );
};
