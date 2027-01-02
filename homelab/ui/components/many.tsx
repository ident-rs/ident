/** @jsxImportSource react */
import { useEffect, useRef } from 'react';
import type { ReactNode } from 'react';
import type { Did } from '../script/many.ts';
import type { Option } from '../script/group.ts';
import { fewOf } from '../script/regroup.ts';
import type { Many, Regrouping } from '../script/regroup.ts';
import { counted } from '../script/told.ts';
import { Button, Choice, Send } from './button.tsx';
import { Dialog } from './dialog.tsx';
import { Either } from './either.tsx';
import { Form, Note } from './field.tsx';
import { Picker } from './picker.tsx';

/** Where focus goes once the chosen bar closes: the list's choose-all checkbox, its search field, or main. */
export const afterChosen = (bar: HTMLElement | null): HTMLElement | null => {
    const listing = bar?.closest('.listing');
    return listing?.querySelector<HTMLElement>('.rows thead .tickbox') ?? listing?.querySelector<HTMLElement>('.find') ?? document.getElementById('main');
};

/** What can be done with all that is chosen in a list. */
export const Chosen = ({ one, more, n, hidden, none, nothing = 'Choose nothing', children }: { nothing?: string; one: string; more: string; n: number; hidden: number; none: () => void; children: ReactNode }) => {
    const bar = useRef<HTMLElement>(null);
    const clear = (): void => {
        const next = afterChosen(bar.current);
        none();
        setTimeout(() => { if (document.activeElement === document.body) next?.focus(); });
    };
    return (
        <section className="bar" ref={bar} aria-label={`Acts on the ${more} chosen`}>
            <p aria-live="polite">{counted(n, one, more)} chosen{hidden > 0 && `, ${hidden} of them not shown`}</p>
            <Choice>{children}<Button look="quiet" does={clear}>{nothing}</Button></Choice>
        </section>
    );
};

const SIGNS = { waits: '', now: 'Working.', done: 'Done.', left: 'Left out.', failed: 'Failed.', not: '' } as const;

/** One act on many: what it is, then how far it is, and in the end what became of each. */
export const Acting = ({ title, over, act, all, is, waits, can, busy, start, stop, close, children }: {
    title: string;
    /** The title once it is over. */
    over: string;
    act: string;
    all: readonly Did[];
    is: 'asking' | 'going' | 'over';
    waits: number;
    can: boolean;
    busy: boolean;
    start: () => void;
    stop: () => void;
    close: () => void;
    children: ReactNode;
}) => {
    const again = all.filter((one) => one.is === 'failed' || one.is === 'not').length;
    const ended = all.filter((one) => one.is !== 'waits' && one.is !== 'now').length;
    // the button that was pressed is gone with the step before
    useEffect(() => { if (is !== 'asking' && document.activeElement === document.body) document.querySelector<HTMLElement>('.ask .choice button:last-child')?.focus(); }, [is]);
    return (
        <Dialog title={is === 'over' ? over : title} close={is === 'going' ? stop : close}>
            {is === 'asking' ? <Form send={start}>{children}<Choice><Button does={close}>Cancel</Button><Send busy={!can}>{act}</Send></Choice></Form> : (
                <>
                    <Note>{is === 'over' ? '' : `${ended} of ${all.length} done.${waits > 0 ? ` Goes on in ${waits} seconds.` : ''}`}</Note>
                    <ul className="results">{all.map(({ id, name, is, says }) => <li key={id} data-is={is}><strong>{name}</strong> {[SIGNS[is], says].filter(Boolean).join(' ')}</li>)}</ul>
                    <Choice>{is === 'going' ? <Button does={stop}>Stop</Button> : <>{again > 0 && <Button busy={busy} does={start}>Try again for {again}</Button>}<Button look="main" busy={busy} does={close}>Close</Button></>}</Choice>
                </>
            )}
        </Dialog>
    );
};

/** Puts groups to all that is chosen, or takes them out. `follow` is what comes of it for people. */
export const Regroup = ({ one, more, many, options, follow, busy, presses, close }: { one: string; more: string; many: Many; options: readonly Option[]; follow: string; busy: boolean; presses: Pick<Regrouping, 'change' | 'start' | 'stop'>; close: () => void }) => {
    const n = counted(many.all.length, one, more);
    const done = many.all.filter(({ is }) => is === 'done').length;
    return (
        <Acting title={`Groups of ${n}`} over={`Groups changed for ${done} of ${n}`} act={`Change the groups for ${n}`} all={many.all} is={many.is} waits={many.waits} can={many.groups.length > 0} busy={busy}
            start={() => void presses.start()} stop={presses.stop} close={close}>
            <p>{fewOf(many.all)}</p>
            <Either label="What to do with the groups" value={many.how} pick={(how) => presses.change({ how })} options={[{ id: 'add', name: `Add them to the ${more}` }, { id: 'remove', name: `Take them out of the ${more}` }]} />
            <Picker label="Groups" options={options} picked={many.groups} pick={(groups) => presses.change({ groups })} none="No group has this name." />
            <p>{follow}</p>
        </Acting>
    );
};
