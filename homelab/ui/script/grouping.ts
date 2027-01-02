import { administering, doubtful, undone } from './administering.ts';
import type { Administering, Ports, Reason } from './administering.ts';
import type { Answer, Refusal } from './api.ts';
import { reasonOf } from './confirm.ts';
import { GROUPS, groupsAndPeople } from './group.ts';
import type { Group } from './group.ts';
import { follows, hashOf, made, NONE, placeOf, removed, renamed, WORDS } from './grouped.ts';
import type { Asks, Shown } from './grouped.ts';
import { isGroup } from './people.ts';
import { TOLD } from './told.ts';

export type Presses = Pick<Administering<Shown>, 'prove' | 'no'> & {
    load: () => Promise<void>;
    open: (address: string) => void;
    ask: (act: Asks['act'], name?: string) => Promise<void>;
    close: () => void;
    typed: () => void;
    act: (name: string) => Promise<void>;
};

/**
 * A change that was overtaken goes on by itself, once, if the group and what follows are as they were.
 * What the host did not clearly answer is read again, and the page says what is so.
 */
export const grouping = (ports: Ports<Shown>): Presses => {
    const { at } = ports;
    const { now, tell, say, warn, traced, busy, ending, out, ask, prove, no, load } = administering(ports, NONE, {
        stays: ({ open }) => ({ open }),
        // a name that is typed outlives the session
        holds: ({ asks }) => (asks === null || asks.act === 'remove' ? null : { wrong: TOLD.over, working: false }),
    });
    const working = (): void => busy({ asks: null });
    const read = async (): Promise<Reason | null> => {
        const all = await groupsAndPeople(ask);
        if (typeof all === 'string') return all;
        tell(all);
        return null;
    };

    const rowOf = (name: string): Group | undefined => now().groups.find((one) => one.name === name);
    const show = (open: string): Partial<Shown> => {
        at(hashOf(open));
        return { open, asks: null, wrong: '', working: false };
    };
    const sent = ({ act, name: from }: Asks, name: string): Promise<Answer> => {
        const { version } = now();
        if (act === 'make') return ask('POST', GROUPS, { version, name });
        return act === 'rename' ? ask('PUT', `${GROUPS}/${from}`, { version, name }) : ask('DELETE', `${GROUPS}/${from}?version=${version}`);
    };
    const isDone = ({ act, name: from }: Asks, name: string): boolean => (act === 'remove' || rowOf(name)?.defined === true) && (act === 'make' || rowOf(from) === undefined);
    const done = async ({ act, name: from }: Asks, name: string, held: number): Promise<void> => {
        const reason = await read();
        if (reason === 'anonymous' || reason === 'forbidden') return out(reason === 'anonymous' ? 'signed-out' : reason);
        const more = show(act === 'remove' ? '' : name);
        if (reason !== null) return warn(TOLD.stale, true, more);
        say(act === 'make' ? made(name, held) : act === 'rename' ? renamed(from, name) : removed(from), more);
    };
    const refused = (refusal: Refusal): string | undefined => {
        const { reason, why } = refusal;
        if (reason === 'taken') return WORDS.taken;
        if (reason === 'malformed') return WORDS.rule;
        if (reason === 'full') return WORDS.full;
        if (why?.reason === 'declared') return WORDS.declared;
        return undone(refusal) ?? (reason === 'group' ? why?.detail : undefined);
    };
    const stopped = async (asks: Asks, name: string, was: Group | undefined, refusal: Refusal): Promise<void> => {
        // a form keeps what is typed and says it at its field; a question is over
        const stop = (text: string): void => (asks.act === 'remove' ? warn(text, false, { working: false }) : tell({ wrong: traced(text), working: false }));
        const { reason, why } = refusal;
        if (ending(reason)) return;
        const nothing = refused(refusal);
        if (nothing !== undefined) return stop(nothing);
        const again = await read();
        if (ending(again)) return;
        if (again !== null) return warn(TOLD.undecided, true, { asks: null, working: false });
        const unsure = reason === 'unreachable' || why?.reason === 'unsure';
        if ((doubtful(refusal) || reason === 'missing') && isDone(asks, name)) return done(asks, name, was?.people ?? 0);
        if (reason === 'missing') return warn(WORDS.gone, false, show(''));
        return stop(reason === 'changed' ? TOLD.changed : unsure ? TOLD.unsure : TOLD.failed);
    };

    return {
        prove,
        no,
        load: async () => void (await load(read)),
        open: (address) => {
            const open = placeOf(address);
            if (open === null || open === now().open) return;
            if (now().working) return at(hashOf(now().open));
            tell({ open, asks: null, wrong: '', said: null });
        },
        ask: async (act, name = '') => {
            if (now().working) return;
            // the question says what follows, so it is read anew each time
            if (act === 'remove') {
                working();
                const reason = await read();
                if (ending(reason) || now().is !== 'ready') return;
                if (reason !== null) return warn(WORDS.unread, true, { working: false });
                const group = rowOf(name);
                if (!group?.defined) return warn(WORDS.gone, false, show(''));
                if (group.declared) return warn(WORDS.declared, false, { working: false });
            }
            tell({ asks: { act, name }, wrong: '', said: null, working: false });
        },
        close: () => {
            if (!now().working) tell({ asks: null, wrong: '' });
        },
        typed: () => {
            if (now().wrong !== '') tell({ wrong: '' });
        },
        act: async (typed) => {
            const { asks } = now();
            if (asks === null || now().working) return;
            const name = typed.trim();
            if (asks.act !== 'remove') {
                if (!isGroup(name)) return tell({ wrong: WORDS.rule });
                if (asks.act === 'rename' && name === asks.name) return tell({ asks: null });
                if (asks.act === 'make' && rowOf(name)?.defined) return tell({ wrong: WORDS.taken });
                tell({ working: true, wrong: '', said: null });
            } else working();
            const was = rowOf(name);
            const stands = (): string => JSON.stringify([rowOf(asks.name), rowOf(name), asks.act === 'remove' && follows(now(), asks.name)]);
            const before = stands();
            let answer = await sent(asks, name);
            if (reasonOf(answer) === 'changed' && (await read()) === null && stands() === before) answer = await sent(asks, name);
            return 'body' in answer ? done(asks, name, was?.people ?? 0) : stopped(asks, name, was, answer.refusal);
        },
    };
};
