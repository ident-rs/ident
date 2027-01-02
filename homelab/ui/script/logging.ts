import { administering } from './administering.ts';
import type { Administering, Ports, Reason } from './administering.ts';
import type { Answer } from './api.ts';
import { reasonOf } from './confirm.ts';
import { nameOf, listOf as applicationsOf } from './entry.ts';
import { listOf as servicesOf } from './form.ts';
import { groupsAndPeople } from './group.ts';
import { ALL, hashOf, isWhole, pageOf, pathOf } from './log.ts';
import type { Filter, Line, Page } from './log.ts';
import { filterIn, NONE, sheetOf } from './logged.ts';
import type { Shown, Thing } from './logged.ts';
import { placed } from './look.ts';
import { keeping } from './sheet.ts';
import { TOLD } from './told.ts';

export type Presses = Pick<Administering<Shown>, 'prove' | 'no'> & {
    load: () => Promise<void>;
    open: (address: string) => void;
    narrow: (more: Partial<Filter>) => void;
    /** Adds the entries before those that are there, or reads the first ones again. */
    older: () => Promise<void>;
    again: () => Promise<void>;
    /** Reads the entry that is open. */
    look: () => Promise<void>;
    copy: (what: string, text: string) => Promise<void>;
    sheet: () => Promise<void>;
};

const pause = (seconds: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, seconds * 1000));

export const logging = (ports: Ports<Shown>): Presses => {
    const { at } = ports;
    const { now, tell, warn, busy, ending, ask, prove, no, load, copied, ...rest } = administering(ports, NONE, { stays: ({ open, filter, days }) => ({ open, filter, days }), holds: () => null });
    const keep = keeping(ports, { ask, ending, warn, tell, say: rest.say });
    // a reading that a later one overtook changes nothing of the page
    let reads = 0;
    let looks = 0;

    /** One answer of the host. It takes only so many questions a minute, and a long log needs more. */
    const page = async (filter: Filter, before: number | null): Promise<Page | Reason> => {
        for (;;) {
            const answer: Answer = await ask('GET', pathOf(filter, { before }));
            if ('body' in answer) return pageOf(answer.body) ?? 'failed';
            if (answer.refusal.reason !== 'limited') return answer.refusal.reason;
            await pause(Number(answer.refusal.seconds) || 1);
        }
    };
    /** Goes on until there is an entry or no more of the log: an answer without one can have more behind it. */
    const part = async (filter: Filter, from: number | null, goes: () => boolean): Promise<Page | Reason> => {
        const lines: Line[] = [];
        for (let before = from; ; ) {
            const read = await page(filter, before);
            if (typeof read === 'string') return read;
            lines.push(...read.lines);
            if (!goes() || read.next === null || read.lines.some((line) => 'entry' in line)) return { lines, next: read.next };
            before = read.next;
        }
    };
    const read = async (older = false): Promise<Reason | null> => {
        const mine = ++reads;
        const { filter, lines: had, older: from } = now();
        if (!older) tell({ lines: 'reading', older: null });
        const got = await part(filter, older ? from : null, () => mine === reads);
        if (mine !== reads) return null;
        if (typeof got !== 'string') tell({ lines: older && typeof had !== 'string' ? [...had, ...got.lines] : got.lines, older: got.next });
        else if (!older) tell({ lines: 'unread' });
        return typeof got === 'string' ? got : null;
    };
    const look = async (): Promise<void> => {
        const mine = ++looks;
        const { open, lines } = now();
        const there = typeof lines === 'string' ? undefined : lines.find(({ number }) => number === open);
        if (open === null || there !== undefined) return tell({ one: there ?? null });
        tell({ one: 'reading' });
        const answer = await ask('GET', pathOf(ALL, { before: open + 1, since: open }));
        if (mine !== looks || ending(reasonOf(answer))) return;
        const got = 'body' in answer ? pageOf(answer.body) : null;
        tell({ one: got === null ? 'unread' : (got.lines.find(({ number }) => number === open) ?? null) });
    };
    /** What a filter can name. Without it the filter still holds, so the page says nothing of a failure. */
    const things = async (): Promise<void> => {
        const { filter: { kind }, things: had } = now();
        if ((kind !== 'application' && kind !== 'service') || had[kind] !== undefined) return;
        const answer = await ask('GET', `/api/v1/admin/${kind}s`);
        if (!('body' in answer)) return;
        const all: readonly Thing[] | undefined = kind === 'service' ? servicesOf(answer.body)?.rows : applicationsOf(answer.body)?.rows.flatMap(({ id, application }) => (application === null ? [] : [{ id, name: nameOf(application) }]));
        if (all !== undefined) tell({ things: { ...now().things, [kind]: all.map(({ id, name }) => ({ id, name })) } });
    };
    const world = async (): Promise<void> => {
        const all = await groupsAndPeople(ask);
        if (typeof all === 'string') return;
        const { groups, people, partly } = all;
        tell({ groups, people, partly });
    };
    const afresh = async (): Promise<void> => void ending((await Promise.all([read(), things()]))[0]);
    const alone = async (work: () => Promise<void>): Promise<void> => {
        if (now().working || now().is !== 'ready') return;
        busy();
        await work().catch(() => warn(TOLD.failed));
        if (now().working) tell({ working: false, ...(now().said?.is === 'working' && { said: null }) });
    };

    return {
        prove,
        no,
        load: async () => {
            if (await load(async () => (await Promise.all([read(), world(), things()]))[0])) await look();
        },
        open: (address) => {
            if (placed(new URL(address).hash) === '#main') return;
            const { open, filter } = filterIn(address);
            const had = now();
            const same = JSON.stringify(filter) === JSON.stringify(had.filter);
            tell({ open, filter, ...(!same && { days: filter }) });
            if (had.is !== 'ready') return;
            if (!same) void afresh();
            if (open !== had.open) void look();
        },
        narrow: (more) => {
            const { filter: had, days: { from, until }, open } = now();
            const days = { from: more.from ?? from, until: more.until ?? until };
            const filter = { ...had, ...(more.kind !== undefined && more.kind !== had.kind && { thing: '', act: '' }), ...more, from: isWhole(days.from) ? days.from : had.from, until: isWhole(days.until) ? days.until : had.until };
            tell({ filter, days });
            if (JSON.stringify(filter) === JSON.stringify(had)) return;
            // the address of a place keeps the look of the last one, so one without a filter says so
            at(JSON.stringify(filter) === JSON.stringify(ALL) ? `${hashOf(open)}&` : hashOf(open, filter), true);
            void afresh();
        },
        older: () =>
            alone(async () => {
                const reason = await read(true);
                if (reason !== null && !ending(reason)) warn(TOLD.unread);
            }),
        again: afresh,
        look,
        copy: copied,
        sheet: () =>
            alone(async () => {
                const { filter } = now();
                const lines: Line[] = [];
                for (let before: number | null = null; ; ) {
                    const got = await page(filter, before);
                    if (typeof got === 'string') return ending(got) ? undefined : warn(TOLD.unread);
                    lines.push(...got.lines);
                    if (got.next === null) break;
                    before = got.next;
                }
                await keep('ident-history', sheetOf(now(), lines));
            }),
    };
};
