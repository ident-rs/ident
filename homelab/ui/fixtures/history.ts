import { ALL, pageOf } from '../script/log.ts';
import type { Filter } from '../script/log.ts';
import { NONE } from '../script/logged.ts';
import type { Shown } from '../script/logged.ts';
import { TOLD } from '../script/told.ts';
import { me } from './admin.ts';
import { all, people, rows } from './groups.ts';
import { rows as served } from './services.ts';

const AT = 1_798_000_000;
const ada = { kind: 'administrator', id: 'id-ada', username: 'ada', session: 'one', browser: 'Firefox on Linux' };
const grace = { kind: 'administrator', id: 'id-grace', username: 'grace', session: 'two', browser: 'Safari on iPhone' };
const person = (username: string): object => ({ kind: 'person', id: `id-${username}`, name: username });
const [, nextcloud] = rows;
const [cloud] = served;
type Made = { act: string; who?: object; on: object; changes?: object[]; end?: { how: string; why?: string } | null };
/** As the host lists them, the newest first. Each is an hour older than the one before, and has a number of its own. */
export const entries: object[] = (
    [
        { act: 'message-sent', on: { kind: 'message', id: 'm'.repeat(22) }, changes: [{ what: 'to', to: { several: { groups: ['household'], people: ['id-grace'] } } }], end: null },
        { act: 'groups-changed', who: grace, on: person('alan'), changes: [{ what: 'groups', old: ['guests'], new: ['choir', 'guests'] }] },
        { act: 'disabled', who: grace, on: person('ada'), end: { how: 'refused', why: 'last-admin' } },
        { act: 'service-changed', who: grace, on: { kind: 'service', id: cloud?.id, name: cloud?.name }, changes: [{ what: 'setting', name: 'address' }, { what: 'groups', old: [], new: ['household'] }, { what: 'name', old: 'Files', new: cloud?.name }, { what: 'setting', name: 'write_up' }] },
        { lost: 'missing' },
        { act: 'application-changed', on: { kind: 'application', id: nextcloud?.id, name: 'nextcloud' }, changes: [{ what: 'setting', name: 'redirect_uris' }, { what: 'setting', name: 'pkce_optional' }] },
        { act: 'group-renamed', on: { kind: 'group', name: 'singers' }, changes: [{ what: 'name', old: 'singers', new: 'choir' }] },
        { act: 'end-changed', on: person('mary'), changes: [{ what: 'last-day', old: AT, new: AT + 31 * 86_400 }] },
        { act: 'role-changed', on: person('grace'), changes: [{ what: 'role', old: 'member', new: 'admin' }] },
        { act: 'application-added', on: { kind: 'application', id: nextcloud?.id, name: 'nextcloud' }, changes: [{ what: 'setting', name: 'client_id' }, { what: 'name', new: 'Nextcloud' }, { what: 'groups', new: ['household'] }] },
        { lost: 'unread' },
        { act: 'deleted', on: { kind: 'person', id: 'id-gone', name: 'charles' } },
        { act: 'exported', on: { kind: 'deployment' } },
        { act: 'key-replaced', who: { kind: 'operator' }, on: { kind: 'keys' }, changes: [{ what: 'keys', kids: ['k-1'], leaked: true }] },
        { act: 'restored', who: { kind: 'operator' }, on: { kind: 'deployment', id: 'r'.repeat(16) }, changes: [{ what: 'backup', at: AT - 86_400 }] },
    ] satisfies (Made | { lost: string })[]
).map((one, n, { length }) => {
    const number = 40 + length - n;
    if ('lost' in one) return { number, ...one };
    const { who = ada, end = { how: 'done' }, ...rest } = one as Made;
    const at = AT - n * 3600;
    return { number, at, who, request: `request-${number}`, ...rest, ...(end !== null && { end: { at: at + 1, ...end } }) };
});
const lines = pageOf({ entries })?.lines ?? [];

const ready: Shown = { ...NONE, me, is: 'ready', ...all, people, lines, older: 41 };
const open = (number: number): Shown => ({ ...ready, open: number, one: lines.find((one) => one.number === number) ?? null });
const only = (filter: Partial<Filter>): Partial<Shown> => ({ filter: { ...ALL, ...filter }, days: { ...ALL, ...filter } });

export const fixtures: Record<string, Shown> = {
    loading: NONE,
    ready,
    all: { ...ready, older: null },
    empty: { ...ready, lines: [], older: null },
    unread: { ...NONE, me, is: 'unread' },
    'signed-out': { ...NONE, is: 'signed-out' },
    forbidden: { ...NONE, me: { ...me, admin: false }, is: 'forbidden' },
    searching: { ...ready, ...only({ act: 'deleted' }), lines: 'reading', older: null },
    nothing: { ...ready, ...only({ kind: 'keys', from: '2026-12-01' }), lines: [], older: null },
    'of-a-group': { ...ready, ...only({ kind: 'group', thing: 'choir' }), lines: lines.filter((one) => 'entry' in one && one.entry.on.kind === 'group'), older: null },
    'of-a-person': { ...ready, ...only({ person: 'id-alan' }), lines: lines.slice(1, 2), older: null },
    changed: open(54),
    unsure: open(55),
    refused: open(53),
    values: open(52),
    missing: open(51),
    renamed: open(49),
    damaged: open(45),
    operator: open(42),
    gone: open(7),
    'look-unread': { ...ready, open: 7, one: 'unread' },
    working: { ...ready, working: true, said: { text: TOLD.working, is: 'working', again: false } },
    made: { ...ready, said: { text: 'ident-history-2026-12-31.csv is made, with 15 lines.', is: 'done', again: false } },
    spent: { ...ready, said: { text: TOLD.spent, is: 'wrong', again: false } },
    prove: { ...ready, proof: '' },
};
