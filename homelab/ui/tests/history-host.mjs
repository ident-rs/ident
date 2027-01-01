// What the page History asks the host for, over the entries of fixtures/ or those of an answer. A test holds it to what the real one answers.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { entries as some } from '../fixtures/history.ts';
import { host as groupsHost } from './groups-host.mjs';

/** What homelab/ident-host answered its own test. */
export const answered = JSON.parse(readFileSync(join(import.meta.dirname, '../../ident-host/tests/history.json'), 'utf8'));
const malformed = { status: 400, body: answered.find(({ status }) => status === 400).body };
const NUMBERS = ['before', 'since', 'from', 'until'];
const ACTS = new Set([...some, ...answered.flatMap(({ body }) => body.entries ?? [])].map(({ act }) => act));

/** The one entry that the log of a new deployment begins with. */
export const FIRST = { number: 0, at: 1, act: 'set-up', who: { kind: 'person', id: 'id-ada', username: 'ada' }, on: { kind: 'person', id: 'id-ada', name: 'ada' }, end: { at: 1, how: 'done' } };

/** It looks through `loads` numbers for one answer, of which `most` are in it. */
export const host = ({ entries = some, most = 64, loads = 2048 } = {}) => {
    const state = { entries: [...entries] };
    const named = ({ who, on, changes = [] }, person) => who.id === person || (on.kind === 'person' && on.id === person) || changes.some(({ to }) => to?.person === person || to?.several?.people.includes(person));
    const about = ({ on, changes = [] }, thing) => on.id === thing || (on.kind === 'group' && [on.name, ...changes.flatMap(({ what, old, new: now }) => (what === 'name' ? [old, now] : []))].includes(thing));
    const history = (search) => {
        const asked = [...new URLSearchParams(search)];
        const { before = Infinity, since = 0, person, kind, thing, act, from = 0, until = Infinity } = Object.fromEntries(asked.map(([name, value]) => [name, NUMBERS.includes(name) ? Number(value) : value]));
        if (search === '?' || (act !== undefined && !ACTS.has(act))) return malformed;
        const there = state.entries.filter(({ number }) => number < before && number >= since);
        const seen = there.slice(0, loads);
        const late = seen.findIndex(({ at }) => at !== undefined && at + 3600 < from);
        const fits = (late < 0 ? seen : seen.slice(0, late)).filter((one) => one.lost !== undefined || ((person === undefined || named(one, person)) && (kind === undefined || one.on.kind === kind) && (thing === undefined || about(one, thing)) && (act === undefined || one.act === act) && one.at >= from && one.at <= until));
        const given = fits.slice(0, most);
        const next = fits.length > most ? given.at(-1).number : late < 0 && there.length > loads ? seen.at(-1).number : undefined;
        return { status: 200, body: { entries: given, ...(next !== undefined && { next }) } };
    };
    const world = groupsHost();
    /** Puts an entry on top, as an act leaves it. */
    const log = (entry) => state.entries.unshift({ number: (state.entries[0]?.number ?? 0) + 1, at: 1_798_000_000, who: { kind: 'administrator', id: 'id-grace', username: 'grace' }, end: { at: 1_798_000_000, how: 'done' }, ...entry });
    const answer = (method, url, body) => {
        const { pathname } = new URL(url, 'https://id.example');
        if (pathname === '/api/v1/admin/history') return history(url.slice(pathname.length));
        if (pathname === '/api/v1/admin/export') {
            log({ act: 'exported', who: { kind: 'administrator', id: 'id-ada', username: 'ada' }, on: { kind: 'deployment' } });
            return { status: 204 };
        }
        return world.answer(method, url, body);
    };
    return { state, answer, log, since: () => (state.entries[0]?.number ?? -1) + 1 };
};
