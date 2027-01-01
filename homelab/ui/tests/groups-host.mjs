// What the page Groups asks the host for, over the people and groups of fixtures/ or those of an answer. A test holds it to what the real one answers.
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { me } from '../fixtures/admin.ts';
import { listed, people, world } from '../fixtures/groups.ts';

/** What homelab/ident-host answered its own test. */
export const answered = JSON.parse(readFileSync(join(import.meta.dirname, '../../ident-host/tests/groups.json'), 'utf8'));
const refuse = (kind, reason) => {
    const { status, body } = answered.find(({ body }) => body?.type === `https://ident.rs/problem/${kind}` && body.reason === reason);
    return { status, body };
};

export const userOf = ({ proof, admin, end, held, seen, invited, ways, ...one }) => ({ ...one, email_proof: proof, role: admin ? 'admin' : 'member', ...(held && { held }), ...(end !== null && { end }), ...(seen !== null && { seen }), ...(invited !== null && { invited_until: invited }) });
const named = ({ groups, roles = [] }, name) => groups.includes(name) || roles.includes(name);

/** Sixteen people a page, so that there are several. */
export const host = (from = { ...world, users: people.map(userOf) }) => {
    const state = structuredClone(from);
    const version = () => createHash('sha256').update(JSON.stringify(listed(state, []))).digest('base64url');
    const swap = (names, from, to) => names.flatMap((name) => (name !== from ? [name] : to === undefined ? [] : [to]));
    const page = (at) => {
        const users = state.users.slice(at * 16, (at + 1) * 16);
        return { version: version(), ...(state.following && { following: true }), groups: listed(state, users), users, ...(state.users.length > (at + 1) * 16 && { next: at + 1 }) };
    };
    const change = (method, from, to, seen) => {
        if (seen === undefined || (method !== 'DELETE' && !/^[a-z][a-z0-9-]{0,31}$/.test(to))) return refuse('malformed');
        const group = (name) => listed(state, []).find((one) => one.name === name);
        if (group(from)?.declared) return refuse('group', 'declared');
        if (method === 'POST' ? state.stored.includes(to) : group(to) !== undefined) return refuse('taken');
        if (method !== 'POST' && group(from) === undefined) return refuse('missing');
        if (seen !== version()) return refuse('changed');
        if (method === 'PUT' && state.users.some(({ groups }) => groups.includes(to))) return refuse('group', 'held');
        state.stored = [...state.stored.filter((name) => name !== from), ...(to === undefined ? [] : [to])].sort();
        for (const one of [...state.users, ...state.services, ...state.applications].filter((one) => named(one, from))) {
            one.groups = swap(one.groups, from, to).sort();
            if (one.roles) one.roles = swap(one.roles, from, to);
        }
        state.messages = swap(state.messages, from, to);
        return { status: 204 };
    };
    const answer = (method, url, body) => {
        const { pathname, searchParams } = new URL(url, 'https://id.example');
        const path = pathname.slice('/api/v1/'.length);
        if (path === 'account') return { status: 200, body: { id: me.id, name: me.name, username: me.username, role: 'admin', passkeys: [], pair: true } };
        if (path === 'services') return { status: 200, body: { services: [] } };
        if (method === 'GET') return { status: 200, body: page(Number(searchParams.get('page') ?? 0)) };
        return change(method, path.split('/')[2], body?.name, method === 'DELETE' ? (searchParams.get('version') ?? undefined) : body.version);
    };
    return { state, answer, version };
};

/** The host that gave this answer, which has all groups and people on one page. */
export const hostOf = ({ groups, users }) => {
    const one = (kind, id) => groups.flatMap((group) => group[kind].filter((use) => use.id === id).map((use) => ({ ...use, group: group.name })));
    const ids = (kind) => [...new Set(groups.flatMap((group) => group[kind].map(({ id }) => id)))];
    const of = (uses) => uses.map(({ group }) => group);
    return host({
        stored: groups.filter(({ stored }) => stored).map(({ name }) => name),
        users,
        services: ids('services').map((id) => ({ id, name: one('services', id)[0].name, groups: of(one('services', id)) })),
        applications: ids('applications').map((id) => {
            const uses = one('applications', id);
            return { id, name: uses[0].name, declared: uses[0].declared, groups: of(uses.filter(({ opens }) => opens)), roles: of(uses.filter(({ role }) => role)) };
        }),
        messages: groups.flatMap(({ name, messages }) => Array(messages).fill(name)),
    });
};
