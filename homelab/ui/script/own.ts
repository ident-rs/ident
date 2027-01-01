import { member } from './answer.ts';
import type { Refusal } from './api.ts';

export type Passkey = { id: string; label: string; added: number };
export type Session = { id: string; created: number; last_seen: number; method: 'passkey' | 'pair'; current: boolean };
/** `method` is what opened it, and `passkey` is there when it is one that is known. */
export type Opened = Session & { browser: string; passkey: string };
/** No text in `resource` is the service itself. */
export type Consent = { id: string; client_id: string; client_name: string; resource: string; expires: number };

/** `end` is the second from which it is over, or null for never. */
export type Own = { id: string; username: string; email: string; name: string; admin: boolean; end: number | null; passkeys: Passkey[]; pair: boolean; codes_left: number; codes_made: number | null; sessions: Opened[]; consents: Consent[] };

export type Action =
    | { does: 'name'; name: string }
    | { does: 'add'; label: string }
    | { does: 'rename'; id: string; label: string; to: string }
    | { does: 'remove'; id: string; label: string }
    | { does: 'pair'; password: string }
    | { does: 'confirm' }
    | { does: 'unpair' }
    | { does: 'codes' }
    | { does: 'device' }
    | { does: 'end'; id: string; label: string; since: string }
    | { does: 'others' }
    | { does: 'all' }
    | { does: 'revoke'; id: string; client: string; beside: string };

export type State =
    | 'loading'
    | 'ready'
    | 'signed-out'
    | 'ask'
    | 'prove'
    | 'check'
    | 'working'
    | 'waiting'
    | 'checking'
    | 'added'
    | 'breached'
    | 'key'
    | 'key-copied'
    | 'key-uncopied'
    | 'miscoded'
    | 'paired'
    | 'named'
    | 'renamed'
    | 'removed'
    | 'unpaired'
    | 'ended'
    | 'some'
    | 'left'
    | 'revoked'
    | 'codes'
    | 'codes-lost'
    | 'device'
    | 'link-copied'
    | 'link-uncopied'
    | 'copied'
    | 'uncopied'
    | 'cancelled'
    | 'rejected'
    | 'unmatched'
    | 'over'
    | 'known'
    | 'last-method'
    | 'missing'
    | 'full'
    | 'busy'
    | 'limited'
    | 'unreachable'
    | 'unsupported'
    | 'failed';

export type Fields = Readonly<Record<string, string>>;

export type Shown = { own: Own | null; asked: { action: Action; proof: boolean } | null; fields: Fields };

export type View = 'none' | 'again' | 'codes' | 'key' | 'device' | 'proof' | 'ask' | 'account';

/** What lies over the account. */
export const OVER: readonly View[] = ['codes', 'key', 'device', 'proof', 'ask'];
const UNASKED: readonly Action['does'][] = ['name', 'add', 'pair', 'device'];

/** A question stays in sight to the end of its action. Some actions ask nothing, but all may want a proof. */
export const viewOf = (state: State, { own, asked }: Pick<Shown, 'own' | 'asked'>): View => {
    if ((state === 'loading' && own === null) || state === 'signed-out' || state === 'left') return 'none';
    if (state === 'codes' || state === 'copied' || state === 'uncopied') return 'codes';
    if (state === 'key' || state === 'key-copied' || state === 'key-uncopied') return 'key';
    if (state === 'device' || state === 'link-copied' || state === 'link-uncopied') return 'device';
    if (asked?.proof === true) return 'proof';
    if (asked?.action.does === 'confirm') return 'key';
    if (asked !== null && !UNASKED.includes(asked.action.does)) return 'ask';
    return own === null ? 'again' : 'account';
};

export const GOING: readonly State[] = ['loading', 'working', 'waiting', 'checking', 'left'];

export const CALM: readonly State[] = [...GOING, 'added', 'key-copied', 'link-copied', 'paired', 'named', 'renamed', 'removed', 'unpaired', 'ended', 'revoked', 'copied'];
export const SILENT: readonly State[] = ['ready', 'ask', 'prove', 'key', 'codes', 'device'];

export const day = (seconds: number, now = new Date()): string => {
    const [at, before] = [new Date(seconds * 1000), new Date(now)];
    before.setDate(now.getDate() - 1);
    if (at.toDateString() === now.toDateString()) return 'today';
    return at.toDateString() === before.toDateString() ? 'yesterday' : at.toLocaleDateString([], { dateStyle: 'medium' });
};

export const clock = (seconds: number): string => new Date(seconds * 1000).toLocaleTimeString([], { timeStyle: 'short' });

export const calledOf = (passkeys: readonly Passkey[]): Map<string, { name: string; twin: boolean }> => {
    const labels = passkeys.map(({ label }) => label);
    const names = new Set(labels);
    const called = new Map<string, { name: string; twin: boolean }>();
    for (const { id, label } of passkeys) {
        const twin = labels.indexOf(label) !== labels.lastIndexOf(label);
        let name = label;
        // a number that somebody wrote into a name is not given again
        for (let n = 1; twin && names.has(name); n++) name = `${label} (${n})`;
        names.add(name);
        called.set(id, { name, twin });
    }
    return called;
};

export const lastOf = ({ sessions }: Own, passkey: string): Opened | undefined => sessions.filter((one) => one.passkey === passkey).sort((one, other) => other.last_seen - one.last_seen)[0];

export const usedHere = (own: Own | null, passkey: string): boolean => own?.sessions.some((one) => one.current && one.passkey === passkey) ?? false;

export const openedBy = ({ method, passkey }: Opened, passkeys: readonly Passkey[]): 'named' | 'gone' | 'passkey' | 'pair' =>
    method === 'pair' ? 'pair' : passkey === '' ? 'passkey' : passkeys.some(({ id }) => id === passkey) ? 'named' : 'gone';

export const TOLD: Partial<Record<Refusal['reason'], State>> = { anonymous: 'signed-out', 'step-up': 'prove', 'last-method': 'last-method', missing: 'missing', full: 'full' };

export const requestOf = (action: Exclude<Action, { does: 'add' | 'pair' | 'confirm' | 'codes' | 'device' | 'others' }>): [method: string, path: string, done: State, body?: unknown] => {
    switch (action.does) {
        case 'name':
            return ['PUT', '/name', 'named', { name: action.name }];
        case 'rename':
            return ['PATCH', `/passkeys/${action.id}`, 'renamed', { label: action.to }];
        case 'remove':
            return ['DELETE', `/passkeys/${action.id}`, 'removed'];
        case 'unpair':
            return ['DELETE', '/pair', 'unpaired'];
        case 'end':
            return ['DELETE', `/sessions/${action.id}`, 'ended'];
        case 'all':
            return ['DELETE', '/sessions', 'left'];
        case 'revoke':
            return ['DELETE', `/consents/${action.id}`, 'revoked'];
    }
};

export const text = (json: unknown, name: string): string => {
    const value = member(json, name);
    if (typeof value !== 'string') throw new TypeError(name);
    return value;
};
// an id goes into a path, so it is one segment
export const id = (json: unknown): string => {
    const value = text(json, 'id');
    if (!/^[A-Za-z0-9_-]+$/.test(value)) throw new TypeError('id');
    return value;
};
export const count = (json: unknown, name: string): number => {
    const value = member(json, name);
    if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0) throw new TypeError(name);
    return value;
};
export const flag = (json: unknown, name: string): boolean => {
    const value = member(json, name);
    if (typeof value !== 'boolean') throw new TypeError(name);
    return value;
};
export const list = <T>(json: unknown, name: string, read: (entry: unknown) => T): T[] => {
    const value = member(json, name);
    if (!Array.isArray(value)) throw new TypeError(name);
    return value.map(read);
};
const methodOf = (json: unknown): Session['method'] => {
    const value = text(json, 'method');
    if (value !== 'passkey' && value !== 'pair') throw new TypeError('method');
    return value;
};

export const linkOf = (json: unknown): string | null => {
    const link = member(json, 'link');
    return typeof link === 'string' && /^\/link#[A-Za-z0-9_-]{22}[.][A-Za-z0-9_-]{43}$/.test(link) ? link : null;
};

export const openedIn = (json: unknown): Omit<Opened, 'current'> => ({ id: id(json), created: count(json, 'created'), last_seen: count(json, 'last_seen'), method: methodOf(json), browser: text(json, 'browser'), passkey: member(json, 'passkey') === undefined ? '' : text(json, 'passkey') });
export const passkeyOf = (json: unknown): Passkey => ({ id: id(json), label: text(json, 'label'), added: count(json, 'added') });

export const ownOf = ([account, sessions, consents]: readonly unknown[]): Own | null => {
    try {
        const own: Own = {
            id: id(account),
            username: text(account, 'username'),
            email: text(account, 'email'),
            name: text(account, 'name'),
            admin: text(account, 'role') === 'admin',
            end: member(account, 'end') === undefined ? null : count(account, 'end'),
            passkeys: list(account, 'passkeys', passkeyOf),
            pair: flag(account, 'pair'),
            codes_left: count(account, 'codes_left'),
            codes_made: member(account, 'codes_made') === undefined ? null : count(account, 'codes_made'),
            sessions: list(sessions, 'sessions', (one) => ({ ...openedIn(one), current: flag(one, 'current') })),
            consents: list(consents, 'consents', (one) => ({ id: id(one), client_id: text(one, 'client_id'), client_name: member(one, 'client_name') === undefined ? '' : text(one, 'client_name'), resource: member(one, 'resource') === undefined ? '' : text(one, 'resource'), expires: count(one, 'expires') })),
        };
        return own.sessions.filter(({ current }) => current).length === 1 ? own : null;
    } catch {
        return null;
    }
};
