import { member, unclear } from './api.ts';
import type { Answer, Refusal } from './api.ts';
import { confirming, reasonOf } from './confirm.ts';
import type { Confirmation } from './confirm.ts';
import { listOf as appliedOf } from './entry.ts';
import { groupsOf, listOf } from './form.ts';
import { faults, isEmail, isLine, tidy } from './names.ts';
import { linkOf } from './own.ts';
import { hashOf, invitedOf, isGroup, KEPT, LIST, liveOf, meOf, openedOf, pageOf, pastOf, personOf, requestOf } from './people.ts';
import type { Change, Fields, Invitee, Me, Part, Place, Row, Shown, State } from './people.ts';
import { address } from './proof.ts';

export type Ports = {
    request: (method: string, path: string, body: unknown, account: string) => Promise<Answer>;
    asserted: (options: unknown) => Promise<unknown>;
    show: (state: State, shown: Shown) => void;
    draw: (shown: Shown) => void;
    go: (to: string) => void;
    at: (hash: string) => void;
    origin: string;
};

export type Presses = Pick<Confirmation, 'prove' | 'no'> & {
    load: () => Promise<void>;
    more: () => Promise<void>;
    /** Reads the loaded pages again for whoever could not be read, and alone whom they do not name. */
    rest: () => Promise<void>;
    open: (to: Place) => Promise<void>;
    again: () => Promise<void>;
    part: (to: Part) => Promise<void>;
    past: () => Promise<void>;
    change: (change: Change) => Promise<void>;
    /** After one that stopped, it goes on at the page that brought nothing. */
    openAll: () => Promise<void>;
    keep: () => void;
    invite: (who: Invitee, delivery: 'mail' | 'copy') => Promise<void>;
    said: (state: 'copied' | 'uncopied') => void;
    forget: () => void;
};

type Reason = Refusal['reason'];
type End = [State, Fields?];

const USERS = '/api/v1/admin/users';
const SERVICES = '/api/v1/admin/services';
const APPLICATIONS = '/api/v1/admin/applications';
const SAME: readonly State[] = ['ready', 'partly', 'unread', ...Object.values(KEPT)];

/**
 * A change is shown once the host has confirmed it, and when the outcome is not known, as the person is read again.
 * The host does nothing of a request that wants a fresh login, so it is sent once more after it; a second such answer is a fault.
 */
export const managing = ({ request, asserted, show, draw, go, at, origin }: Ports): Presses => {
    let me: Me | null = null;
    let listed = false;
    let rows: readonly Row[] = [];
    let pages: number[] = [];
    let next: number | null = null;
    let place = LIST;
    let part: Part = 'access';
    let live: Shown['live'] = 'reading';
    let past: Shown['past'] = 'reading';
    let older: number | null = null;
    let recalls = 0;
    let named: Shown['named'] = null;
    let applications: Shown['applications'] = 'reading';
    let link: string | null = null;
    let sure = false;
    let all = false;
    // where the next opening of everybody begins, and what the one before came to; after an unclear answer more may be open than it counted
    let left: { at: number | null; opened: number; failed: number; unclear: boolean } | null = null;
    let working = false;
    let state: State = 'loading';
    // a link belongs to the place and part it was made in
    let visit = 0;
    const turns = new Map<string, number>();

    const shown = (fields: Fields = {}): Shown => ({ me, listed, rows, next, place, part, live, past, older, named, applications, link, sure, all, left: left !== null, proving: waits(), fields });
    const tell = (to: State, fields?: Fields): void => {
        state = to;
        show(to, shown(fields));
    };
    const rowOf = (id: string): Row | undefined => rows.find((row) => row.id === id);
    const set = (id: string, row: Partial<Row>): void => {
        rows = rows.map((one) => (one.id === id ? { ...one, ...row } : one));
    };
    const list = (id: string, username: string): void => {
        if (rowOf(id) === undefined) rows = [...rows, { id, username, person: null, read: 'waiting' }];
    };
    const out = (to: 'signed-out' | 'left' | 'forbidden'): End => {
        me = to === 'forbidden' && me !== null ? { ...me, admin: false } : null;
        [listed, rows, pages, next, live, past, older, named, applications, link, sure, all, left] = [false, [], [], null, 'reading', 'reading', null, null, 'reading', null, false, false, null];
        return [to];
    };

    const { ask, prove, no, waits } = confirming({
        request,
        asserted,
        me: () => me,
        tell,
        on: () => tell(working ? (listed ? 'working' : 'loading') : 'reading'),
        over: () => tell(...out('signed-out')),
    });

    const unread = (reason: Reason | null): End => {
        if (reason === 'anonymous') return out('signed-out');
        if (reason === 'forbidden') return out('forbidden');
        if (reason === null || reason === 'missing') return ['ready'];
        return [reason === 'step-up' ? 'unproven' : 'unread'];
    };

    const view = async (id: string, keep = false): Promise<Reason | null> => {
        const turn = (turns.get(id) ?? 0) + 1;
        turns.set(id, turn);
        const [answer, sessions] = await Promise.all([ask('GET', `${USERS}/${id}`), place.id === id ? ask('GET', `${USERS}/${id}/sessions`) : null]);
        if (turns.get(id) !== turn) return null;
        if (sessions !== null && place.id === id) live = ('body' in sessions ? liveOf(sessions.body) : null) ?? 'unread';
        const person = 'body' in answer ? personOf(answer.body) : null;
        if (person?.id === id) {
            set(id, { username: person.username, person, read: 'done' });
            return sessions !== null && reasonOf(sessions) === 'anonymous' ? 'anonymous' : null;
        }
        const reason = reasonOf(answer) ?? 'failed';
        if (keep && reason !== 'missing' && rowOf(id)?.person) {
            if (place.id === id) live = 'unread';
            return reason;
        }
        set(id, { person: null, read: reason === 'missing' ? 'missing' : 'unread' });
        return reason;
    };
    const page = async (number: number | null): Promise<Reason | null> => {
        const before = new Map(turns);
        const answer = await ask('GET', number === null ? USERS : `${USERS}?page=${number}`);
        if ('refusal' in answer) return answer.refusal.reason;
        const read = pageOf(answer.body);
        if (read === null) return 'failed';
        for (const row of read.users) {
            const { id, username, person } = row;
            const had = rowOf(id);
            if (had === undefined) rows = [...rows, row];
            else if (turns.get(id) !== before.get(id) || (row.read === 'unread' && had.person !== null)) set(id, { username });
            else {
                const ways = had.person?.ways ?? null;
                const same = ways !== null && ways.passkeys.length > 0 === person?.passkey && ways.codes_left > 0 === person.codes;
                set(id, { ...row, person: person && { ...person, ways: same ? ways : null } });
            }
        }
        next = read.next;
        return null;
    };
    const relist = async (): Promise<Reason | null> => {
        const last = next;
        for (const number of [null, ...pages]) {
            const reason = await page(number);
            if (reason === null) continue;
            next = last;
            return reason;
        }
        return null;
    };
    const unnamed = async (before: ReadonlySet<Row>, which: (row: Row) => boolean): Promise<Reason | null> => {
        const reasons = await Promise.all(rows.filter((row) => before.has(row) && which(row)).map(({ id }) => view(id, true)));
        return reasons.find((one) => one === 'anonymous' || one === 'forbidden') ?? null;
    };
    const whole = (): End => {
        const count = rows.filter(({ username, read }) => username !== '' && read === 'unread').length;
        return count > 0 ? ['partly', { count: String(count) }] : ['ready'];
    };
    const beside = async (): Promise<End> => {
        const reason = rowOf(place.id)?.person?.ways === null && live !== 'reading' ? await view(place.id, true) : null;
        return reason === 'anonymous' || reason === 'forbidden' ? unread(reason) : whole();
    };

    const wanted = async (): Promise<void> => {
        const [services, applied] = await Promise.all([ask('GET', SERVICES), ask('GET', APPLICATIONS)]);
        if (!listed) return;
        const read = 'body' in services ? listOf(services.body) : null;
        if (read !== null) named = groupsOf(read.rows);
        applications = ('body' in applied ? appliedOf(applied.body)?.rows : null) ?? 'unread';
        draw(shown());
    };

    const recall = async (before: number | null): Promise<void> => {
        const [turn, from] = [++recalls, visit];
        const answer = await ask('GET', `${USERS}/${place.id}/audit${before === null ? '' : `?before=${before}`}`);
        if (turn !== recalls || visit !== from || !listed) {
            if (listed && state === 'reading' && place.at !== 'person') tell('ready');
            return;
        }
        const reason = reasonOf(answer);
        if (reason === 'anonymous' || reason === 'forbidden') return tell(...unread(reason));
        const read = 'body' in answer ? pastOf(answer.body) : null;
        if (read !== null) [past, older] = [before === null || typeof past === 'string' ? read.entries : [...past, ...read.entries], read.older];
        else if (before === null) [past, older] = ['unread', null];
        const quiet = working || waits() || (state !== 'reading' && (read !== null || before === null));
        if (quiet) draw(shown());
        else tell(...(read === null ? unread(reason ?? 'failed') : (['ready'] as End)));
    };
    const reread = async (before: number | null): Promise<void> => {
        if (!working && !waits()) tell('reading');
        await recall(before);
    };

    const alone = async (work: () => Promise<End>): Promise<void> => {
        if (working) return;
        working = true;
        const end = await work().catch((): End => ['failed']);
        working = false;
        tell(...end);
        if (listed && part === 'history' && !SAME.includes(end[0])) await recall(null);
    };

    const look = async (keep = false): Promise<void> => {
        const { at: where, id } = place;
        if (where !== 'person') {
            if (working || waits()) draw(shown());
            else tell('ready');
            return;
        }
        list(id, '');
        if (working || waits()) draw(shown());
        else tell('reading');
        const reason = await view(id, keep && !working);
        if (!listed) return;
        if (reason === 'anonymous' || reason === 'forbidden') return tell(...unread(reason));
        if (state !== 'reading' || (place.id !== id && place.at === 'person')) draw(shown());
        else if (place.id === id) tell(...unread(reason));
        else tell('ready');
    };
    const move = (to: Place): void => {
        place = to;
        [part, live, past, older, link, sure, all] = ['access', 'reading', 'reading', null, null, false, false];
        visit++;
    };

    const settled = async (id: string, change: Change, answer: Refusal, fields: Fields): Promise<End> => {
        if (answer.reason === 'missing' && change.does === 'delete') return gone(id, 'gone', fields);
        const now = await view(id);
        if (now === 'anonymous' || now === 'forbidden') return unread(now);
        if (answer.reason === 'missing') return ['missing', fields];
        const person = rowOf(id)?.person;
        if (answer.reason === 'changed' && change.does === 'groups') {
            if (!person) return ['unread'];
            return ['changed', { ...fields, groups: person.groups.join(', '), ...(place.id === id ? { chosen: change.groups.join(' ') } : {}) }];
        }
        if (answer.reason === 'changed' && change.does === 'vouch') return ['readdressed', fields];
        const standing = person?.standing;
        if (answer.reason === 'forbidden' && change.does === 'link' && person?.held) return ['held', fields];
        if (answer.reason === 'forbidden' && standing === 'disabled') return ['off', fields];
        if (answer.reason === 'forbidden' && change.does === 'link' && standing === 'ended') return ['over', fields];
        // the host may have made a link, which ended the one before
        if (change.does === 'link' && now !== 'missing' && unclear(answer)) return ['link-lost', fields];
        if (answer.reason === 'unreachable') return [now === null || now === 'missing' ? 'unsure' : 'unreachable', fields];
        return ['failed', fields];
    };
    const doubted = (id: string, { does }: Change, end: End): End => (end[1] !== undefined && place.id === id && (does === 'email' || does === 'until') ? [end[0], { ...end[1], doubt: does }] : end);
    const gone = (id: string, end: State, fields: Fields): End => {
        rows = rows.filter((row) => row.id !== id);
        if (place.id === id) {
            move(LIST);
            at(hashOf(LIST));
        }
        return [end, fields];
    };

    return {
        load: () =>
            alone(async () => {
                out('signed-out');
                turns.clear();
                tell('loading');
                const own = await ask('GET', '/api/v1/account');
                if (reasonOf(own) === 'anonymous') {
                    go('/login');
                    return out('signed-out');
                }
                me = 'body' in own ? meOf(own.body) : null;
                if (me === null) return ['unread'];
                if (!me.admin) return out('forbidden');
                tell('loading');
                const reason = await page(null);
                if (reason !== null) return unread(reason);
                listed = true;
                return whole();
            }).then(async () => {
                if (listed) await Promise.all([place.at === 'person' ? look() : null, wanted()]);
            }),
        more: async () => {
            if (next === null) return;
            await alone(async () => {
                tell('working');
                const number = next;
                const reason = await page(number);
                if (reason !== null) return unread(reason);
                if (number !== null) pages.push(number);
                return beside();
            });
        },
        rest: () =>
            alone(async () => {
                tell('working');
                const before = new Set(rows);
                const reason = await relist();
                if (reason !== null) return unread(reason);
                const over = await unnamed(before, ({ username, read }) => username !== '' && read === 'unread');
                return over === null ? beside() : unread(over);
            }),
        open: async (to) => {
            if (to.at === place.at && to.id === place.id) return;
            move(to);
            if (listed) await look();
        },
        again: () => look(true),
        part: async (to) => {
            if (to === part) return;
            [part, past, older, link, sure] = [to, 'reading', null, null, false];
            visit++;
            if (working) draw(shown());
            else tell('ready');
            if (to === 'history') await reread(null);
            else if (to === 'sign-in') await look(true);
        },
        past: () => reread(typeof past === 'string' ? null : older),
        change: (typed) =>
            alone(async () => {
                const { id } = place;
                const row = rowOf(id);
                if (place.at !== 'person' || row === undefined) return ['failed'];
                const change = typed.does === 'email' ? { ...typed, email: address(typed.email) } : typed.does === 'name' ? { ...typed, name: typed.name.trim() } : typed;
                if (change.does === 'name' && !isLine(change.name)) return ['check', { at: 'name' }];
                if (change.does === 'email') {
                    if (!isEmail(change.email)) return ['check', { at: 'email' }];
                    if (change.email === row.person?.email) return ['unchanged'];
                }
                // an end that is past would shut them out at once, which has a button of its own
                if (change.does === 'until' && change.end !== null && (change.end * 1000 <= Date.now() || change.end > 100_000_000_000)) return ['check', { at: 'last-day' }];
                if (change.does === 'delete' && !sure) {
                    sure = true;
                    return ['sure'];
                }
                const own = id === me?.id;
                const from = visit;
                const fields = { username: row.username };
                sure = false;
                link = null;
                tell('working');
                const [method, path, done, body] = requestOf(change);
                const answer = await ask(method, `${USERS}/${id}${path}`, body);
                const unsent = reasonOf(answer) === 'unavailable' && change.does !== 'link';
                if ('refusal' in answer && !unsent) {
                    const { reason, seconds } = answer.refusal;
                    if (reason === 'anonymous') return out('signed-out');
                    const kept = KEPT[reason];
                    const end: End =
                        kept === undefined
                            ? doubted(id, change, await settled(id, change, answer.refusal, fields))
                            : [kept, { ...fields, seconds, at: (change.does === 'email' && kept === 'taken') || (kept === 'malformed' && (change.does === 'email' || change.does === 'name')) ? change.does : '' }];
                    return end[1] === undefined || visit === from ? end : [end[0], { ...end[1], at: '', about: row.username }];
                }
                if (change.does === 'delete') return own ? out('left') : gone(id, unsent ? 'unpurged' : done, fields);
                if (change.does === 'link') {
                    const path = 'body' in answer ? linkOf(answer.body) : null;
                    if (path === null) return ['link-lost', fields];
                    if (visit !== from) return ['lost', fields];
                    link = origin + path;
                    return [done, fields];
                }
                const now = await view(id);
                if (now === 'anonymous') return out(own ? 'left' : 'signed-out');
                if (now === 'forbidden') return out('forbidden');
                if (unsent || ('body' in answer && member(answer.body, 'unmailed') === true)) return ['unmailed', fields];
                const standing = rowOf(id)?.person?.standing;
                // somebody else turned it off meanwhile, and the host then opens nothing
                if (done === 'opened' && standing === 'disabled') return ['off', fields];
                const over = standing === 'ended';
                return [over && done === 'enabled' ? 'enabled-over' : over && done === 'opened' ? 'opened-over' : done, fields];
            }),
        keep: () => {
            if (working) return;
            [sure, all] = [false, false];
            tell('ready');
        },
        openAll: () =>
            alone(async () => {
                if (!all) {
                    all = true;
                    return ['sure-all'];
                }
                all = false;
                let { at: number, opened, failed, unclear } = left ?? { at: null, opened: 0, failed: 0, unclear: false };
                let stop: Refusal | null = null;
                do {
                    tell('opening', { opened: String(opened) });
                    const answer = await ask('POST', `${USERS}/open${number === null ? '' : `?page=${number}`}`, {});
                    const read = 'body' in answer ? openedOf(answer.body) : null;
                    if (read === null) stop = 'refusal' in answer ? answer.refusal : { reason: 'failed', seconds: '' };
                    else [opened, failed, number] = [opened + read.opened, failed + read.failed, read.next];
                } while (stop === null && number !== null);
                const kept = stop === null ? undefined : KEPT[stop.reason];
                const refused = kept !== undefined || stop?.reason === 'anonymous' || stop?.reason === 'forbidden';
                unclear ||= stop !== null && !refused;
                const fields = { opened: String(opened), failed: failed === 0 ? '' : String(failed), unclear: unclear ? 'unclear' : '', rest: stop !== null || failed > 0 ? 'rest' : '' };
                if (stop?.reason === 'anonymous') return [out('signed-out')[0], fields];
                if (stop?.reason === 'forbidden') return [out('forbidden')[0], fields];
                if (stop !== null && kept !== undefined && number === null) return [kept, { seconds: stop.seconds }];
                left = stop !== null ? { at: number, opened, failed, unclear } : failed > 0 ? { at: null, opened: 0, failed: 0, unclear: false } : null;
                const before = new Set(rows);
                const reason = (await relist()) ?? (await unnamed(before, ({ person }) => person?.held === true));
                const [then] = reason === null ? await beside() : unread(reason);
                if (!listed) return [then, fields];
                const old = reason === null ? '' : 'yes';
                if (stop !== null) return ['stopped', { ...fields, old, seconds: stop.seconds }];
                return [failed > 0 ? 'partly-opened' : 'all-opened', { ...fields, old }];
            }),
        invite: ({ admin, groups, vouched, ...typed }, delivery) =>
            alone(async () => {
                const names = tidy(typed);
                const wrong = [...faults(names).map((name) => `in-${name}`), ...(groups.every(isGroup) ? [] : ['in-group'])];
                if (wrong.length > 0) return ['check', { at: wrong.join(' ') }];
                const from = visit;
                const fields = { username: names.username };
                link = null;
                tell('working');
                const answer = await ask('POST', USERS, { ...names, role: admin ? 'admin' : 'member', groups, delivery, vouched });
                if ('refusal' in answer) {
                    const { reason, seconds } = answer.refusal;
                    if (reason === 'anonymous') return out('signed-out');
                    if (reason === 'forbidden') return out('forbidden');
                    if (reason === 'taken') return ['invite-taken', { at: 'in-username in-email' }];
                    if (reason === 'full') return ['capped'];
                    const kept = KEPT[reason];
                    if (kept !== undefined) return [kept, { ...fields, seconds }];
                }
                let id = 'body' in answer ? invitedOf(answer.body) : null;
                // by mail the account is there and only its mail is lost, or what a refused one left could not be cleared: the list tells
                const unsent = delivery === 'mail' && reasonOf(answer) === 'unavailable';
                if (id === null) {
                    const had = new Set(rows.map((row) => row.id));
                    const reason = await relist();
                    if (reason === 'anonymous' || reason === 'forbidden') return unread(reason);
                    if (reason !== null) return ['unreachable', fields];
                    id = (unsent && rows.find((row) => row.username === names.username && !had.has(row.id))?.id) || null;
                    if (id === null) return ['invite-unsure', fields];
                }
                list(id, names.username);
                const now = await view(id);
                if (now === 'anonymous' || now === 'forbidden') return unread(now);
                if (unsent && rowOf(id)?.read === 'missing') return ['invite-unsure', fields];
                const mailed = unsent ? 'invite-unmailed' : 'mailed';
                const path = 'body' in answer ? linkOf(answer.body) : null;
                if (visit !== from) return [delivery === 'mail' ? mailed : 'invite-lost', fields];
                if (delivery === 'copy') {
                    if (path === null) return ['failed'];
                    link = origin + path;
                    return ['invited', fields];
                }
                move({ at: 'person', id });
                at(hashOf(place));
                live = [];
                return [mailed, fields];
            }),
        prove,
        no,
        said: tell,
        forget: () => {
            if (link === null) return;
            link = null;
            draw(shown());
        },
    };
};
