import { unclear } from './api.ts';
import type { Answer, Refusal } from './api.ts';
import { confirming, reasonOf } from './confirm.ts';
import type { Confirmation } from './confirm.ts';
import { baseOf, begun, draftOf, EMPTY, entryOf, faults, fieldOf, followed, hashOf, KEPT, LIST, listOf, madeOf, mended, nameOf, partOf, readyOf, same, secretIn, untoldOf } from './entry.ts';
import type { Draft, Fields, Made, Place, Ready, Row, Shown, State } from './entry.ts';
import { meOf, pageOf } from './people.ts';
import type { Me } from './people.ts';

export type Ports = {
    request: (method: string, path: string, body: unknown, account: string) => Promise<Answer>;
    asserted: (options: unknown) => Promise<unknown>;
    show: (state: State, shown: Shown) => void;
    draw: (shown: Shown) => void;
    go: (to: string) => void;
    at: (hash: string) => void;
};

export type Presses = Pick<Confirmation, 'prove' | 'no'> & {
    load: () => Promise<void>;
    open: (to: Place) => void;
    leave: () => void;
    keep: () => void;
    pick: (ready: string) => void;
    type: (draft: Draft) => void;
    take: () => void;
    save: () => Promise<void>;
    renew: () => Promise<void>;
    remove: () => Promise<void>;
    kept: () => void;
    forget: () => void;
    known: () => Promise<void>;
    again: () => Promise<void>;
    said: (state: 'copied' | 'uncopied') => void;
};

type Reason = Refusal['reason'];
type End = [State, Fields?];

const APPLICATIONS = '/api/v1/admin/applications';

/**
 * A change that was overtaken goes on by itself, once, if the application in sight is as it was. A new secret never does:
 * what came between may have been another new secret, which the list does not tell.
 */
export const connecting = ({ request, asserted, show, draw, go, at }: Ports): Presses => {
    let me: Me | null = null;
    let listed = false;
    let rows: readonly Row[] = [];
    let version: number | null = null;
    let [issuer, algorithms, devices]: [string, readonly string[], boolean] = ['', [], false];
    let place = LIST;
    let base = EMPTY;
    let draft = EMPTY;
    let theirs: Draft | null = null;
    let known: Shown['known'] = 'reading';
    let made: Made | null = null;
    let sure: Shown['sure'] = null;
    let leaving: Place | null = null;
    let working = false;
    let marked: readonly string[] = [];
    let people: Shown['people'] = null;
    let counted = false;
    let untold: Shown['untold'] = null;

    const rowOf = (id = place.id): Row | undefined => (place.at === 'application' ? rows.find((row) => row.id === id) : undefined);
    const typed = (): boolean => place.at !== 'list' && !same(draft, base);
    const unsaved = (): boolean => typed() || (made !== null && made.secret !== '');
    const shown = (fields: Fields = {}): Shown => ({ me, listed, rows, issuer, algorithms, devices, place, draft, typed: typed(), theirs: typed() ? theirs : null, known, made, sure, leaving: leaving !== null, proving: waits(), people, counted, untold, fields });
    const tell = (to: State, fields?: Fields): void => {
        marked = fields?.['at']?.split(' ').filter(Boolean) ?? [];
        show(to, shown(fields));
    };

    const readyFor = (id: string | null): Ready | null => (typeof known === 'string' || !id ? null : (known.find(({ application }) => application.client_id === id) ?? null));
    const move = (to: Place): void => {
        place = to;
        const own = rowOf()?.application;
        base = own ? draftOf(own) : EMPTY;
        [draft, theirs, made, sure, leaving] = [base, null, null, null, null];
    };
    const goTo = (to: Place): void => {
        move(to);
        at(hashOf(to));
    };
    const out = (to: 'signed-out' | 'forbidden'): End => {
        me = to === 'forbidden' && me !== null ? { ...me, admin: false } : null;
        [listed, rows, version, people, counted, untold] = [false, [], null, null, false, null];
        move(place);
        return [to];
    };
    // what is typed outlives the session, and so does a secret that nobody may have entered yet
    const ended = (): End => (unsaved() ? ['over'] : out('signed-out'));

    const { ask, prove, no, waits } = confirming({
        request,
        asserted,
        me: () => me,
        tell,
        on: () => tell(working ? (listed ? 'working' : 'loading') : 'ready'),
        over: () => tell(...ended()),
    });

    const list = async (): Promise<Reason | 'unreadable' | null> => {
        const answer = await ask('GET', APPLICATIONS);
        if ('refusal' in answer) return answer.refusal.why?.reason === 'unreadable' ? 'unreadable' : answer.refusal.reason;
        const read = listOf(answer.body);
        if (read === null) return 'failed';
        ({ version, rows, issuer, algorithms, devices } = read);
        const own = rowOf()?.application;
        if (!own) return null;
        const now = draftOf(own);
        if (!typed()) draft = now;
        else if (same(now, draft)) theirs = null;
        else if (!same(now, base)) theirs = now;
        base = now;
        return null;
    };
    const gone = (): End => {
        const mine = typed() ? draft : null;
        const name = base.name || base.client_id;
        goTo(mine === null ? LIST : { at: 'new', id: '' });
        if (mine === null) return ['gone', { name }];
        draft = { ...mine, ready: '' };
        return ['orphaned'];
    };
    const unread = (reason: Reason | 'unreadable', own: State): End => {
        if (reason === 'anonymous') return ended();
        if (reason === 'forbidden') return out('forbidden');
        return [reason === 'unreadable' ? reason : own];
    };
    const done = async (...end: End): Promise<End> => {
        const reason = await list();
        return reason === null ? end : unread(reason, 'stale');
    };
    const stands = (): string => JSON.stringify([entryOf(base), rowOf()?.declared]);
    const carry = async (request: () => [method: string, path: string, body?: unknown]): Promise<{ answer: Answer; read?: Awaited<ReturnType<typeof list>> }> => {
        const was = stands();
        const answer = await ask(...request());
        if (reasonOf(answer) !== 'changed') return { answer };
        const read = await list();
        return read === null && stands() === was ? { answer: await ask(...request()) } : { answer, read };
    };
    const versioned = (more: object = {}): object => ({ ...(version !== null && { version }), ...more });
    const refusal = async ({ reason, seconds, why }: Refusal, own: State, read?: Awaited<ReturnType<typeof list>>): Promise<End> => {
        if (reason === 'application' && why !== undefined) return ['refused', { at: fieldOf(why.member), detail: why.detail }];
        const kept = KEPT[reason];
        if (kept !== undefined) return [kept, { seconds }];
        if (reason === 'unavailable' && why === undefined) return ['busy'];
        if (reason === 'anonymous' || reason === 'forbidden') return unread(reason, 'failed');
        const again = read === undefined ? await list() : read;
        if (again !== null) return unread(again, reason === 'changed' ? 'changed-unread' : 'unreachable');
        if (place.at === 'application' && rowOf() === undefined) return gone();
        if (reason === 'changed') return ['changed'];
        return [own];
    };
    // whether the host may have done what it did not say it did
    const doubtful = ({ reason, seconds, why }: Refusal): boolean => unclear({ reason, seconds }) || why?.reason === 'unsure';

    const alone = async (work: () => Promise<End>): Promise<void> => {
        if (working) return;
        working = true;
        const end = await work().catch((): End => ['failed']);
        working = false;
        tell(...end);
    };
    const quiet = (state: State): void => (working || waits() ? draw(shown()) : tell(state));

    const settings = async (): Promise<void> => {
        if (typeof known !== 'string') return;
        known = 'reading';
        const answer = await ask('GET', '/api/v1/admin/ready-applications');
        known = ('body' in answer ? readyOf(answer.body) : null) ?? 'unread';
        if (listed) draw(shown());
    };
    const beside = async (): Promise<void> => {
        const of = me;
        const [everybody, told] = await Promise.all(['users', 'untold'].map((part) => request('GET', `/api/v1/admin/${part}`, undefined, of?.id ?? '')));
        if (!listed || me !== of) return;
        const page = everybody !== undefined && 'body' in everybody ? pageOf(everybody.body) : null;
        if (page !== null) {
            people = page.users.flatMap(({ person }) => (person === null ? [] : [{ id: person.id, name: person.name, groups: person.groups, in: person.standing === 'active' && !person.held }]));
            counted = page.next === null && page.users.every(({ read }) => read === 'done');
        }
        untold = told !== undefined && 'body' in told ? untoldOf(told.body) : null;
        draw(shown());
    };
    const secretOf = (secret: string, name: string, client_id: string, from: Partial<Made> = {}): Made => ({ name, client_id, secret, ready: null, address: '', again: false, closed: false, ...from });

    const add = async (sent: Draft): Promise<End> => {
        const entry = entryOf(sent);
        const name = nameOf(entry);
        const { answer, read } = await carry(() => ['POST', APPLICATIONS, versioned({ application: entry })]);
        const landed = (): Row | undefined => rows.find(({ application }) => application?.client_id === entry.client_id);
        if ('refusal' in answer) {
            const doubt = doubtful(answer.refusal);
            const end = await refusal(answer.refusal, 'unsure-new', read);
            const row = landed();
            if (!doubt || end[0] !== 'unsure-new' || row?.application == null || !same(draftOf(row.application), { ...sent, address: '' })) return end;
            goTo({ at: 'application', id: row.id });
            return [sent.secret ? 'unseen' : 'added', { name }];
        }
        const [id, secret] = [madeOf(answer.body), secretIn(answer.body)];
        if (id === null) return (await list()) === null ? ['unsure-new'] : ['unreachable'];
        place = { at: 'application', id };
        [base, draft, theirs, sure, leaving] = [{ ...sent, address: '' }, { ...sent, address: '' }, null, null, null];
        // before the list is read again, so that nothing that happens then loses it
        made = secretOf(secret, name, entry.client_id, { ready: readyFor(sent.ready), address: baseOf(sent.address), closed: entry.groups?.length === 0 });
        at(hashOf(place));
        return done(sent.secret && secret === '' ? 'unseen' : 'added', { name });
    };
    const replace = async (sent: Draft): Promise<End> => {
        const before = draft;
        const [entry, id] = [entryOf(sent), place.id];
        const name = nameOf(entry);
        const first = sent.secret && !base.secret;
        const { answer, read } = await carry(() => ['PUT', `${APPLICATIONS}/${id}`, versioned({ application: entry })]);
        if ('refusal' in answer) {
            const doubt = doubtful(answer.refusal);
            const end = await refusal(answer.refusal, 'unsure', read);
            return doubt && end[0] === 'unsure' && same(base, sent) && !mended(rowOf(), algorithms) ? [first ? 'unseen' : 'saved', { name }] : end;
        }
        const secret = secretIn(answer.body);
        [base, draft, theirs] = [sent, draft === before ? sent : draft, null];
        if (secret !== '') made = secretOf(secret, name, entry.client_id);
        return done(first && secret === '' ? 'unseen' : 'saved', { name });
    };

    return {
        load: () =>
            alone(async () => {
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
                const reason = await list();
                if (reason !== null) return unread(reason, reason === 'step-up' ? 'unproven' : 'unread');
                listed = true;
                if (place.at === 'application' && rowOf() === undefined) return gone();
                return ['ready'];
            }).then(async () => {
                if (listed) await Promise.all([beside(), place.at === 'new' ? settings() : undefined]);
            }),
        open: (to) => {
            if (to.at === place.at && to.id === place.id) return;
            if (listed && working) return at(hashOf(place));
            if (unsaved()) {
                leaving = to;
                at(hashOf(place));
                return tell('leave');
            }
            move(to);
            if (!listed) return;
            if (to.at === 'application' && rowOf() === undefined) return tell(...gone());
            quiet('ready');
            if (to.at === 'new') void settings();
        },
        leave: () => {
            if (leaving === null || working) return;
            goTo(leaving);
            tell('ready');
            if (place.at === 'new') void settings();
        },
        keep: () => {
            if (working) return;
            [sure, leaving] = [null, null];
            tell('ready');
        },
        pick: (id) => {
            if (place.at !== 'new' || working) return;
            const ready = readyFor(id);
            base = begun(ready, rows, algorithms);
            draft = followed(base, { ...base, groups: draft.groups, address: ready === null ? '' : draft.address }, ready, rows);
            tell('ready');
        },
        type: (now) => {
            const next = place.at === 'new' ? followed(draft, now, readyFor(draft.ready), rows) : now;
            const left = marked.filter((field) => JSON.stringify(partOf(next, field)) === JSON.stringify(partOf(draft, field)));
            const less = left.length < marked.length;
            draft = next;
            if (less) tell('ready', { at: left.join(' ') });
            else draw(shown());
        },
        take: () => {
            if (working || theirs === null) return;
            [draft, theirs] = [theirs, null];
            tell('ready');
        },
        save: () =>
            alone(async () => {
                const isNew = place.at === 'new';
                if (place.at === 'list' || draft.ready === null || (!isNew && rowOf()?.declared !== false)) return ['failed'];
                if (!isNew && !typed() && !mended(rowOf(), algorithms)) return ['unchanged'];
                const wrong = faults(draft, readyFor(draft.ready)?.values);
                if (wrong.length > 0) return ['check', { at: wrong.join(' ') }];
                [sure, leaving] = [null, null];
                tell('working');
                return isNew ? add(draft) : replace(draft);
            }),
        renew: () =>
            alone(async () => {
                const row = rowOf();
                if (!row?.application || row.declared) return ['failed'];
                if (sure !== 'renew') {
                    [sure, leaving] = ['renew', null];
                    return ['sure'];
                }
                const { application, id } = row;
                const name = nameOf(application);
                sure = null;
                tell('working');
                const answer = await ask('POST', `${APPLICATIONS}/${id}/secret`, { version });
                if ('refusal' in answer) {
                    if (reasonOf(answer) !== 'changed') return refusal(answer.refusal, 'unseen');
                    const [end] = await refusal(answer.refusal, 'unmade');
                    return [end === 'changed' ? 'unmade' : end, { name }];
                }
                const secret = secretIn(answer.body);
                if (secret === '') return done('unseen', { name });
                made = secretOf(secret, name, application.client_id, { again: true });
                return done('renewed', { name });
            }),
        remove: () =>
            alone(async () => {
                const row = rowOf();
                if (row === undefined || row.declared) return ['failed'];
                if (sure !== 'remove') {
                    [sure, leaving] = ['remove', null];
                    return ['sure'];
                }
                const { id } = place;
                const name = row.application === null ? '' : nameOf(row.application);
                sure = null;
                tell('working');
                const { answer, read } = await carry(() => ['DELETE', `${APPLICATIONS}/${id}?version=${version}`]);
                if ('refusal' in answer) {
                    const doubt = doubtful(answer.refusal) || reasonOf(answer) === 'missing';
                    const end = await refusal(answer.refusal, 'unsure', read);
                    return doubt && (end[0] === 'gone' || end[0] === 'orphaned') ? (goTo(LIST), ['removed', { name }]) : end;
                }
                rows = rows.filter((one) => one.id !== id);
                goTo(LIST);
                return done('removed', { name });
            }),
        kept: () => {
            if (working) return;
            [made, leaving] = [null, null];
            tell('ready');
        },
        forget: () => {
            made = null;
            if (listed) draw(shown());
        },
        known: settings,
        again: () =>
            alone(async () => {
                tell(listed ? 'working' : 'loading');
                const reason = await list();
                if (reason !== null) return unread(reason, reason === 'step-up' ? 'unproven' : 'unread');
                if (place.at === 'application' && rowOf() === undefined) return gone();
                return [theirs === null ? 'ready' : 'changed'];
            }),
        said: (state) => {
            if (!working) tell(state);
        },
        prove,
        no,
    };
};
