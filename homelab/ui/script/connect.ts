import { accessOf } from './access.ts';
import { administering, doubtful, undone } from './administering.ts';
import type { Administering, Ports, Reason } from './administering.ts';
import type { Answer, Refusal } from './api.ts';
import { added, draftIn, FIELDS, gone, holdsSecret, isTyped, mends, NONE, removed, renewed, rowOf, ruleOf, saved, titleOf, waits, WORDS } from './applied.ts';
import type { Shown } from './applied.ts';
import { reasonOf } from './confirm.ts';
import { begunWith, drafting, metBy } from './drafting.ts';
import type { Drafting } from './drafting.ts';
import { baseOf, begun, draftOf, entryOf, faults, fieldOf, followed, hashOf, LIST, listOf, madeOf, nameOf, NEW, partOf, placeOf, readyOf, same, secretIn, untoldOf } from './entry.ts';
import type { Draft, Made, Place, Ready, Row } from './entry.ts';
import { definedOf, groupsAndPeople } from './group.ts';
import { naming } from './log.ts';
import { unfound } from './many.ts';
import { MANY, regrouping } from './regroup.ts';
import type { Regrouping } from './regroup.ts';
import { keeping } from './sheet.ts';
import { TOLD } from './told.ts';

export type Presses = Pick<Administering<Shown>, 'prove' | 'no'> & Pick<Drafting<Draft>, 'naming' | 'undo' | 'keep' | 'discard'> & Pick<Regrouping, 'choose' | 'change' | 'start' | 'stop'> & {
    load: () => Promise<void>;
    open: (address: string) => void;
    pick: (ready: string) => void;
    type: (more: Partial<Draft>) => void;
    add: () => void;
    save: () => Promise<void>;
    ask: (what: 'renew' | 'remove') => void;
    close: () => void;
    act: () => Promise<void>;
    forget: () => void;
    known: () => Promise<void>;
    copy: (what: string, text: string) => Promise<void>;
    sheet: () => Promise<void>;
    gather: () => void;
};

const APPLICATIONS = '/api/v1/admin/applications';

/**
 * A change that was overtaken goes on by itself, once, if the application is as it was. A new secret never does:
 * what came between may have been another new secret, which the list does not tell.
 */
export const connecting = (ports: Ports<Shown>): Presses => {
    const { request, at } = ports;
    const { now, tell, say, warn, busy, ending, ask, prove, no, load, copied } = administering(ports, NONE, {
        stays: ({ place }) => ({ place }),
        // what is typed outlives the session, and so do a secret that nobody may have entered yet and what became of many
        holds: (shown) => (isTyped(shown) || holdsSecret(shown) || shown.many !== null ? { said: { text: TOLD.over, is: 'wrong', again: false }, working: false } : null),
    });
    const edited = drafting<Draft>({ now, tell, fields: () => FIELDS, partOf });
    const keep = keeping(ports, { ask, ending, say, warn, tell });
    const named = naming({ ask, now, tell });
    let leaving = LIST;
    let damaged = false;

    const readyFor = (id: string | null): Ready | null => {
        const { known } = now();
        return typeof known === 'string' || !id ? null : (known.find(({ application }) => application.client_id === id) ?? null);
    };
    const moved = (place: Place): Partial<Shown> => {
        return { place, ...begunWith(draftIn(rowOf({ ...now(), place }))), made: null, asks: null, working: false };
    };
    const goTo = (place: Place): Partial<Shown> => {
        at(hashOf(place));
        return moved(place);
    };

    /** What the page does not show is never typed. */
    const met = (own: Draft): Partial<Shown> => {
        const { from, draft } = now();
        return metBy(same, { from: { ...from, rest: own.rest }, draft: { ...draft, rest: own.rest } }, own);
    };
    const list = async (): Promise<Reason | null> => {
        const answer = await ask('GET', APPLICATIONS);
        damaged = 'refusal' in answer && answer.refusal.why?.reason === 'unreadable';
        if ('refusal' in answer) return answer.refusal.reason;
        const read = listOf(answer.body);
        if (read === null) return 'failed';
        const { since, ...listed } = read;
        const own = rowOf({ ...now(), rows: read.rows })?.application;
        tell({ ...listed, ...(own && met(draftOf(own))) });
        await named({ kind: 'application', thing: now().place.id }, since);
        return null;
    };
    const world = async (): Promise<Reason | null> => {
        const all = await groupsAndPeople(ask);
        if (typeof all === 'string') return all;
        const { groups, people, partly } = all;
        tell({ groups, people, partly });
        return null;
    };
    const everything = async (): Promise<Reason | null> => (await list()) ?? world();

    const unread = (text: string): void => warn(damaged ? WORDS.damaged : text, true, { working: false });
    const lost = (): void => {
        const { from, draft } = now();
        if (same(draft, from)) return warn(gone(from.name || from.client_id), false, goTo(LIST));
        warn(WORDS.orphaned, false, { ...goTo(NEW), draft: { ...draft, ready: '' } });
    };
    const stands = (): string => JSON.stringify(rowOf(now()));
    type Carried = { answer: Answer; read?: Reason | null };
    const carry = async (send: () => [method: string, path: string, body?: unknown]): Promise<Carried> => {
        const was = stands();
        const answer = await ask(...send());
        if (reasonOf(answer) !== 'changed') return { answer };
        const read = await list();
        return read === null && stands() === was ? { answer: await ask(...send()) } : { answer, read };
    };
    const versioned = (more: object = {}): object => ({ ...(now().version !== null && { version: now().version }), ...more });

    /** What is said of a refusal that is clear. */
    const refused = (refusal: Refusal): string | undefined =>
        ({ full: WORDS.full, 'too-large': WORDS.large, malformed: WORDS.malformed }[refusal.reason as string]) ?? undone(refusal);
    /** Whether all is said of the refusal. Else the list is read again, and it is for the caller to say what it shows. */
    const told = async (refusal: Refusal, read?: Reason | null): Promise<boolean> => {
        const { reason, why } = refusal;
        if (ending(reason)) return true;
        if (reason === 'application' && why !== undefined) {
            const again = why.reason === 'keyless' ? await list() : null;
            if (ending(again)) return true;
            const field = fieldOf(why.member);
            warn(`Nothing is changed. ${(why.reason === 'keyless' && waits(now())) || why.detail}`, false, { working: false, wrong: field === '' ? {} : { [field]: why.detail } });
            return true;
        }
        if (reason === 'taken') {
            warn(WORDS.taken, false, { working: false, wrong: { 'client-id': WORDS.taken } });
            return true;
        }
        const text = refused(refusal);
        if (text !== undefined) {
            warn(text, false, { working: false });
            return true;
        }
        const again = read === undefined ? await list() : read;
        if (ending(again)) return true;
        const { place, theirs, met } = now();
        if (again !== null) unread(reason === 'changed' ? MANY.changed : TOLD.undecided);
        else if (place.at === 'application' && rowOf(now()) === undefined) lost();
        else if (theirs !== null) tell({ working: false, said: null, met: met + 1 });
        else if (reason === 'changed') warn(TOLD.changed, false, { working: false });
        else return false;
        return true;
    };
    /** What was done is said once the page shows it. */
    const done = async (how: 'say' | 'warn', text: string, more: Partial<Shown> = {}): Promise<void> => {
        const fresh = entryOf(now().draft).groups?.some((name) => !definedOf(now()).some((one) => one.name === name));
        const reason = (await list()) ?? (fresh ? await world() : null);
        if (ending(reason)) return;
        if (reason !== null) return unread(TOLD.stale);
        if (how === 'say') say(text, { working: false, ...more });
        else warn(text, false, { working: false, ...more });
    };
    /** One act at a time. */
    const alone = async (work: () => Promise<void>): Promise<void> => {
        if (now().working || now().is !== 'ready') return;
        await work().catch(() => warn(TOLD.failed, true, { working: false }));
    };
    /** Once the page is there, it is read in its place: what is typed stays, and so does a secret. */
    const again = async (): Promise<void> => {
        busy({ said: { text: TOLD.loading, is: 'working', again: false } });
        const reason = await everything();
        if (ending(reason)) return;
        if (reason !== null) return unread(TOLD.unread);
        if (now().place.at === 'application' && rowOf(now()) === undefined && now().made === null) return lost();
        tell({ working: false, said: null });
    };

    const settings = async (): Promise<void> => {
        if (typeof now().known !== 'string') return;
        tell({ known: 'reading' });
        const answer = await ask('GET', '/api/v1/admin/ready-applications');
        tell({ known: ('body' in answer ? readyOf(answer.body) : null) ?? 'unread' });
    };
    const beside = async (): Promise<void> => {
        const { me } = now();
        const answer = await request('GET', '/api/v1/admin/untold', undefined, me?.id ?? '');
        if (now().me === me && me !== null) tell({ untold: ('body' in answer ? untoldOf(answer.body) : null) ?? [] });
    };

    const secretOf = (client_id: string, secret: string, more: Partial<Made> = {}): Made => ({ client_id, secret, ready: null, address: '', again: false, ...more });
    const addNew = async (sent: Draft): Promise<void> => {
        const entry = entryOf(sent);
        const name = nameOf(entry);
        const plain = { ...sent, address: '' };
        const { answer, read } = await carry(() => ['POST', APPLICATIONS, versioned({ application: entry })]);
        if ('refusal' in answer) {
            if (await told(answer.refusal, read)) return;
            const row = now().rows.find(({ application }) => application?.client_id === entry.client_id);
            if (!doubtful(answer.refusal)) return warn(TOLD.failed, false, { working: false });
            if (!row?.application || !same(draftOf(row.application), plain)) return warn(WORDS.unsureNew, false, { working: false });
            const there = goTo({ at: 'application', id: row.id });
            return sent.secret ? warn(WORDS.unseen, false, there) : say(added(name), there);
        }
        const [id, secret] = [madeOf(answer.body), secretIn(answer.body)];
        if (id === null) return (await list()) === null ? warn(WORDS.unsureNew, false, { working: false }) : unread(TOLD.undecided);
        const place: Place = { at: 'application', id };
        // before the list is read again, so that nothing that happens then loses it
        tell({ place, from: plain, draft: plain, adding: '', wrong: {}, theirs: null, over: null, made: secretOf(entry.client_id, secret, { ready: readyFor(sent.ready), address: baseOf(sent.address) }) });
        at(hashOf(place));
        return sent.secret && secret === '' ? done('warn', WORDS.unseen, { made: null }) : done('say', added(name));
    };
    const replace = async (sent: Draft): Promise<void> => {
        const entry = entryOf(sent);
        const name = nameOf(entry);
        const first = sent.secret && !now().from.secret;
        const { answer, read } = await carry(() => ['PUT', `${APPLICATIONS}/${now().place.id}`, versioned({ application: entry })]);
        if ('refusal' in answer) {
            if (await told(answer.refusal, read)) return;
            if (!doubtful(answer.refusal)) return warn(TOLD.failed, false, { working: false });
            if (!same(now().from, sent) || mends(now())) return warn(TOLD.unsure, false, { working: false });
            return first ? warn(WORDS.unseen, false, { working: false }) : say(saved(name), { working: false });
        }
        const secret = secretIn(answer.body);
        tell({ from: sent, draft: sent, theirs: null, over: null, ...(secret !== '' && { made: secretOf(entry.client_id, secret) }) });
        return first && secret === '' ? done('warn', WORDS.unseen) : done('say', saved(name));
    };
    const renew = async (row: Row & { application: NonNullable<Row['application']> }): Promise<void> => {
        const answer = await ask('POST', `${APPLICATIONS}/${row.id}/secret`, { version: now().version });
        if ('refusal' in answer) {
            const changed = reasonOf(answer) === 'changed';
            const read = changed ? await list() : undefined;
            if (changed && read === null && rowOf(now()) !== undefined) return warn(WORDS.unmade, false, { working: false });
            if (!(await told(answer.refusal, read))) warn(doubtful(answer.refusal) ? WORDS.unseen : TOLD.failed, false, { working: false });
            return;
        }
        const secret = secretIn(answer.body);
        if (secret === '') return done('warn', WORDS.unseen);
        tell({ made: secretOf(row.application.client_id, secret, { again: true }) });
        return done('say', renewed(nameOf(row.application)));
    };
    const remove = async (row: Row): Promise<void> => {
        const name = titleOf(row);
        const { answer, read } = await carry(() => ['DELETE', `${APPLICATIONS}/${row.id}?version=${now().version}`]);
        if ('refusal' in answer) {
            const { refusal } = answer;
            if (doubtful(refusal) || refusal.reason === 'missing') {
                const again = await list();
                if (again === null && rowOf(now()) === undefined) return say(removed(name), goTo(LIST));
                if (!(await told(refusal, again))) warn(TOLD.unsure, false, { working: false });
            } else if (!(await told(refusal, read))) warn(TOLD.failed, false, { working: false });
            else if (now().theirs !== null && now().said === null) warn(TOLD.changed);
            return;
        }
        tell({ rows: now().rows.filter(({ id }) => id !== row.id), ...goTo(LIST), working: true });
        return done('say', removed(name));
    };

    let stale = false;
    const many = regrouping({
        now,
        tell,
        ending,
        find: async (id, again) => {
            if (stale) {
                const reason = await list();
                if (reason !== null) return unfound(reason, again, ending);
                stale = false;
            }
            const row = now().rows.find((one) => one.id === id);
            if (row === undefined) return { is: 'left', says: WORDS.gone };
            if (row.declared) return { is: 'left', says: WORDS.fromFile };
            const { application } = row;
            if (application === null) return { is: 'left', says: 'It cannot be read.' };
            const send = (groups: string[]): Promise<Answer> => {
                stale = true;
                return ask('PUT', `${APPLICATIONS}/${id}`, versioned({ application: { ...entryOf(draftOf(application)), groups } }));
            };
            return { groups: application.groups ?? [], send, bare: WORDS.nobodyNow };
        },
    });

    return {
        prove,
        no,
        load: async () => {
            if (now().is === 'ready') return alone(again);
            if (!(await load(everything))) {
                if (damaged && now().is === 'unread') warn(WORDS.damaged);
                return;
            }
            const { place } = now();
            if (place.at === 'application' && rowOf(now()) === undefined) lost();
            await Promise.all([beside(), now().place.at === 'new' ? settings() : undefined]);
        },
        open: (address) => {
            const to = placeOf(address);
            const { place, is, working } = now();
            if (to === null || (to.at === place.at && to.id === place.id)) return;
            if (is !== 'ready') return tell({ place: to });
            if (working) return at(hashOf(place), true);
            if (isTyped(now()) || holdsSecret(now())) {
                leaving = to;
                at(hashOf(place), true);
                return tell({ asks: 'leave' });
            }
            tell({ ...moved(to), said: null });
            if (to.at === 'application' && rowOf(now()) === undefined) return lost();
            if (to.at === 'new') void settings();
        },
        pick: (id) => {
            const { place, working, rows, algorithms, draft } = now();
            if (place.at !== 'new' || working) return;
            const ready = readyFor(id);
            const from = begun(ready, rows, algorithms);
            tell({ from, draft: followed(from, { ...from, groups: draft.groups, address: ready === null ? '' : draft.address }, ready, rows), wrong: {} });
        },
        type: (more) => {
            const { place, draft, rows, working } = now();
            if (working) return;
            const next = { ...draft, ...more };
            edited.type(place.at === 'new' ? followed(draft, next, readyFor(draft.ready), rows) : next);
        },
        naming: edited.naming,
        add: () => void edited.add(),
        undo: edited.undo,
        keep: edited.keep,
        discard: edited.discard,
        save: () =>
            alone(async () => {
                const isNew = now().place.at === 'new';
                if (now().draft.ready === null || (!isNew && rowOf(now())?.declared !== false)) return;
                if (now().theirs !== null) return tell({ met: now().met + 1 });
                const typed = edited.add();
                const { draft } = now();
                if (typed && !isNew && !isTyped(now()) && !mends(now())) return say(WORDS.unchanged);
                const wrong = [...faults(draft, readyFor(draft.ready)?.values), ...(typed ? [] : ['new-group'])];
                if (wrong.length > 0) return warn(TOLD.check, false, { wrong: Object.fromEntries(wrong.map((field) => [field, ruleOf(field)])) });
                busy({ asks: null, wrong: {} });
                return isNew ? addNew(draft) : replace(draft);
            }),
        ask: (asks) => {
            const row = rowOf(now());
            if (!now().working && row !== undefined && !row.declared && (asks === 'remove' || row.application !== null)) tell({ asks, said: null });
        },
        close: () => {
            if (now().working) return;
            if (now().many === null) tell({ asks: null });
            else many.close();
        },
        act: () =>
            alone(async () => {
                const { asks } = now();
                const row = rowOf(now());
                if (asks === 'leave') {
                    tell({ ...goTo(leaving), said: null });
                    if (leaving.at === 'application' && rowOf(now()) === undefined) return lost();
                    if (leaving.at === 'new') void settings();
                    return;
                }
                if (asks === null || row === undefined || row.declared) return;
                busy({ asks: null });
                const { application } = row;
                if (asks === 'remove') return remove(row);
                return application === null ? undefined : renew({ ...row, application });
            }),
        forget: () => {
            const { made } = now();
            if (made !== null) tell({ made: { ...made, secret: '' } });
        },
        known: settings,
        copy: copied,
        sheet: () =>
            alone(async () => {
                busy();
                const reason = await everything();
                if (ending(reason)) return;
                if (reason !== null) return unread(TOLD.unread);
                if (now().partly) return warn(TOLD.partly, true, { working: false });
                await keep('ident-access', accessOf(now().people, now().rows));
            }),
        choose: many.choose,
        gather: () => many.gather(now().rows.filter(({ id }) => now().chosen.includes(id)).map((row) => ({ id: row.id, name: titleOf(row) }))),
        change: many.change,
        start: () =>
            alone(async () => {
                stale = false;
                await many.start();
                if (now().many?.is !== 'over') return;
                const reason = await everything();
                if (ending(reason)) return;
                if (reason !== null) return unread(TOLD.stale);
                tell({ working: false });
            }),
        stop: many.stop,
    };
};
