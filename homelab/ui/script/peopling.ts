import { administering, doubtful, undone } from './administering.ts';
import type { Administering, Ports, Reason } from './administering.ts';
import { member } from './answer.ts';
import type { Answer, Refusal } from './api.ts';
import { reasonOf } from './confirm.ts';
import { begunWith, drafting, metBy } from './drafting.ts';
import type { Drafting } from './drafting.ts';
import { listOf } from './entry.ts';
import { definedOf, groupsAndPeople } from './group.ts';
import { linesOf, NEWCOMER, NOTHING, usernamesIn, without } from './invitees.ts';
import type { Newcomer, Pasted } from './invitees.ts';
import { acting, unfound } from './many.ts';
import type { Acting, Outcome, Step } from './many.ts';
import { draftOf, EMPTY, faults as faultsIn, holds, messagesOf, restOf } from './messages.ts';
import type { Message, Typed } from './messages.ts';
import { faults, isEmail, isLine, tidy } from './names.ts';
import { linkOf } from './own.ts';
import { backupOf, endOf, hashOf, hasJoined, invitedOf, isAhead, LIST, liveOf, pastOf, personOf, placeOf, sameGroups } from './people.ts';
import type { Part, Person, Place } from './people.ts';
import { calledIn, canLink, copiedFrom, draftIn, fields, isLastAdmin, isTyped, lastDay, LEFT, listedOf, marked, NONE, openHeld, personIn, questionOf, same, saidOf, titleOf, typedIn, WORDS } from './peopled.ts';
import type { Asks, Draft, Many, Shown } from './peopled.ts';
import { address } from './proof.ts';
import { stepOf } from './regroup.ts';
import { TOLD } from './told.ts';

export type Presses = Pick<Administering<Shown>, 'prove' | 'no'> & Pick<Drafting<Draft>, 'undo' | 'keep' | 'discard'> & Pick<Acting<Many>, 'choose' | 'change' | 'start' | 'stop'> & {
    load: () => Promise<void>;
    open: (address: string) => void;
    /** Another part of a person. It stays where it is as long as something typed there is not saved. */
    turn: (part: Part) => void;
    type: (more: Partial<Draft>) => void;
    /** Adds the groups of somebody else to what is typed. */
    copyFrom: (id: string) => void;
    save: () => Promise<void>;
    ask: (act: Asks['act'], id?: string) => void;
    close: () => void;
    act: () => Promise<void>;
    /** What asks nothing first. */
    now: (act: 'vouch' | 'on' | 'open') => Promise<void>;
    link: (delivery: 'mail' | 'copy') => Promise<void>;
    /** Reads the sessions or the messages once more. */
    again: () => Promise<void>;
    /** The history from its begin, or the entries before those that are there. */
    past: (older?: boolean) => Promise<void>;
    fill: (more: Partial<Newcomer>) => void;
    invite: (delivery: 'mail' | 'copy') => Promise<void>;
    pasting: (on: boolean) => void;
    paste: (more: Partial<Omit<Pasted, 'lines'>>) => void;
    check: () => void;
    sendAll: () => Promise<void>;
    write: (more: Partial<Typed>) => void;
    send: () => Promise<void>;
    /** What has to be done with the text of a message before it is sent. */
    settles: (settle: () => Promise<boolean>) => () => void;
    gather: (act: Many['act']) => void;
    copy: (what: string, text: string) => Promise<void>;
    forget: () => void;
};

const USERS = '/api/v1/admin/users';
const MESSAGES = '/api/v1/admin/messages';
const MOST_GROUPS = 96;

/** `so` tells of the person, and of where they are signed in, whether it is done. `ends` is what it makes of this page on the own account. */
type Deed = { send: [method: string, path: string, body?: unknown]; so: (one: Person, live: Shown['live']) => boolean; says: string; ends?: 'signed-out' | 'forbidden' };

export const peopling = (ports: Ports<Shown>): Presses => {
    const { at } = ports;
    const { now, tell, say, warn, busy, ending, out, ask, prove, no, load, copied } = administering(ports, NONE, {
        stays: ({ place }) => ({ place }),
        // what is typed outlives the session, and so do a link that nobody may have yet and what became of many
        holds: (shown) => (isTyped(shown) || shown.link !== '' || shown.many !== null ? { said: { text: TOLD.over, is: 'wrong', again: false }, working: false } : null),
    });
    const edited = drafting<Draft>({ now, tell, fields, partOf: (draft, field) => (draft as unknown as Readonly<Record<string, unknown>>)[field] });
    const settling = new Set<() => Promise<boolean>>();
    let leaving = LIST;
    // a reading that a later one overtook changes nothing of the page
    let looks = 0;
    let recalls = 0;

    const moved = (place: Place): Partial<Shown> => {
        looks++;
        recalls++;
        return {
            place, part: 'access', ...begunWith(draftIn(personIn({ people: now().people, place }))), live: 'reading', past: 'reading', older: null, link: '',
            newcomer: NEWCOMER, pasting: false, pasted: NOTHING, message: EMPTY, asks: null, working: false,
        };
    };
    const goTo = (place: Place): Partial<Shown> => {
        at(hashOf(place));
        return moved(place);
    };
    const put = (one: Person): Partial<Shown> => {
        const { people, lost } = now();
        const rest = lost.filter(({ id }) => id !== one.id);
        return { people: people.some(({ id }) => id === one.id) ? people.map((had) => (had.id === one.id ? one : had)) : [...people, one], lost: rest, partly: rest.some(({ read }) => read === 'unread') };
    };
    const dropped = (id: string): Partial<Shown> => ({ people: now().people.filter((one) => one.id !== id), lost: now().lost.filter((one) => one.id !== id) });

    const everything = async (): Promise<Reason | null> => {
        const all = await groupsAndPeople(ask);
        if (typeof all === 'string') return all;
        // what was read of one person alone is more than the list tells
        const had = personIn(now());
        const people = all.people.map((one) => (one.id === had?.id ? { ...one, ways: had.ways } : one));
        const own = personIn({ people, place: now().place });
        tell({ ...all, people, ...(own !== undefined && metBy(same, now(), draftIn(own))) });
        return null;
    };
    /** Reads who is open, and where they are signed in. */
    const look = async (): Promise<Reason | null> => {
        const { place } = now();
        const turn = ++looks;
        const [answer, sessions] = await Promise.all([ask('GET', `${USERS}/${place.id}`), ask('GET', `${USERS}/${place.id}/sessions`)]);
        if (turn !== looks || now().place !== place) return null;
        const one = 'body' in answer ? personOf(answer.body) : null;
        const live = ('body' in sessions ? liveOf(sessions.body) : null) ?? 'unread';
        if (one?.id !== place.id) {
            const had = personIn(now());
            tell({ live, ...(had !== undefined && put({ ...had, ways: 'unread' })) });
            return reasonOf(answer) ?? 'failed';
        }
        tell({ ...put(one), live, ...metBy(same, now(), draftIn(one)) });
        return reasonOf(sessions) === 'anonymous' ? 'anonymous' : null;
    };
    const letters = async (): Promise<Message[] | Reason> => {
        const turn = ++looks;
        const answer = await ask('GET', MESSAGES);
        const read = 'body' in answer ? messagesOf(answer.body) : null;
        if (turn === looks) tell({ messages: read ?? 'unread' });
        return read ?? reasonOf(answer) ?? 'failed';
    };
    const recall = async (before: number | null = null): Promise<void> => {
        const turn = ++recalls;
        const answer = await ask('GET', `${USERS}/${now().place.id}/audit${before === null ? '' : `?before=${before}`}`);
        if (turn !== recalls) return;
        if (ending(reasonOf(answer))) return;
        const read = 'body' in answer ? pastOf(answer.body) : null;
        const { past } = now();
        if (read !== null) tell({ past: before === null || typeof past === 'string' ? read.entries : [...past, ...read.entries], older: read.older });
        else if (before === null) tell({ past: 'unread', older: null });
        else warn(TOLD.unread);
    };
    /** Who changed somebody last, as far as their history tells. */
    const changer = async (id: string): Promise<void> => {
        const answer = await ask('GET', `${USERS}/${id}/audit`);
        const last = ('body' in answer ? pastOf(answer.body) : null)?.entries.find(({ event }) => ['groups-changed', 'name-changed', 'email-changed', 'end-changed'].includes(event));
        if (now().theirs !== null && now().place.id === id) tell({ by: last === undefined || last.actor === null ? null : { name: calledIn(now(), last.actor) } });
    };

    const gone = (name: string): void => warn(saidOf(name).gone, false, { ...dropped(now().place.id), ...goTo(LIST) });
    /** Reads who is open again. True if the page cannot go on with them, and all is said then. */
    const astray = async (): Promise<boolean> => {
        const name = personIn(now())?.name ?? '';
        const reason = await look();
        if (ending(reason)) return true;
        if (reason === 'missing') gone(name);
        else if (reason !== null) warn(TOLD.undecided, true, { working: false });
        return reason !== null;
    };
    /** Whether something typed has to be saved or undone first. */
    const unsaved = (): boolean => {
        const typed = typedIn(now());
        if (typed !== null) warn(`Save or undo the changes under ${typed === 'access' ? 'Access' : 'Account'} first.`);
        return typed !== null;
    };
    /** One act at a time. */
    const alone = async (work: () => Promise<void>): Promise<void> => {
        if (now().working || now().is !== 'ready') return;
        await work().catch(() => warn(TOLD.failed, true, { working: false }));
        if (now().is === 'ready' && now().part === 'history' && now().place.at === 'person') void recall();
    };

    /** What is said of a refusal that is clear. */
    const refused = (refusal: Refusal): string | undefined => {
        const { reason, why } = refusal;
        if (reason === 'step-up' && why?.reason === 'passkey') return WORDS.passkey;
        if (reason === 'group' && why !== undefined) return why.detail;
        // what was to follow may be all that is missing, so the page looks
        if (reason === 'unavailable') return undefined;
        return ({ 'last-admin': WORDS.lastAdmin, malformed: WORDS.malformed, full: WORDS.mailsOut }[reason as string]) ?? undone(refusal);
    };
    /** What is said where the page shows that it is not done. */
    const undoneOf = (refusal: Refusal): string => {
        const { reason } = refusal;
        if (reason === 'unavailable') return TOLD.busy;
        return doubtful(refusal) ? TOLD.unsure : reason === 'changed' || reason === 'forbidden' ? TOLD.changed : TOLD.failed;
    };
    /** One that the host forbids is not what the page showed, if this is still an administrator. */
    const told = async (refusal: Refusal): Promise<boolean> => {
        const { reason } = refusal;
        if (reason === 'anonymous') return ending(reason);
        if (reason === 'taken') {
            warn(WORDS.taken, false, { working: false, wrong: { email: WORDS.taken } });
            return true;
        }
        const text = refused(refusal);
        if (text !== undefined) {
            warn(text, false, { working: false, ...(reason === 'group' && { wrong: { groups: text } }) });
            return true;
        }
        return astray();
    };

    const beside = async (): Promise<void> => {
        const [applications, backup] = await Promise.all([ask('GET', '/api/v1/admin/applications'), ask('GET', '/api/v1/admin/backup')]);
        if (now().me === null) return;
        tell({ applications: ('body' in applications ? listOf(applications.body)?.rows : null) ?? 'unread', backup: ('body' in backup ? backupOf(backup.body) : null) ?? { is: 'unread', at: null } });
    };
    /** What a place needs besides the list. */
    const visit = async (): Promise<void> => {
        const { place, lost } = now();
        if (place.at === 'messages') return void ending(reasonIn(await letters()));
        if (place.at !== 'person' || lost.some(({ id, read }) => id === place.id && read === 'missing')) return;
        const name = personIn(now())?.name;
        const reason = await look();
        if (ending(reason) || now().place !== place) return;
        if (reason === 'missing' && name !== undefined && !now().working) gone(name);
    };
    const reasonIn = (read: Message[] | Reason): Reason | null => (typeof read === 'string' ? read : null);
    const again = async (): Promise<void> => {
        busy({ said: { text: TOLD.loading, is: 'working', again: false } });
        const reason = await everything();
        if (ending(reason)) return;
        if (reason !== null) return warn(TOLD.unread, true, { working: false });
        tell({ working: false, said: null });
        void beside();
        await visit();
    };

    /** The changes that are typed, in the order in which they are sent. The address comes last, as it may end the session. */
    const changes = (one: Person, { name, email, vouched, groups, day }: Draft): { field: string; path: string; body: object; had: unknown; next: Person }[] => {
        const end = day === '' ? null : endOf(day);
        const [named, mail] = [name.trim(), address(email)];
        return [
            ...(named === one.name ? [] : [{ field: 'Name', path: 'name', body: { from: one.name, name: named }, had: one.name, next: { ...one, name: named } }]),
            ...(sameGroups(groups, one.groups) ? [] : [{ field: 'Groups', path: 'groups', body: { from: one.groups, groups: groups.toSorted() }, had: one.groups.toSorted(), next: { ...one, groups: groups.toSorted() } }]),
            // an end that was set in another time zone is no midnight here, so the day tells whether it is typed
            ...(day === now().from.day || end === one.end ? [] : [{ field: 'Last day of access', path: 'end', body: { from: one.end, end }, had: one.end, next: { ...one, end } }]),
            ...(mail === one.email ? [] : [{ field: 'Email address', path: 'email', body: { from: one.email, email: mail, vouched }, had: one.email, next: { ...one, email: mail } }]),
        ];
    };
    const wrongIn = (one: Person, draft: Draft): string[] => {
        const fields = changes(one, draft).map(({ path }) => path);
        return [
            ...(fields.includes('name') && !isLine(draft.name.trim()) ? ['name'] : []),
            ...(fields.includes('groups') && draft.groups.length > MOST_GROUPS ? ['groups'] : []),
            // an end that is past would shut them out at once, which has a button of its own
            ...(draft.day !== now().from.day && draft.day !== '' && !isAhead(endOf(draft.day)) ? ['day'] : []),
            ...(fields.includes('email') && !isEmail(address(draft.email)) ? ['email'] : []),
        ];
    };
    /** A change that was overtaken goes on by itself, once, if this field is as it was. */
    const saving = async (sent: Draft): Promise<void> => {
        const id = now().place.id;
        const done: string[] = [];
        let unmailed = false;
        let readdressed = false;
        const partly = (): void => {
            const { said } = now();
            if (done.length > 0 && said?.is === 'wrong') tell({ said: { ...said, text: `Saved so far: ${done.join(', ')}. For the rest: ${said.text}` } });
        };
        for (const path of ['name', 'groups', 'end', 'email']) {
            const change = (): ReturnType<typeof changes>[number] | undefined => {
                const one = personIn(now());
                return one === undefined ? undefined : changes(one, sent).find((one) => one.path === path);
            };
            const wanted = change();
            if (wanted === undefined) continue;
            const sentTo = ({ body }: { body: object }): Promise<Answer> => ask('PUT', `${USERS}/${id}/${path}`, body);
            let answer = await sentTo(wanted);
            if (reasonOf(answer) === 'changed') {
                if (await astray()) return partly();
                const next = change();
                // all that somebody else changed is shown before anything is saved over it
                if (now().theirs !== null) {
                    await changer(id);
                    return tell({ working: false, said: null, met: now().met + 1 });
                }
                if (next === undefined) continue;
                answer = await sentTo(next);
            }
            if ('refusal' in answer) {
                const { refusal } = answer;
                if (await told(refusal)) return partly();
                if (change() !== undefined) {
                    if (now().theirs !== null) void changer(id);
                    warn(undoneOf(refusal), false, { working: false });
                    return partly();
                }
                unmailed ||= path === 'email' && refusal.reason === 'unavailable';
            } else unmailed ||= member(answer.body, 'unmailed') === true;
            done.push(wanted.field);
            readdressed ||= path === 'email';
            const own = personIn(now());
            if (own === undefined) return;
            const next = { ...wanted.next, ways: own.ways };
            tell({ ...put(next), from: { ...draftIn(next), vouched: sent.vouched }, ...(path === 'email' && { link: '' }) });
        }
        const one = personIn(now());
        if (one === undefined) return;
        if (readdressed && id === now().me?.id && !one.held) {
            out('signed-out');
            return say(WORDS.signedOut);
        }
        const words = saidOf(one.name);
        tell(begunWith(draftIn(one)));
        const reason = await look();
        if (ending(reason)) return;
        if (reason !== null) return warn(TOLD.stale, true, { working: false });
        if (unmailed) return warn(words.unmailed, false, { working: false });
        say(readdressed && !one.held && !hasJoined(one) ? words.moved : words.saved, { working: false });
    };

    const deedOf = (act: string, one: Person, of: string): Deed | null => {
        const words = saidOf(one.name);
        switch (act) {
            case 'off': return { send: ['POST', 'disable', {}], so: ({ standing }) => standing === 'disabled', says: words.off, ends: 'signed-out' };
            case 'on': return { send: ['POST', 'enable', {}], so: ({ standing }) => standing !== 'disabled', says: words.on };
            case 'open': return { send: ['POST', 'open', {}], so: ({ held }) => !held, says: words.open };
            case 'vouch': return { send: ['POST', 'vouch', { email: one.email }], so: ({ proof }) => proof !== 'none', says: words.vouched };
            case 'out': return { send: ['DELETE', 'sessions'], so: ({ invited }, live) => (one.standing === 'pending' ? invited === null : live.length === 0), says: hasJoined(one) ? words.out : words.uninvited, ends: 'signed-out' };
            case 'there': return { send: ['DELETE', `sessions/${of}`], so: (_, live) => typeof live !== 'string' && !live.some(({ id }) => id === of), says: words.there };
            case 'role': return { send: ['PUT', 'role', { from: one.admin ? 'admin' : 'member', role: one.admin ? 'member' : 'admin' }], so: ({ admin }) => admin !== one.admin, says: one.admin ? words.member : words.admin, ends: 'forbidden' };
            default: return null;
        }
    };
    const doing = async (act: string, of = ''): Promise<void> => {
        const one = personIn(now());
        const deed = one === undefined ? null : deedOf(act, one, of);
        if (one === undefined || deed === null) return;
        const own = one.id === now().me?.id;
        // a link stays in sight until an act ends it
        busy({ asks: null, ...(act !== 'vouch' && act !== 'there' && { link: '' }) });
        const [method, path, body] = deed.send;
        const answer = await ask(method, `${USERS}/${one.id}/${path}`, body);
        const ends = own && deed.ends !== undefined && (deed.ends === 'signed-out' || one.admin) ? deed.ends : null;
        if ('refusal' in answer) {
            const { refusal } = answer;
            if (act === 'there' && refusal.reason === 'missing') {
                if (await astray()) return;
            } else if (await told(refusal)) return;
            const after = personIn(now());
            if (after === undefined) return;
            if (!deed.so(after, now().live)) {
                return warn(act === 'vouch' && refusal.reason === 'changed' ? WORDS.vouch : undoneOf(refusal), false, { working: false });
            }
        } else if (ends !== null) {
            out(ends);
            return say(ends === 'signed-out' ? WORDS.signedOut : deed.says);
        } else if (await astray()) return;
        const after = personIn(now());
        // somebody else turned it off meanwhile, and the host then opens nothing
        if (act === 'open' && after?.standing === 'disabled') return warn(WORDS.off, false, { working: false });
        say((act === 'on' || act === 'open') && after?.standing === 'ended' ? `${deed.says} ${WORDS.overStill}` : deed.says, { working: false });
    };
    const deleting = async (): Promise<void> => {
        const { place, me, lost } = now();
        const name = personIn(now())?.name ?? (lost.find(({ id }) => id === place.id)?.username || 'This entry');
        const words = saidOf(name);
        busy({ asks: null, link: '' });
        const answer = await ask('DELETE', `${USERS}/${place.id}`);
        const reason = reasonOf(answer);
        if ('refusal' in answer && reason !== 'missing') {
            const { refusal } = answer;
            const text = reason === 'forbidden' ? undefined : refused(refusal);
            if (text !== undefined) return warn(text, false, { working: false });
            if (reason === 'anonymous') return void ending(reason);
            const then = await look();
            if (ending(then)) return;
            if (then !== 'missing') return warn(then === null ? undoneOf(refusal) : TOLD.undecided, then !== null, { working: false });
            if (reason === 'unavailable') return warn(words.unpurged, false, { ...dropped(place.id), ...goTo(LIST) });
        }
        if (place.id === me?.id) {
            out('signed-out');
            return say(WORDS.signedOut);
        }
        say(reason === 'missing' ? words.gone : words.deleted, { ...dropped(place.id), ...goTo(LIST) });
    };
    const removing = async (id: string): Promise<void> => {
        busy({ asks: null });
        const answer = await ask('DELETE', `${MESSAGES}/${id}`);
        if ('refusal' in answer) {
            if (ending(answer.refusal.reason)) return;
            const text = refused(answer.refusal);
            if (text !== undefined) return warn(text, false, { working: false });
        }
        const read = await letters();
        if (typeof read === 'string') return ending(read) ? undefined : warn(reasonOf(answer) === null ? TOLD.stale : TOLD.undecided, true, { working: false });
        if (read.some((one) => one.id === id)) return warn(TOLD.failed, false, { working: false });
        say('The message is removed.', { working: false });
    };

    const origin = (path: string): string => new URL(path, location.href).href;
    const arrived = (id: string): Partial<Shown> => ({ ...goTo({ at: 'person', id }), newcomer: NEWCOMER });
    const inviting = async (typed: Newcomer, delivery: 'mail' | 'copy'): Promise<void> => {
        const names = tidy(typed);
        const end = typed.day === '' || typed.admin ? null : endOf(typed.day);
        const words = saidOf(names.name);
        const had = new Set(now().people.map(({ id }) => id));
        busy({ wrong: {} });
        const answer = await ask('POST', USERS, { ...names, role: typed.admin ? 'admin' : 'member', groups: typed.groups.toSorted(), delivery, vouched: typed.vouched, ...(end !== null && { end }) });
        if ('refusal' in answer) {
            const { refusal } = answer;
            if (ending(refusal.reason)) return;
            if (refusal.reason === 'taken') return warn(WORDS.takenTwo, false, { working: false, wrong: { 'in-username': WORDS.takenTwo, 'in-email': WORDS.takenTwo } });
            if (refusal.reason === 'full') return warn(WORDS.mails, false, { working: false });
            // by mail the account may be there, and only its mail is lost
            const unsent = delivery === 'mail' && refusal.reason === 'unavailable';
            const text = unsent ? undefined : refused(refusal);
            if (text !== undefined) return warn(text, false, { working: false, ...(refusal.reason === 'group' && { wrong: { 'in-groups': text } }) });
            const reason = await everything();
            if (ending(reason)) return;
            const there = reason === null ? now().people.find((one) => one.username === names.username && one.email === names.email && !had.has(one.id)) : undefined;
            if (there === undefined) return warn(WORDS.invitedUnsure, reason !== null, { working: false });
            warn(unsent ? words.unmailedInvite : WORDS.unlinked, false, arrived(there.id));
            return void visit();
        }
        const id = invitedOf(answer.body);
        const path = linkOf(answer.body);
        const reason = await everything();
        if (ending(reason) && path === null) return;
        if (id === null) return warn(WORDS.invitedUnsure, reason !== null, { working: false });
        const there = { ...arrived(id), link: path === null ? '' : origin(path) };
        if (delivery === 'copy' && path === null) warn(WORDS.unlinked, false, there);
        else if (reason !== null) warn(TOLD.stale, true, there);
        else say(delivery === 'mail' ? words.invited : words.invitedByLink, there);
        void visit();
    };
    const sending = async (typed: Typed): Promise<void> => {
        const draft = draftOf(typed);
        const had = new Set(typeof now().messages === 'string' ? [] : (now().messages as readonly Message[]).map(({ id }) => id));
        busy({ wrong: {} });
        const answer = await ask('POST', MESSAGES, draft);
        // at once, so that a session that ends now leaves nothing to send again
        const emptied = (): string => {
            const message = restOf(now().message, draft);
            tell({ message });
            return message === EMPTY ? '' : ` ${WORDS.notSent}`;
        };
        const done = (more: string): void => say(`The message is sent.${more}`, { working: false });
        if ('refusal' in answer) {
            const { refusal } = answer;
            const { reason } = refusal;
            if (ending(reason)) return;
            const text = { full: WORDS.crowded, missing: WORDS.unreached }[reason as string] ?? refused(refusal);
            if (text !== undefined) return warn(text, false, { working: false, ...((reason === 'missing' || reason === 'group') && { wrong: { 'm-to': text } }) });
            const read = await letters();
            if (typeof read === 'string') return ending(read) ? undefined : warn(TOLD.undecided, true, { working: false });
            return holds(read.filter(({ id }) => !had.has(id)), draft, now().me?.id ?? '') ? done(emptied()) : warn(WORDS.unsent, false, { working: false });
        }
        const more = emptied();
        const read = await letters();
        if (typeof read === 'string' && ending(read)) return;
        if (typeof read === 'string') return warn(`${TOLD.stale}${more}`, true, { working: false });
        done(more);
    };

    /** What does not fit somebody is forbidden, and what is done may lack only what was to follow. Both are looked at once more. */
    const looking = (answer: Answer): Answer =>
        ('refusal' in answer && (answer.refusal.reason === 'forbidden' || answer.refusal.reason === 'unavailable') ? { refusal: { ...answer.refusal, reason: answer.refusal.reason === 'forbidden' ? 'changed' : 'unreachable' } } : answer);
    /** None of a list is sent any more once the mails of the day are used up. */
    let mailed = false;
    const inviteOne = async (n: string, again: boolean): Promise<Step | Outcome> => {
        const line = now().pasted.lines?.find((one) => String(one.n) === n);
        if (line === undefined) return { is: 'left', says: LEFT.gone };
        if (mailed) return { is: 'failed', says: WORDS.mailsOut };
        const { name, username, email } = line;
        if (again) {
            const reason = await everything();
            if (reason !== null) return unfound(reason, true, ending);
            if (now().people.some((one) => one.username === username && one.email === email)) return { is: 'done', says: 'The mail may be lost. Look at their page.' };
        }
        const groups = [...new Set([...line.groups, ...now().pasted.groups])].sort();
        const send = async (): Promise<Answer> => {
            const answer = await ask('POST', USERS, { name, username, email, role: 'member', groups, delivery: 'mail', vouched: true });
            mailed = reasonOf(answer) === 'full';
            return looking(answer);
        };
        return { send, says: '' };
    };
    const stepFor = async (id: string, many: Many, again: boolean): Promise<Step | Outcome> => {
        if (many.act === 'invite') return inviteOne(id, again);
        let one = now().people.find((one) => one.id === id);
        if (again || one === undefined) {
            const answer = await ask('GET', `${USERS}/${id}`);
            if (reasonOf(answer) === 'missing') return { is: 'left', says: LEFT.gone };
            const read = 'body' in answer ? personOf(answer.body) : null;
            if (read === null) return unfound(reasonOf(answer) ?? 'failed', true, ending);
            one = read;
        }
        const { groups, end, admin, standing, held } = one;
        const send = async (method: string, path: string, body?: unknown): Promise<Answer> => {
            return looking(await ask(method, `${USERS}/${id}/${path}`, body));
        };
        const own = id === now().me?.id;
        switch (many.act) {
            case 'groups': return stepOf({ groups, bare: LEFT.bare, send: (to) => send('PUT', 'groups', { from: groups, groups: to }) }, many, MOST_GROUPS);
            case 'day': {
                const to = many.never ? null : endOf(many.day);
                const says = to === null ? 'No last day now.' : `Until ${lastDay(to)}.`;
                if (admin) return { is: 'left', says: LEFT.admin };
                return end === to ? { is: 'done', says } : { send: () => send('PUT', 'end', { from: end, end: to }), says };
            }
            case 'off':
                if (own) return { is: 'left', says: LEFT.own };
                return standing === 'disabled' ? { is: 'done', says: 'Was off already.' } : { send: () => send('POST', 'disable', {}), says: '' };
            case 'out':
                if (own) return { is: 'left', says: LEFT.own };
                return standing === 'pending' ? { is: 'left', says: LEFT.pending } : { send: () => send('DELETE', 'sessions'), says: '' };
            case 'open':
                if (standing === 'disabled') return { is: 'left', says: LEFT.off };
                return held ? { send: () => send('POST', 'open', {}), says: '' } : { is: 'done', says: 'Was open already.' };
        }
    };
    const many = acting<Many>({
        now,
        tell,
        ending,
        can: ({ act, groups, day, never }) => (act === 'groups' ? groups.length > 0 : act !== 'day' || never || isAhead(endOf(day))),
        step: stepFor,
        refused: (reason) => ({ full: WORDS.mailsOut, taken: WORDS.takenTwo, 'last-admin': WORDS.lastAdmin }[reason as string]),
    });
    const begun = (all: readonly { id: string; name: string }[], act: Many['act']): void => many.gather(all, { act, how: 'add', groups: [], day: '', never: false });
    const start = (): Promise<void> =>
        alone(async () => {
            mailed = false;
            await many.start();
            if (now().many?.is !== 'over') return;
            const reason = await everything();
            if (ending(reason)) return;
            if (reason !== null) return warn(TOLD.stale, true, { working: false });
            tell({ working: false });
        });

    return {
        prove,
        no,
        load: async () => {
            if (now().is === 'ready') return alone(again);
            if (!(await load(everything))) return;
            void beside();
            await visit();
        },
        open: (to) => {
            const place = placeOf(to);
            const { place: here, is, working, link } = now();
            if (place === null || (place.at === here.at && place.id === here.id)) return;
            if (is !== 'ready') return tell({ place });
            if (working) return at(hashOf(here), true);
            if (isTyped(now()) || link !== '') {
                leaving = place;
                at(hashOf(here), true);
                return tell({ asks: { act: 'leave', id: '' } });
            }
            tell({ ...moved(place), said: null });
            void visit();
        },
        turn: (part) => {
            const { part: here, working } = now();
            if (part === here || working) return;
            if (unsaved()) return;
            tell({ part, said: null, past: 'reading', older: null });
            if (part === 'history') void recall();
            if (part === 'sign-in') void visit();
        },
        type: (more) => {
            if (!now().working) edited.type({ ...now().draft, ...more });
        },
        copyFrom: (id) => {
            const { draft, people, place } = now();
            const other = people.find((one) => one.id === id);
            const one = personIn({ people, place });
            if (other === undefined || one === undefined || now().working) return;
            const { groups, says } = copiedFrom(draft, other, definedOf(now()).map(({ name }) => name), one.name);
            edited.type({ ...draft, groups });
            say(says);
        },
        undo: edited.undo,
        keep: edited.keep,
        discard: edited.discard,
        save: () =>
            alone(async () => {
                const { draft, theirs, me } = now();
                const one = personIn(now());
                if (one === undefined) return;
                if (theirs !== null) return tell({ met: now().met + 1 });
                if (same(draft, now().from)) return say(WORDS.unchanged);
                const wrong = wrongIn(one, draft);
                if (wrong.length > 0) return warn(TOLD.check, false, { wrong: marked(wrong) });
                if (one.id === me?.id && !one.held && address(draft.email) !== one.email) return tell({ asks: { act: 'save', id: '' }, said: null });
                busy({ wrong: {} });
                await saving(draft);
            }),
        ask: (act, id = '') => {
            const one = personIn(now());
            if (now().working) return;
            if (act === 'role' && one !== undefined && isLastAdmin(now(), one)) return warn(WORDS.lastAdmin);
            // a role can take the last day away, which would look like a change of somebody else
            if (act === 'role' && unsaved()) return;
            const before = now();
            if (questionOf({ ...before, asks: { act, id } }) !== null) tell({ asks: { act, id }, said: null });
        },
        close: () => {
            const { working, many: all, pasted } = now();
            if (working) return;
            if (all === null) return tell({ asks: null });
            if (all.act === 'invite') {
                const sent = all.all.filter(({ is }) => is === 'done').map(({ id }) => Number(id));
                return tell({ many: null, pasted: { ...pasted, text: without(pasted.text, sent), lines: null }, said: sent.length === 0 ? null : { text: `${sent.length === 1 ? '1 person is' : `${sent.length} people are`} invited.${sent.length < (pasted.lines?.length ?? 0) ? ' The other lines are still in the field.' : ''}`, is: 'done', again: false } });
            }
            many.close();
        },
        act: () =>
            alone(async () => {
                const { asks, draft } = now();
                if (asks === null) return;
                if (asks.act === 'leave') {
                    tell({ ...goTo(leaving), said: null });
                    return visit();
                }
                if (asks.act === 'save') {
                    busy({ asks: null, wrong: {} });
                    return saving(draft);
                }
                if (asks.act === 'delete') return deleting();
                return asks.act === 'remove' ? removing(asks.id) : doing(asks.act, asks.id);
            }),
        now: (act) => alone(() => doing(act)),
        link: (delivery) =>
            alone(async () => {
                const one = personIn(now());
                if (one === undefined || canLink(one) !== '') return;
                const words = saidOf(one.name);
                busy({ link: '' });
                const answer = await ask('POST', `${USERS}/${one.id}/link`, { delivery });
                if ('refusal' in answer) {
                    const { refusal } = answer;
                    const lost = doubtful(refusal) || (delivery === 'mail' && refusal.reason === 'unavailable');
                    if (!lost && refusal.reason === 'full') return warn(WORDS.mails, false, { working: false });
                    if (lost ? await astray() : await told(refusal)) return;
                    const after = personIn(now());
                    // the host may have made one, which ended the one before
                    return warn(lost ? WORDS.unlinked : (after && canLink(after)) || (delivery === 'mail' && after?.standing !== 'pending' ? WORDS.joined : undoneOf(refusal)), false, { working: false });
                }
                const path = linkOf(answer.body);
                if (delivery === 'copy' && path === null) return warn(WORDS.unlinked, false, { working: false });
                if (path !== null) tell({ link: origin(path) });
                const reason = await look();
                if (ending(reason)) return;
                say(delivery === 'copy' ? words.linked : words.mailed, { working: false });
            }),
        again: async () => {
            const one = personIn(now());
            tell(one === undefined ? { messages: 'reading' } : { ...put({ ...one, ways: null }), live: 'reading' });
            await visit();
        },
        past: async (older = false) => {
            if (!older) tell({ past: 'reading', older: null });
            await recall(older ? now().older : null);
        },
        fill: (more) => {
            const { newcomer, wrong, working } = now();
            if (working) return;
            tell({ newcomer: { ...newcomer, ...more }, wrong: Object.fromEntries(Object.entries(wrong).filter(([field]) => !(field.slice(3) in more))) });
        },
        invite: (delivery) =>
            alone(async () => {
                const { newcomer, people, pasted } = now();
                const names = tidy(newcomer);
                const wrong = marked([
                    ...faults(names).map((name) => `in-${name}`),
                    ...(newcomer.groups.length > MOST_GROUPS ? ['in-groups'] : []),
                    ...(!newcomer.admin && newcomer.day !== '' && !isAhead(endOf(newcomer.day)) ? ['in-day'] : []),
                ]);
                // the host would count the mail of one that is taken
                if (!('in-username' in wrong) && usernamesIn(now()).includes(names.username)) wrong['in-username'] = 'This username is taken.';
                if (!('in-email' in wrong) && people.some(({ email }) => email === names.email)) wrong['in-email'] = WORDS.taken;
                if (Object.keys(wrong).length > 0) return warn(TOLD.check, false, { wrong });
                // it leads to the person, and the list would be lost
                if (pasted.text.trim() !== '') return warn(WORDS.listFirst);
                await inviting(newcomer, delivery);
            }),
        pasting: (pasting) => {
            if (!now().working) tell({ pasting, wrong: {}, said: null });
        },
        paste: (more) => {
            const { pasted, working } = now();
            if (!working) tell({ pasted: { ...pasted, ...more, lines: null }, wrong: {} });
        },
        check: () => {
            const { pasted } = now();
            const lines = linesOf(pasted.text, now());
            if (lines.length === 0) return warn(TOLD.check, false, { wrong: { list: WORDS.first } });
            tell({ pasted: { ...pasted, lines }, said: null, wrong: {} });
        },
        sendAll: async () => {
            const good = now().pasted.lines?.filter(({ fault }) => fault === '') ?? [];
            begun(good.map(({ n, name, email }) => ({ id: String(n), name: `${name}, ${email}` })), 'invite');
            await start();
        },
        write: (more) => {
            const { message, wrong } = now();
            const met = [...('text' in more ? ['m-text'] : []), ...('day' in more ? ['m-day'] : []), ...('to' in more || 'groups' in more || 'people' in more ? ['m-to'] : [])];
            tell({ message: { ...message, ...more }, wrong: Object.fromEntries(Object.entries(wrong).filter(([field]) => !met.includes(field))) });
        },
        send: async () => {
            for (const settle of [...settling]) if (!(await settle())) return;
            await alone(async () => {
                const { message } = now();
                const wrong = faultsIn(message);
                if (wrong.length > 0) return warn(TOLD.check, false, { wrong: marked(wrong) });
                await sending(message);
            });
        },
        settles: (settle) => {
            settling.add(settle);
            return () => void settling.delete(settle);
        },
        choose: many.choose,
        gather: (act) => begun(act === 'open' ? openHeld(now()) : listedOf(now()).filter(({ id }) => now().chosen.includes(id)).map((row) => ({ id: row.id, name: titleOf(row) })), act),
        change: many.change,
        start,
        stop: many.stop,
        copy: copied,
        forget: () => {
            if (now().link !== '') tell({ link: '' });
        },
    };
};
