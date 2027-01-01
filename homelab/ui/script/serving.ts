import { administering, doubtful, undone } from './administering.ts';
import type { Administering, Ports as Every, Reason } from './administering.ts';
import type { Answer, Refusal } from './api.ts';
import { reasonOf } from './confirm.ts';
import { begunWith, drafting, metBy } from './drafting.ts';
import type { Drafting } from './drafting.ts';
import { bodyOf, changed, completed, EMPTY, faults, hashOf, hasRoom, headingsOf, isFree, housed, isText, LIST, listOf, lostIn, madeOf, missingIn, MOST_APPS, MOST_PICTURES, mostOf, namedIn, NEW, orderOf, partOf, placeOf, same, textAt, tidy, wholeOf, withText } from './form.ts';
import type { Arrangement, Home, Place, Service } from './form.ts';
import { definedOf, groupsAndPeople } from './group.ts';
import type { Drawn } from './logo.ts';
import { naming } from './log.ts';
import type { Made } from './picture.ts';
import { unfound } from './many.ts';
import { regrouping } from './regroup.ts';
import type { Regrouping } from './regroup.ts';
import { crowded, fieldsOf, goingWith, hidden, isTyped, isUnnamed, isUnsaved, movedTo, NO_SECTION, NONE, removed, rowOf, ruleOf, savedAs, textOf, titleOf, unsentOf, WORDS, writes } from './served.ts';
import type { Asks, Naming, Shown } from './served.ts';
import { remindersOf, sectionsOf, UNWRITTEN } from './tiles.ts';
import type { App } from './tiles.ts';
import { TOLD } from './told.ts';

/** `renewed` says that what the bar shows of the services may be another by now. */
export type Ports = Every<Shown> & { renewed: () => void };

export type Presses = Pick<Administering<Shown>, 'prove' | 'no'> & Pick<Drafting<Service>, 'naming' | 'undo' | 'keep' | 'discard'> & Pick<Regrouping, 'choose' | 'change' | 'start' | 'stop'> & {
    load: () => Promise<void>;
    open: (address: string) => void;
    type: (more: Partial<Service>) => void;
    /** Null for a new one, whose name is typed. */
    section: (heading: string | null) => void;
    add: () => void;
    save: () => Promise<void>;
    ask: (what: Exclude<Asks['act'], 'leave' | 'losing'>, of?: string) => void;
    close: () => void;
    act: () => Promise<void>;
    hide: () => Promise<void>;
    arrange: (change: Arrangement) => Promise<void>;
    app: (n: number, more: Partial<App>) => void;
    addApp: () => void;
    moveApp: (n: number, to: number) => void;
    removeApp: (n: number) => void;
    /** Only the last choice counts, however long an earlier one takes. Null takes the choice back, and no text takes the logo away. */
    logo: (drawing: Promise<Drawn | null> | '' | null) => Promise<void>;
    /** That of an app by its card, or else the banner. Null takes it away. */
    image: (card: number | null, drawing: Promise<Made | null> | null) => Promise<void>;
    /** Null where the file is no picture, and nothing where the service was left meanwhile. */
    picture: (drawing: Promise<Made | null>) => Promise<Made | null | undefined>;
    /** What an editor has to finish before its text can be saved; false where somebody has to look at it first. Gives how to forget it. */
    settles: (settle: () => Promise<boolean>) => () => void;
    gather: () => void;
};

const SERVICES = '/api/v1/admin/services';
const NOTHING: Home = { rows: [], texts: UNWRITTEN };
const orderIn = ({ rows }: Home): string => JSON.stringify(orderOf(rows));

/** What the page shows after an act, or null where that is said already. */
type End = Partial<Shown> | null;
const good = (text: string, more: Partial<Shown> = {}): End => ({ said: { text, is: 'done', again: false }, ...more });
const bad = (text: string, again = false, more: Partial<Shown> = {}): End => ({ said: { text, is: 'wrong', again }, ...more });

/**
 * A change that was overtaken by changes of other services alone goes on by itself, once.
 * The text of a section goes with its last service, so what would take one along asks first.
 */
export const serving = (ports: Ports): Presses => {
    const { request, at, renewed } = ports;
    const { now, tell: told, warn, traced, busy, ending, ask, prove, no, load } = administering(ports, NONE, {
        stays: ({ place }) => ({ place, held: place.at === 'list' || place.at === 'new' ? ('done' as const) : ('reading' as const) }),
        // what is typed or chosen outlives the session, and so does what became of many
        holds: (shown) => (isUnsaved(shown) || shown.many !== null ? { said: { text: TOLD.over, is: 'wrong', again: false }, working: false } : null),
    });
    let running = false;
    let saved = NOTHING;
    let version: number | null = null;
    /** What the host has of the service in sight, and the version that this was read at. */
    let stored = EMPTY;
    let since: number | null = null;
    /** How far the history had come at the last reading of the list. */
    let logged: number | null = null;
    let queue: Arrangement[] = [];
    let losing: { go: () => Promise<void>; rest: Arrangement[] } | null = null;
    /** What the form for a section sent, until it is done. */
    let form: { change: Arrangement; asks: Naming; typed: string } | null = null;
    let agreed: readonly string[] = [];
    let lost: { order: string; follow: () => void } | null = null;
    // the service as it was sent without a clear answer, and then as a reading shows that it was saved
    let asked: Service | null = null;
    let landed: Service | null = null;
    let dropped = false;
    let leaving = LIST;
    let visit = 0;
    let turn = 0;
    let cards = 0;
    const choices = new Map<number | string, number>();
    const drawings = new Set<Promise<boolean>>();
    const settling = new Set<() => Promise<boolean>>();

    /** An app keeps its card as long as their number stays. */
    const tell = (more: Partial<Shown>): void => told(more.draft === undefined || more.cards !== undefined || more.draft.apps.length === now().cards.length ? more : { ...more, cards: more.draft.apps.map(() => ++cards) });
    const named = naming({ ask, now, tell });
    const edited = drafting<Service>({ now, tell, fields: () => fieldsOf(now().place), partOf });
    const show = (): void => {
        const { rows, texts } = queue.reduce(changed, saved);
        tell({ rows, texts, sections: headingsOf(saved.rows) });
    };
    const onto = (read: Home): void => {
        saved = read;
        show();
    };
    const going = (): string | null => goingWith({ ...saved, place: now().place });
    const worded = (): boolean => writes(now().place) && isTyped(now()) && now().draft.write_up.trim() !== '';

    const move = (to: Place): void => {
        [stored, since, asked, dropped] = [EMPTY, null, null, false];
        visit++;
        turn++;
        choices.clear();
        tell({ place: to, held: to.at === 'list' || to.at === 'new' ? 'done' : 'reading', ...begunWith(EMPTY), titling: false, logo: null, kept: [], fresh: {}, asks: null });
    };
    const goTo = (to: Place): void => {
        move(to);
        at(hashOf(to));
    };

    const list = async (): Promise<Reason | null> => {
        const answer = await ask('GET', SERVICES);
        const read = 'body' in answer ? listOf(answer.body) : null;
        if (read === null) return reasonOf(answer) ?? 'failed';
        [version, logged] = [read.version, read.since];
        onto(read);
        const sent = lost;
        lost = null;
        if (sent?.order === orderIn(saved)) sent.follow();
        return null;
    };
    const world = async (): Promise<Reason | null> => {
        const all = await groupsAndPeople(ask);
        if (typeof all === 'string') return all;
        const { groups, people, partly } = all;
        tell({ groups, people, partly });
        return null;
    };
    const everything = async (): Promise<Reason | null> => {
        const [one, other] = await Promise.all([list(), world()]);
        return one ?? other;
    };
    /** The home page is reminded of what nobody sees until somebody says that it shall be so. */
    const beside = async (): Promise<void> => {
        const { me } = now();
        const answer = await request('GET', '/api/v1/services', undefined, me?.id ?? '');
        if (now().me !== me || me === null || !('body' in answer)) return;
        try {
            tell({ unseen: remindersOf(answer.body).flatMap((one) => (one.kind === 'unseen-services' ? one.services.map(({ id }) => id) : [])) });
        } catch {
        }
    };

    const took = (service: Service, of: number | null): void => {
        const { from, draft } = now();
        const own = asked !== null && same(service, asked);
        if (own) [landed, asked] = [service, null];
        [stored, since, dropped] = [service, of, false];
        if (own && !same(draft, service)) return tell({ from: service, theirs: null, over: null, held: 'done' });
        // a text whose pictures are not sent yet is no text that stands
        if (same(draft, from) && !same(service, from) && unsentOf(now(), draft).length > 0) return tell({ theirs: service, held: 'done' });
        tell({ ...metBy(same, { from, draft }, service), held: 'done' });
    };
    const view = async (): Promise<Reason | null> => {
        const { place } = now();
        if (writes(place)) {
            const write_up = textAt(saved, place);
            if (write_up === null) return 'missing';
            took({ ...EMPTY, write_up }, version);
            await named({ kind: 'services' }, logged);
            return null;
        }
        const mine = ++turn;
        const answer = await ask('GET', `${SERVICES}/${place.id}`);
        if (mine !== turn) return null;
        const read = 'body' in answer ? wholeOf(answer.body) : null;
        if (read === null) {
            if (!isTyped(now())) tell({ held: 'unread' });
            return reasonOf(answer) ?? 'failed';
        }
        tell({ kept: read.pictures });
        took(read.service, read.version);
        await named({ kind: 'service', thing: place.id }, read.since);
        return null;
    };
    const reread = async (): Promise<Reason | null> => (await list()) ?? (now().place.at === 'list' || now().place.at === 'new' ? null : view());

    const gone = (): End => {
        if (worded()) return bad(WORDS.adrift);
        const { from, draft, adding, titling, fresh, logo } = now();
        if (dropped || !isUnsaved(now())) {
            const own = dropped;
            goTo(LIST);
            return own ? good(removed(from.name)) : bad(WORDS.missing);
        }
        goTo(NEW);
        tell({ draft, adding, titling, fresh, logo: logo || null });
        return bad(WORDS.orphaned);
    };
    const unread = (reason: Reason, text: string): End => {
        if (ending(reason)) return null;
        return reason === 'missing' ? gone() : bad(text, true);
    };
    const done = async (end: End): Promise<End> => {
        const fresh = now().draft.groups.some((name) => !definedOf(now()).some((one) => one.name === name));
        const reason = (await reread()) ?? (fresh ? await world() : null);
        renewed();
        void beside();
        return reason === null ? end : unread(reason, TOLD.stale);
    };
    const met = (): End => ({ said: null, met: now().met + 1 });
    const stands = (leaves: boolean): string => {
        const heading = leaves ? going() : null;
        const { rows, place, kept } = now();
        return JSON.stringify([stored, rows.find(({ id }) => id === place.id)?.logo, kept, heading, heading === null ? null : textAt(saved, { at: 'section', id: heading })]);
    };
    /** Before a change that could take a text along, the list and the service in sight are of one version, or it is not done. */
    const level = async (): Promise<End | 'level'> => {
        if (since === version) return 'level';
        const was = stands(true);
        const reason = await reread();
        if (reason !== null) return unread(reason, WORDS.undone);
        if (now().theirs !== null) return met();
        return since === version && stands(true) === was ? 'level' : bad(TOLD.changed);
    };
    const carry = async (send: () => [method: string, path: string, body?: unknown], leaves = false): Promise<{ answer: Answer; read?: Reason | null }> => {
        const was = stands(leaves);
        const answer = await ask(...send());
        if (reasonOf(answer) !== 'changed') return { answer };
        const read = await reread();
        return read === null && stands(leaves) === was ? { answer: await ask(...send()) } : { answer, read };
    };
    const refused = async (refusal: Refusal, own: string, read?: Reason | null): Promise<End> => {
        const { reason } = refusal;
        const text = ({ full: WORDS.full, malformed: WORDS.malformed, 'too-large': WORDS.large }[reason as string]) ?? undone(refusal);
        if (text !== undefined) return bad(text);
        if (ending(reason)) return null;
        const again = read === undefined ? await reread() : read;
        if (again !== null) return unread(again, reason === 'changed' ? WORDS.undone : TOLD.undecided);
        if (now().theirs !== null) return met();
        if (reason === 'changed') return bad(TOLD.changed);
        return bad(reason === 'unreachable' || refusal.why?.reason === 'unsure' ? own : TOLD.failed);
    };

    /** The pictures once the text that names them is saved, then the logo, each against the version that the last change gave. */
    const send = async (read: boolean): Promise<End | 'sent'> => {
        for (let again = read; unsentOf(now(), stored).length > 0 || now().logo !== null; again = true) {
            const reason = again ? await view() : null;
            if (reason !== null) return unread(reason, WORDS.unpictured);
            if (now().theirs !== null) return met();
            const { place, logo } = now();
            const [next] = unsentOf(now(), stored);
            if (next === undefined && logo === null) break;
            const { answer, read } = await carry(() => (next !== undefined ? ['PUT', `${SERVICES}/${place.id}/picture`, { version: since, picture: next.pieces }] : ['PUT', `${SERVICES}/${place.id}/logo`, { version: since, logo: logo ? logo.png : '' }]));
            if ('refusal' in answer) {
                const { reason } = answer.refusal;
                const end = await refused(answer.refusal, WORDS.unpictured, read);
                if (end === null || reason === 'changed' || now().theirs !== null || now().place !== place) return end;
                if (next === undefined || unsentOf(now(), stored).includes(next)) return bad(WORDS.unpictured);
            } else if (next !== undefined) tell({ kept: [...now().kept, next] });
            else if (now().logo === logo) tell({ logo: null });
        }
        return 'sent';
    };

    /** The form of a change that was not made, with what was typed. */
    const reopened = ({ said }: Partial<Shown>): Partial<Shown> => {
        const sent = form;
        form = null;
        const { asks, many, rows } = now();
        if (sent === null || !said || asks !== null || many !== null || !isFree(sent.typed, rows)) return {};
        return { asks: { ...sent.asks, typed: sent.typed, wrong: traced(said.text) }, ...(!said.again && { said: null }) };
    };
    /** One act at a time. After one that went wrong, the moves that wait are taken back. */
    const alone = async (work: () => Promise<End>): Promise<void> => {
        if (running || now().is !== 'ready') return;
        running = true;
        landed = null;
        const end = await work().catch((): End => bad(TOLD.failed, true));
        running = false;
        const failed = end === null || end.said?.is === 'wrong';
        if (failed) {
            queue = [];
            if (now().is === 'ready') show();
        }
        if (end !== null) tell({ said: null, working: false, ...end, ...(failed && reopened(end)) });
        if (queue.length > 0 && losing === null) await alone(arranging);
    };

    const renamed = (changes: readonly Arrangement[], from: string): string => changes.reduce((heading, one) => (one.does === 'rename' && heading === one.heading ? one.to : heading), from);
    const taken = (changes: readonly Arrangement[]): string[] => {
        const then = changes.reduce(changed, saved);
        const { place } = now();
        const open = place.at === 'section' && isTyped(now()) ? [renamed(changes, place.id)] : [];
        return [...new Set([...lostIn(then), ...open.filter((heading) => textAt(then, { at: 'section', id: heading }) === null)])];
    };
    const arranging = async (): Promise<End> => {
        const changes = queue;
        const then = changes.reduce(changed, saved);
        const change = changes.at(-1);
        const [sections, order] = [orderOf(then.rows), orderIn(then)];
        if (change === undefined || order === orderIn(saved)) {
            queue = [];
            show();
            return {};
        }
        const headings = taken(changes);
        if (!headings.every((heading) => agreed.includes(heading))) {
            const rest = changes.reduce<Arrangement[]>((some, one) => (taken([...some, one]).length === 0 ? [...some, one] : some), []);
            losing = { go: () => alone(arranging), rest };
            return { asks: { act: 'losing', headings } };
        }
        queue = [];
        const made = (): void => { if (form !== null && changes.includes(form.change)) form = null; };
        const next = housed(then);
        if (!hasRoom(next.texts)) return bad(WORDS.wordy);
        const before = now().draft;
        busy();
        const follow = (): void => {
            const { place, held, draft, from, theirs } = now();
            if (place.at === 'section') {
                const to: Place = { at: 'section', id: renamed(changes, place.id) };
                // nobody said yes for what was typed since
                if (textAt(next, to) === null) return worded() && !same(draft, before) ? undefined : goTo(LIST);
                if (to.id === place.id) return;
                tell({ place: to });
                return at(hashOf(to));
            }
            const here = place.at === 'service' && held === 'done' ? then.rows.find(({ id }) => id === place.id) : undefined;
            if (here === undefined) return tell({ draft: { ...draft, heading: draft.heading === '' ? '' : renamed(changes, draft.heading) } });
            const { heading } = here;
            stored = { ...stored, heading };
            tell({ draft: { ...draft, heading: draft.heading === from.heading ? heading : draft.heading === '' ? '' : renamed(changes, draft.heading) }, from: { ...from, heading }, ...(theirs !== null && { theirs: { ...theirs, heading } }) });
        };
        const said = (): End => {
            if (change.does === 'rename') return good(`${change.to} is saved.`);
            if (change.does === 'shift') return good(movedTo(change.heading || NO_SECTION, null, sections.findIndex(({ heading }) => heading === change.heading) + 1, sections.length));
            const own = sectionsOf(then.rows).find(([heading]) => heading === change.heading)?.[1] ?? [];
            const [moved, more] = own.filter(({ id }) => change.ids.includes(id));
            return good(moved === undefined || more !== undefined ? `${change.heading || NO_SECTION} is saved.` : movedTo(moved.name, change.heading, own.indexOf(moved) + 1, own.length));
        };
        const answer = await ask('PUT', SERVICES, { version, ...bodyOf(next) });
        if ('refusal' in answer) {
            const { refusal } = answer;
            show();
            if (!doubtful(refusal)) {
                const end = await refused(refusal, TOLD.unsure);
                return refusal.reason === 'changed' && end?.said?.text === TOLD.changed ? bad(WORDS.unmoved) : end;
            }
            lost = { order, follow };
            const reason = await reread();
            if (order !== orderIn(saved)) return reason === null ? bad(refusal.reason === 'failed' ? TOLD.failed : TOLD.unsure) : unread(reason, TOLD.undecided);
            made();
            renewed();
            return reason === null ? said() : unread(reason, TOLD.stale);
        }
        onto(next);
        made();
        follow();
        return done(said());
    };

    const written = (): End => good(`The text of ${textOf(now().place)} is saved.`);
    const write = async (): Promise<End> => {
        const { place, draft: before } = now();
        if (textAt(saved, place) === null) return gone();
        const write_up = before.write_up.trim() === '' ? '' : before.write_up;
        const sent = { ...EMPTY, write_up };
        if (!isText(write_up, mostOf(place))) return bad(TOLD.check, false, { wrong: { 'write-up': ruleOf('write-up') } });
        if (!hasRoom(withText(saved, place, write_up).texts)) return bad(WORDS.wordy);
        busy({ asks: null, wrong: {} });
        const { answer, read } = await carry(() => ['PUT', SERVICES, { ...(version !== null && { version }), ...bodyOf(withText(saved, place, write_up)) }]);
        if ('refusal' in answer) {
            if (doubtful(answer.refusal)) asked = sent;
            const end = await refused(answer.refusal, TOLD.unsure, read);
            return landed === null ? end : same(landed, sent) ? written() : bad(WORDS.landed);
        }
        onto(withText(saved, place, write_up));
        [stored, asked] = [sent, null];
        tell({ from: sent, theirs: null, over: null, ...(now().draft === before && { draft: sent }) });
        return done(written());
    };

    const replace = async (service: Service, before: Service): Promise<End> => {
        const isNew = now().place.at === 'new';
        const leaves = !isNew && service.heading !== stored.heading;
        if (leaves) {
            const stopped = await level();
            if (stopped !== 'level') return stopped;
            const heading = going();
            if (heading !== null && !agreed.includes(heading)) {
                losing = { go: () => alone(saving), rest: queue };
                return { asks: { act: 'losing', headings: [heading] } };
            }
        }
        const finished = async (read: boolean, how: 'saved' | 'added'): Promise<End> => {
            const stopped = await send(read);
            return stopped === 'sent' ? done(savedEnd(how, service)) : stopped;
        };
        if (!isNew && same(service, stored)) {
            tell({ from: service, ...(now().draft === before && { draft: service, titling: false }) });
            return finished(false, 'saved');
        }
        const { answer, read } = await carry(() => {
            const against = isNew ? version : since;
            return [isNew ? 'POST' : 'PUT', isNew ? SERVICES : `${SERVICES}/${now().place.id}`, { ...(against !== null && { version: against }), service }];
        }, leaves);
        if ('refusal' in answer) {
            if (!isNew && doubtful(answer.refusal)) asked = service;
            const end = await refused(answer.refusal, isNew ? WORDS.unsureNew : TOLD.unsure, read);
            if (landed === null) return end;
            if (!same(landed, service)) return bad(WORDS.landed);
            return unsentOf(now(), stored).length === 0 && now().logo === null ? savedEnd('saved', service) : finished(false, 'saved');
        }
        const id = isNew ? madeOf(answer.body) : now().place.id;
        if (id === null) return (await reread()) === null ? bad(WORDS.unsureNew) : bad(TOLD.undecided, true);
        [stored, asked] = [service, null];
        tell({ place: isNew ? { at: 'service', id } : now().place, from: service, theirs: null, over: null, ...(now().draft === before && { draft: service, titling: false }) });
        if (isNew) at(hashOf(now().place));
        return finished(true, isNew ? 'added' : 'saved');
    };
    const savedEnd = (how: 'saved' | 'added', service: Service): End => good(savedAs(how, service, now()));
    const saving = async (): Promise<End> => {
        const { place, held, theirs } = now();
        if (place.at === 'list' || held !== 'done') return bad(TOLD.failed);
        if (theirs !== null) return met();
        const typed = edited.add();
        if (typed && place.at !== 'new' && !isUnsaved(now())) return good(WORDS.unchanged);
        if (writes(place)) return write();
        const { draft, kept, fresh } = now();
        const service = tidy({ ...draft, address: completed(draft.address), apps: draft.apps.map((app) => ({ ...app, link: completed(app.link) })) });
        const wrong = [...faults(service), ...(typed ? [] : ['new-group']), ...(isUnnamed(now()) ? ['heading'] : [])];
        const marked = (fields: readonly string[]): Partial<Shown> => ({ wrong: Object.fromEntries(fields.map((field) => [field, ruleOf(field)])) });
        if (wrong.length > 0) return bad(TOLD.check, false, marked(wrong));
        const over = namedIn(service).length - MOST_PICTURES;
        if (over > 0) return bad(crowded(over));
        const missing = missingIn(service, (one) => one in fresh || kept.some(({ id }) => id === one));
        if (missing.length > 0) return bad(WORDS.lost, false, marked(missing));
        dropped = false;
        busy({ asks: null, wrong: {} });
        return replace(service, draft);
    };
    const remove = async (): Promise<End> => {
        const { place, from } = now();
        busy({ asks: null });
        const stopped = await level();
        if (stopped !== 'level') return now().theirs === null ? stopped : bad(TOLD.changed);
        const { answer, read } = await carry(() => ['DELETE', `${SERVICES}/${place.id}?version=${since}`], true);
        if ('refusal' in answer) {
            dropped ||= doubtful(answer.refusal);
            const end = await refused(answer.refusal, TOLD.unsure, read);
            // a question is over, so what stopped it is said
            return end !== null && end.said === null ? bad(TOLD.changed) : end;
        }
        const name = rowOf(now())?.name ?? from.name;
        onto(housed({ ...saved, rows: saved.rows.filter((row) => row.id !== place.id) }));
        goTo(LIST);
        tell({ working: true });
        return done(good(removed(name)));
    };

    const look = async (): Promise<void> => {
        const { place } = now();
        if (place.at === 'list' || place.at === 'new') return;
        const reason = await view();
        if (reason === null || now().place !== place || now().is !== 'ready' || ending(reason)) return;
        if (reason === 'missing') tell(gone() ?? {});
        else if (reason === 'step-up') warn(TOLD.unproven);
    };
    const waited = async (drawing: Promise<boolean>): Promise<void> => {
        drawings.add(drawing);
        await drawing;
        drawings.delete(drawing);
    };
    /** Whether the file is a picture, or another choice has come since. */
    const chosen = async <T>(of: number | string, drawing: Promise<T | null>, take: (made: T) => void): Promise<boolean> => {
        const mine = (choices.get(of) ?? 0) + 1;
        choices.set(of, mine);
        const here = visit;
        const made = await drawing.catch(() => null);
        if (visit !== here || choices.get(of) !== mine) return true;
        if (made === null) warn(WORDS.file);
        else take(made);
        return made !== null;
    };
    const retract = (of: number | string): void => void choices.set(of, (choices.get(of) ?? 0) + 1);
    const withPicture = ({ logo: _, ...app }: App, id: string | null): App => (id === null ? app : { ...app, logo: id });
    const withBanner = ({ banner: _, ...service }: Service, id: string | null): Service => (id === null ? service : { ...service, banner: id });
    const pictured = (card: number | null, made: Made | null): void => {
        const { draft, fresh } = now();
        const n = card === null ? -1 : now().cards.indexOf(card);
        if (card !== null && n < 0) return;
        if (made !== null) tell({ fresh: { ...fresh, [made.id]: made } });
        const id = made?.id ?? null;
        edited.type(card === null ? withBanner(draft, id) : { ...draft, apps: draft.apps.map((app, i) => (i === n ? withPicture(app, id) : app)) });
    };

    const many = regrouping({
        now,
        tell,
        ending,
        find: async (id, again) => {
            const answer = await ask('GET', `${SERVICES}/${id}`);
            const reason = reasonOf(answer);
            if (reason === 'missing') return { is: 'left', says: WORDS.gone };
            const read = 'body' in answer ? wholeOf(answer.body) : null;
            if (read === null) return unfound(reason ?? 'failed', again, ending);
            return { groups: read.service.groups, send: (groups) => ask('PUT', `${SERVICES}/${id}`, { version: read.version, service: { ...read.service, groups } }), bare: WORDS.nobodyNow };
        },
    });
    const undoing = (does: () => void): void => {
        if (now().working) return;
        retract('logo');
        does();
        tell({ titling: false, logo: null });
    };

    return {
        prove,
        no,
        load: async () => {
            if (now().is === 'ready') {
                return alone(async () => {
                    busy({ said: { text: TOLD.loading, is: 'working', again: false } });
                    const reason = (await reread()) ?? (await world());
                    if (reason !== null) return unread(reason, reason === 'step-up' ? TOLD.unproven : TOLD.unread);
                    void beside();
                    if (landed === null) return now().theirs === null ? {} : met();
                    if (isTyped(now()) && unsentOf(now(), now().draft).length === 0) return bad(WORDS.landed);
                    return isUnsaved(now()) ? bad(WORDS.unpictured) : writes(now().place) ? written() : savedEnd('saved', landed);
                });
            }
            [queue, losing, form, lost, running] = [[], null, null, null, false];
            if (await load(everything)) await Promise.all([look(), beside()]);
        },
        open: (address) => {
            const to = placeOf(address);
            const { place, is } = now();
            if (to === null || (to.at === place.at && to.id === place.id)) return;
            if (is !== 'ready') return tell({ place: to });
            if (running) return at(hashOf(place), true);
            if (isUnsaved(now())) {
                leaving = to;
                at(hashOf(place), true);
                return tell({ asks: { act: 'leave' } });
            }
            move(to);
            tell({ said: null });
            void look();
        },
        type: (more) => edited.type({ ...now().draft, ...more }),
        section: (heading) => {
            tell({ titling: heading === null });
            edited.type({ ...now().draft, heading: heading ?? '' });
        },
        naming: edited.naming,
        add: () => void edited.add(),
        undo: () => undoing(edited.undo),
        keep: edited.keep,
        discard: () => undoing(edited.discard),
        save: async () => {
            if (!(await Promise.all(drawings)).every(Boolean)) return;
            for (const settle of [...settling]) if (!(await settle())) return;
            await alone(saving);
        },
        ask: (act, of = '') => {
            if (act === 'remove' && (running || rowOf(now()) === undefined)) return;
            tell({ said: null, asks: act === 'remove' ? { act } : act === 'rename' ? { act, heading: of } : { act, ids: of === '' ? [] : [of] } });
        },
        close: () => {
            if (now().many !== null) return running ? undefined : many.close();
            if (losing !== null) {
                queue = losing.rest;
                losing = null;
                if (form !== null && !queue.includes(form.change)) form = null;
                show();
            }
            tell({ asks: null });
            if (queue.length > 0) void alone(arranging);
        },
        act: async () => {
            const { asks } = now();
            if (running || asks === null) return;
            if (asks.act === 'leave') {
                goTo(leaving);
                tell({ said: null });
                return look();
            }
            if (asks.act === 'remove') return alone(remove);
            if (asks.act !== 'losing' || losing === null) return;
            const { go } = losing;
            [agreed, losing] = [asks.headings, null];
            tell({ asks: null });
            await go();
            agreed = [];
        },
        hide: () =>
            alone(async () => {
                const { place } = now();
                const name = titleOf(now());
                busy();
                const { answer, read } = await carry(() => ['POST', `${SERVICES}/${place.id}/nobody`, {}]);
                if ('refusal' in answer) {
                    const end = await refused(answer.refusal, TOLD.unsure, read);
                    void beside();
                    return end;
                }
                tell({ unseen: now().unseen?.filter((id) => id !== place.id) ?? null });
                return good(hidden(name));
            }),
        arrange: async (change) => {
            if (losing !== null || now().is !== 'ready') return;
            const { rows, texts, asks } = now();
            const home = { rows, texts };
            tell({ asks: null });
            if (orderIn(changed(home, change)) === orderIn(home)) return;
            if (asks?.act === 'rename' && change.does === 'rename') form = { change, asks, typed: change.to };
            if (asks?.act === 'make' && change.does === 'put') form = { change, asks: { ...asks, ids: change.ids }, typed: change.heading };
            queue = [...queue, change];
            show();
            await alone(arranging);
        },
        app: (n, more) => edited.type({ ...now().draft, apps: now().draft.apps.map((app, i) => (i === n ? { ...app, ...more } : app)) }),
        addApp: () => {
            const { draft } = now();
            if (draft.apps.length >= MOST_APPS) return;
            tell({ cards: [...now().cards, ++cards], draft: { ...draft, apps: [...draft.apps, { name: '', devices: [], link: '', recommended: false }] } });
        },
        moveApp: (n, to) => {
            const { draft, cards: all } = now();
            const [app, card] = [draft.apps[n], all[n]];
            if (app === undefined || card === undefined || to < 0 || to >= draft.apps.length) return;
            tell({ cards: all.toSpliced(n, 1).toSpliced(to, 0, card), draft: { ...draft, apps: draft.apps.toSpliced(n, 1).toSpliced(to, 0, app) }, wrong: {}, said: { text: movedTo(app.name.trim() || 'New app', null, to + 1, all.length), is: 'done', again: false } });
        },
        removeApp: (n) => tell({ cards: now().cards.toSpliced(n, 1), draft: { ...now().draft, apps: now().draft.apps.toSpliced(n, 1) }, wrong: {} }),
        logo: async (drawing) => {
            if ((now().place.at !== 'service' && now().place.at !== 'new') || now().held !== 'done') return;
            if (drawing !== null && drawing !== '') return waited(chosen('logo', drawing, (logo) => tell({ logo })));
            retract('logo');
            tell({ logo: now().place.at === 'new' ? null : drawing });
        },
        image: async (card, drawing) => {
            const of = card ?? 'banner';
            if (drawing !== null) return waited(chosen(of, drawing, (made) => pictured(card, made)));
            retract(of);
            pictured(card, null);
        },
        picture: async (drawing) => {
            const here = visit;
            const made = await drawing;
            if (visit !== here) return undefined;
            if (made !== null) tell({ fresh: { ...now().fresh, [made.id]: made } });
            return made;
        },
        settles: (settle) => {
            settling.add(settle);
            return () => void settling.delete(settle);
        },
        choose: many.choose,
        gather: () => many.gather(now().rows.filter(({ id }) => now().chosen.includes(id))),
        change: many.change,
        start: () =>
            alone(async () => {
                await many.start();
                if (now().many?.is !== 'over') return {};
                const reason = (await reread()) ?? (await world());
                renewed();
                void beside();
                return reason === null ? {} : unread(reason, TOLD.stale);
            }),
        stop: many.stop,
    };
};
