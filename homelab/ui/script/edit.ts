import { unclear } from './api.ts';
import type { Answer, Refusal } from './api.ts';
import { confirming, reasonOf } from './confirm.ts';
import type { Confirmation } from './confirm.ts';
import { bodyOf, CALM, changed, EMPTY, faults, hashOf, hasRoom, headingsOf, housed, isText, KEPT, LIST, listOf, lostIn, madeOf, missingIn, MOST_PICTURES, mostOf, namedIn, NEW, orderOf, partOf, same, textAt, tidy, wholeOf, withText } from './form.ts';
import type { Arrangement, Fields, Home, Place, Service, Shown, State } from './form.ts';
import type { Drawn } from './logo.ts';
import { groupsIn, meOf, pageOf } from './people.ts';
import type { Me } from './people.ts';
import type { Made } from './picture.ts';
import { pictureAt, sectionsOf, UNWRITTEN } from './tiles.ts';
import type { Picture } from './tiles.ts';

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
    open: (to: Place) => Promise<void>;
    leave: () => Promise<void>;
    /** The other changes that wait with it are done. */
    keep: () => Promise<void>;
    type: (draft: Service, loose?: boolean) => void;
    take: () => void;
    save: () => Promise<void>;
    anyway: () => Promise<void>;
    arrange: (change: Arrangement) => Promise<void>;
    people: () => Promise<void>;
    remove: () => Promise<void>;
    /** Only the last choice counts, however long an earlier one takes. False when the file is no picture. */
    choose: (drawing: Promise<Drawn | null> | '' | null) => Promise<boolean>;
    /** Null when the file is no picture, and nothing when the service was left meanwhile. */
    picture: (drawing: Promise<Made | null>) => Promise<Made | null | undefined>;
    again: () => Promise<void>;
};

type Reason = Refusal['reason'];
type End = [State, Fields?];

const SERVICES = '/api/v1/admin/services';
const USERS = '/api/v1/admin/users';
const NOTHING: Home = { rows: [], texts: UNWRITTEN };
const orderIn = ({ rows }: Home): string => JSON.stringify(orderOf(rows));

/**
 * A change that was overtaken by changes of other services alone goes on by itself, once.
 * The text of a section goes with its last service, so what would take one along asks first.
 */
export const editing = ({ request, asserted, show, draw, go, at }: Ports): Presses => {
    let me: Me | null = null;
    let within: string[] = [];
    let listed = false;
    let saved = NOTHING;
    let queue: Arrangement[] = [];
    let home = NOTHING;
    let losing: { headings: string[]; go: () => Promise<void>; rest: Arrangement[] } | null = null;
    let agreed: readonly string[] = [];
    let lost: { order: string; follow: () => void } | null = null;
    let version: number | null = null;
    let since: number | null = null;
    let place = LIST;
    let held: Shown['held'] = 'done';
    let base = EMPTY;
    let draft = EMPTY;
    let loose = false;
    let logo: Drawn | '' | null = null;
    let choice = 0;
    let kept: readonly Picture[] = [];
    let fresh = new Map<string, Made>();
    let theirs: Service | null = null;
    // the service as it was sent without a clear answer, and then as a reading shows that it was saved
    let asked: Service | null = null;
    let landed: Service | null = null;
    let dropped = false;
    let sure = false;
    let leaving: Place | null = null;
    let working = false;
    let state: State = 'loading';
    let marked: readonly string[] = [];
    let members: Shown['members'] = {};
    let counted = false;
    let counting = false;
    let turn = 0;

    const unsent = (of: Service): Made[] => namedIn(of).flatMap((id) => (kept.some((one) => one.id === id) ? [] : (fresh.get(id) ?? [])));
    const typed = (): boolean => place.at !== 'list' && held === 'done' && (loose || !same(draft, base) || unsent(draft).length > 0);
    const unsaved = (): boolean => typed() || logo !== null;
    const writes = (): boolean => place.at === 'page' || place.at === 'section';
    const worded = (): boolean => writes() && typed() && draft.write_up.trim() !== '';
    const going = (): string | null => {
        const [heading, own] = sectionsOf(saved.rows).find(([, own]) => own.some(({ id }) => place.at === 'service' && id === place.id)) ?? ['', []];
        return own.length === 1 && textAt(saved, { at: 'section', id: heading }) !== '' ? heading : null;
    };
    const shown = (fields: Fields = {}): Shown => ({ me, listed, ...home, sections: headingsOf(saved.rows), place, held, draft, typed: typed(), loose, logo, pictures: Object.fromEntries([...kept.map((one) => [one.id, { ...one, at: pictureAt(place.id, one) }] as const), ...fresh]), theirs: typed() ? theirs : null, sure, leaving: leaving !== null, losing: losing?.headings ?? [], last: going(), proving: waits(), members, counted, fields });
    const tell = (to: State, fields?: Fields): void => {
        state = to;
        marked = fields?.['at']?.split(' ') ?? [];
        show(to, shown(fields));
    };

    const onto = (read: Home): void => {
        saved = read;
        home = queue.reduce(changed, saved);
    };
    const move = (to: Place): void => {
        place = to;
        [held, base, draft, loose, theirs, since, sure, leaving] = [to.at === 'list' || to.at === 'new' ? 'done' : 'reading', EMPTY, EMPTY, false, null, null, false, null];
        [asked, dropped, logo, kept, fresh] = [null, false, null, [], new Map()];
        turn++;
        choice++;
    };
    const goTo = (to: Place): void => {
        move(to);
        at(hashOf(to));
    };
    const out = (to: 'signed-out' | 'forbidden'): End => {
        me = to === 'forbidden' && me !== null ? { ...me, admin: false } : null;
        [listed, queue, version, lost, losing] = [false, [], null, null, null];
        onto(NOTHING);
        [members, counted, counting] = [{}, false, false];
        move(place);
        return [to];
    };
    // what is typed outlives the session
    const ended = (): End => (unsaved() ? ['over'] : out('signed-out'));

    const { ask, prove, no, waits } = confirming({
        request,
        asserted,
        me: () => me,
        tell,
        on: () => tell(working ? (listed ? 'working' : 'loading') : 'reading'),
        over: () => tell(...ended()),
    });

    const list = async (): Promise<Reason | null> => {
        const answer = await ask('GET', SERVICES);
        const read = 'body' in answer ? listOf(answer.body) : null;
        if (read === null) return reasonOf(answer) ?? 'failed';
        version = read.version;
        onto(read);
        const sent = lost;
        lost = null;
        if (sent?.order === orderIn(saved)) sent.follow();
        return null;
    };
    const took = (service: Service, at: number | null): void => {
        const own = asked !== null && same(service, asked);
        if (own) [landed, asked] = [service, null];
        dropped = false;
        if (!typed()) draft = service;
        else if (own || same(service, draft)) theirs = null;
        else if (!same(service, base)) theirs = service;
        [base, since, held] = [service, at, 'done'];
    };
    const view = async (): Promise<Reason | null> => {
        if (writes()) {
            const write_up = textAt(saved, place);
            if (write_up === null) return 'missing';
            took({ ...EMPTY, write_up }, version);
            return null;
        }
        const mine = ++turn;
        const answer = await ask('GET', `${SERVICES}/${place.id}`);
        if (mine !== turn) return null;
        const read = 'body' in answer ? wholeOf(answer.body) : null;
        if (read === null) {
            if (!typed()) held = 'unread';
            return reasonOf(answer) ?? 'failed';
        }
        kept = read.pictures;
        took(read.service, read.version);
        return null;
    };
    const reread = async (): Promise<Reason | null> => (await list()) ?? (place.at === 'list' || place.at === 'new' ? null : await view());

    const gone = (): End => {
        if (worded()) return ['adrift'];
        const { name } = base;
        const [own, mine, more, drawn, mark] = [dropped, (typed() || logo) && !dropped ? draft : null, loose, fresh, logo || null];
        goTo(mine === null ? LIST : NEW);
        if (mine === null) return own ? ['removed', { name }] : ['gone'];
        [draft, loose, fresh, logo] = [mine, more, drawn, mark];
        return ['orphaned'];
    };
    const unread = (reason: Reason, own: State): End => {
        if (reason === 'anonymous') return ended();
        if (reason === 'forbidden') return out('forbidden');
        return reason === 'missing' ? gone() : [own];
    };
    const done = async (...end: End): Promise<End> => {
        const reason = await reread();
        return reason === null ? end : unread(reason, 'stale');
    };
    const stands = (leaves: boolean): string => {
        const heading = leaves ? going() : null;
        return JSON.stringify([base, home.rows.find(({ id }) => id === place.id)?.logo, kept, heading, heading === null ? null : textAt(saved, { at: 'section', id: heading })]);
    };
    // Before a change that could take a text along, the list and the service in sight are of one version, or it is not done.
    const level = async (): Promise<End | null> => {
        if (since === version) return null;
        const was = stands(true);
        const reason = await reread();
        if (reason !== null) return unread(reason, 'changed-unread');
        return since === version && stands(true) === was ? null : ['changed'];
    };
    const carry = async (request: () => [method: string, path: string, body?: unknown], leaves = false): Promise<{ answer: Answer; read?: Reason | null }> => {
        const was = stands(leaves);
        const answer = await ask(...request());
        if (reasonOf(answer) !== 'changed') return { answer };
        const read = await reread();
        return read === null && stands(leaves) === was ? { answer: await ask(...request()) } : { answer, read };
    };
    const refusal = async ({ reason, seconds }: Refusal, own: State, read?: Reason | null): Promise<End> => {
        const kept = KEPT[reason];
        if (kept !== undefined) return [kept, { seconds }];
        if (reason === 'anonymous' || reason === 'forbidden') return unread(reason, 'failed');
        const again = read === undefined ? await reread() : read;
        if (again !== null) return unread(again, reason === 'changed' ? 'changed-unread' : 'unreachable');
        if (reason === 'changed') return ['changed'];
        return [reason === 'unreachable' ? own : 'failed'];
    };

    // the pictures once the write-up that names them is saved, then the logo, each against the version that the last change gave
    const send = async (read: boolean): Promise<End | null> => {
        for (let again = read; unsent(base).length > 0 || logo !== null; again = true) {
            const reason = again ? await view() : null;
            if (reason !== null) return unread(reason, 'unpictured');
            if (theirs !== null) return ['changed'];
            const [[next], mark] = [unsent(base), logo];
            if (next === undefined && mark === null) break;
            const { answer, read } = await carry(() => (next !== undefined ? ['PUT', `${SERVICES}/${place.id}/picture`, { version: since, picture: next.pieces }] : ['PUT', `${SERVICES}/${place.id}/logo`, { version: since, logo: mark ? mark.png : '' }]));
            if ('refusal' in answer) {
                const end = await refusal(answer.refusal, 'unpictured', read);
                if (['over', 'signed-out', 'forbidden', 'changed', 'changed-unread', 'gone', 'orphaned'].includes(end[0])) return end;
                if (next === undefined || unsent(base).includes(next)) return ['unpictured'];
            } else if (next !== undefined) kept = [...kept, next];
            else if (logo === mark) logo = null;
        }
        return null;
    };

    const alone = async (work: () => Promise<End>): Promise<void> => {
        if (working) return;
        working = true;
        landed = null;
        const end = await work().catch((): End => ['failed']);
        working = false;
        if (end[0] !== 'ready' && end[0] !== 'losing' && !CALM.includes(end[0])) {
            queue = [];
            onto(saved);
        }
        tell(...end);
        if (queue.length > 0 && losing === null) await alone(arranging);
    };
    const renamed = (changes: readonly Arrangement[], from: string): string => changes.reduce((heading, one) => (one.does === 'rename' && heading === one.heading ? one.to : heading), from);
    const taken = (changes: readonly Arrangement[]): string[] => {
        const now = changes.reduce(changed, saved);
        const open = place.at === 'section' && typed() ? [renamed(changes, place.id)] : [];
        return [...new Set([...lostIn(now), ...open.filter((heading) => textAt(now, { at: 'section', id: heading }) === null)])];
    };
    const arranging = async (): Promise<End> => {
        const [changes, now] = [queue, home];
        const change = changes.at(-1);
        const [sections, order] = [orderOf(now.rows), orderIn(now)];
        if (change === undefined || order === orderIn(saved)) {
            queue = [];
            onto(saved);
            return ['ready'];
        }
        const headings = taken(changes);
        if (!headings.every((heading) => agreed.includes(heading))) {
            const rest = changes.reduce<Arrangement[]>((some, one) => (taken([...some, one]).length === 0 ? [...some, one] : some), []);
            losing = { headings, go: () => alone(arranging), rest };
            return ['losing'];
        }
        queue = [];
        const next = housed(now);
        if (!hasRoom(next.texts)) return ['wordy'];
        const before = draft;
        tell('working');
        const follow = (): void => {
            if (place.at === 'section') {
                const to: Place = { at: 'section', id: renamed(changes, place.id) };
                // nobody said yes for what was typed since
                if (textAt(next, to) === null) return worded() && !same(draft, before) ? undefined : goTo(LIST);
                if (to.id === place.id) return;
                place = to;
                at(hashOf(to));
                return draw(shown());
            }
            const here = place.at === 'service' && held === 'done' ? now.rows.find(({ id }) => id === place.id) : undefined;
            draft = { ...draft, heading: here !== undefined && draft.heading === base.heading ? here.heading : draft.heading === '' ? '' : renamed(changes, draft.heading) };
            if (here !== undefined) base = { ...base, heading: here.heading };
            if (here !== undefined && theirs !== null) theirs = { ...theirs, heading: here.heading };
            draw(shown());
        };
        const said = (): End => {
            if (change.does === 'rename') return ['saved', { name: change.to }];
            if (change.does === 'shift') return ['moved', { of: 'section', name: change.heading, place: String(sections.findIndex(({ heading }) => heading === change.heading) + 1), count: String(sections.length) }];
            const own = sectionsOf(now.rows).find(([heading]) => heading === change.heading)?.[1] ?? [];
            const [moved, more] = own.filter(({ id }) => change.ids.includes(id));
            if (moved === undefined || more !== undefined) return ['saved', { name: change.heading }];
            return ['moved', { of: 'service', name: moved.name, section: change.heading, place: String(own.indexOf(moved) + 1), count: String(own.length) }];
        };
        const answer = await ask('PUT', SERVICES, { version, ...bodyOf(next) });
        if ('refusal' in answer) {
            onto(saved);
            if (unclear(answer.refusal)) lost = { order, follow };
            const end = await refusal(answer.refusal, 'unsure');
            if (end[0] === 'changed') return ['unmoved'];
            if (!unclear(answer.refusal) || order !== orderIn(saved)) return end;
            return end[0] === 'unsure' || end[0] === 'failed' ? said() : end[0] === 'unreachable' ? ['stale'] : end;
        }
        onto({ ...next, rows: [...next.rows] });
        follow();
        return done(...said());
    };
    const written = (): End => ['written', { of: place.at === 'page' ? 'page' : place.id === '' ? 'none' : 'section', heading: place.id }];
    const write = async (): Promise<End> => {
        if (textAt(saved, place) === null) return gone();
        const before = draft;
        const write_up = before.write_up.trim() === '' ? '' : before.write_up;
        const sent = { ...EMPTY, write_up };
        if (!isText(write_up, mostOf(place))) return ['check', { at: 'write-up' }];
        if (!hasRoom(withText(saved, place, write_up).texts)) return ['wordy'];
        [sure, leaving] = [false, null];
        tell('working');
        const { answer, read } = await carry(() => ['PUT', SERVICES, { ...(version !== null && { version }), ...bodyOf(withText(saved, place, write_up)) }]);
        if ('refusal' in answer) {
            if (unclear(answer.refusal)) asked = sent;
            const end = await refusal(answer.refusal, 'unsure', read);
            return landed === null ? end : same(landed, sent) ? written() : ['landed'];
        }
        onto(withText(saved, place, write_up));
        [base, draft, theirs, asked] = [sent, draft === before ? sent : draft, null, null];
        return done(...written());
    };
    const quiet = (state: State): void => (working || waits() ? draw(shown()) : tell(state));
    const look = async (): Promise<void> => {
        if (place.at === 'list' || place.at === 'new') return quiet('ready');
        quiet('reading');
        const to = place;
        const reason = await view();
        if (!listed) return;
        const end: End = reason === null || place !== to ? ['ready'] : unread(reason, reason === 'step-up' ? 'unproven' : 'unread');
        if ((end[0] === 'ready' || end[0] === 'unread') && (state !== 'reading' || held === 'reading')) draw(shown());
        else tell(...end);
    };

    const said = (to: 'saved' | 'added', { name, groups }: Service): End => [to, { name, ...(groups.length > 0 && !groups.some((one) => within.includes(one)) && { sees: 'no' }) }];

    const save = (): Promise<void> =>
        alone(async () => {
            if (place.at === 'list' || held !== 'done') return ['failed'];
            const isNew = place.at === 'new';
            if (!isNew && !unsaved()) return ['unchanged'];
            if (writes()) return write();
            const [before, service] = [draft, tidy(draft)];
            const wrong = faults(service);
            if (wrong.length > 0) return ['check', { at: wrong.join(' ') }];
            const over = namedIn(service).length - MOST_PICTURES;
            if (over > 0) return ['crowded', { more: String(over) }];
            const missing = missingIn(service, (one) => fresh.has(one) || kept.some(({ id }) => id === one));
            if (missing.length > 0) return ['lost-picture', { at: missing.join(' ') }];
            [sure, leaving, dropped] = [false, null, false];
            tell('working');
            const leaves = !isNew && service.heading !== base.heading;
            if (leaves) {
                const stopped = await level();
                if (stopped !== null) return stopped;
                const heading = going();
                if (heading !== null && !agreed.includes(heading)) {
                    losing = { headings: [heading], go: save, rest: queue };
                    return ['losing'];
                }
            }
            if (!isNew && !loose && same(service, base)) return (await send(false)) ?? done(...said('saved', service));
            const { answer, read } = await carry(() => {
                const against = isNew ? version : since;
                return [isNew ? 'POST' : 'PUT', isNew ? SERVICES : `${SERVICES}/${place.id}`, { ...(against !== null && { version: against }), service }];
            }, leaves);
            if ('refusal' in answer) {
                if (!isNew && unclear(answer.refusal)) asked = service;
                const end = await refusal(answer.refusal, isNew ? 'unsure-new' : 'unsure', read);
                if (landed === null) return end;
                if (!same(landed, service)) return ['landed'];
                const { name } = landed;
                if (unsent(base).length === 0 && logo === null) return said('saved', landed);
                return (await send(false)) ?? done(...said('saved', { ...service, name }));
            }
            const id = isNew ? madeOf(answer.body) : place.id;
            if (id === null) return (await reread()) === null ? ['unsure-new'] : ['unreachable'];
            const [now, more, drawn, mark, last] = [draft === before ? service : draft, loose, fresh, logo, choice];
            if (isNew) goTo({ at: 'service', id });
            [base, draft, loose, held, theirs, asked, fresh, logo, choice] = [service, now, more, 'done', null, null, drawn, mark, last];
            const stopped = await send(true);
            if (stopped !== null) return stopped;
            return done(...said(isNew ? 'added' : 'saved', service));
        });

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
                within = 'body' in own ? groupsIn(own.body) : [];
                if (me === null) return ['unread'];
                if (!me.admin) return out('forbidden');
                tell('loading');
                const reason = await list();
                if (reason !== null) return unread(reason, reason === 'step-up' ? 'unproven' : 'unread');
                listed = true;
                return ['ready'];
            }).then(() => (listed ? look() : undefined)),
        open: async (to) => {
            if (to.at === place.at && to.id === place.id) return;
            if (listed && working) return at(hashOf(place));
            if (unsaved()) {
                leaving = to;
                at(hashOf(place));
                return tell('leave');
            }
            move(to);
            if (listed) await look();
        },
        leave: async () => {
            if (leaving === null || working) return;
            goTo(leaving);
            await look();
        },
        keep: async () => {
            if (working) return;
            if (losing !== null) {
                queue = losing.rest;
                onto(saved);
            }
            [sure, leaving, losing] = [false, null, null];
            if (queue.length > 0) await alone(arranging);
            else tell('ready');
        },
        anyway: async () => {
            if (working || losing === null) return;
            const { headings, go } = losing;
            [agreed, losing] = [headings, null];
            await go();
            agreed = [];
        },
        type: (now, more = false) => {
            const left = marked.filter((field) => JSON.stringify(partOf(now, field)) === JSON.stringify(partOf(draft, field)));
            const less = left.length < marked.length;
            [draft, loose] = [now, more];
            if (less) tell('ready', { at: left.join(' ') });
            else draw(shown());
        },
        take: () => {
            if (working || theirs === null) return;
            [draft, loose, theirs] = [theirs, false, null];
            tell('ready');
        },
        save,
        arrange: async (change) => {
            if (losing !== null) return;
            const now = changed(home, change);
            if (orderIn(now) === orderIn(home)) return working ? undefined : tell('ready');
            queue.push(change);
            home = now;
            if (working) draw(shown());
            else await alone(arranging);
        },
        people: async () => {
            if (counting || !listed) return;
            counting = true;
            const of = me;
            const answer = await request('GET', USERS, undefined, of?.id ?? '');
            if (!listed || me !== of) return;
            const page = 'body' in answer ? pageOf(answer.body) : null;
            if (page === null || page.users.some(({ read }) => read === 'unread')) {
                counting = false;
                return;
            }
            const found = new Map<string, number>();
            for (const group of page.users.flatMap(({ person }) => person?.groups ?? [])) found.set(group, (found.get(group) ?? 0) + 1);
            [members, counted] = [Object.fromEntries(found), page.next === null];
            draw(shown());
        },
        remove: () =>
            alone(async () => {
                if (place.at !== 'service' || held !== 'done' || since === null) return ['failed'];
                if (!sure) {
                    sure = true;
                    return ['sure'];
                }
                sure = false;
                tell('working');
                const stopped = await level();
                if (stopped !== null) return stopped;
                const { id } = place;
                const { answer, read } = await carry(() => ['DELETE', `${SERVICES}/${id}?version=${since}`], true);
                if ('refusal' in answer) {
                    dropped ||= unclear(answer.refusal);
                    return refusal(answer.refusal, 'unsure', read);
                }
                const name = home.rows.find((row) => row.id === id)?.name ?? base.name;
                onto(housed({ ...saved, rows: saved.rows.filter((row) => row.id !== id) }));
                goTo(LIST);
                return done('removed', { name });
            }),
        choose: async (drawing) => {
            if ((place.at !== 'service' && place.at !== 'new') || held !== 'done') return true;
            const mine = ++choice;
            const to = await drawing;
            if (mine !== choice) return true;
            if (drawing !== null && to === null) return false;
            logo = place.at === 'new' ? to || null : to;
            quiet('ready');
            return true;
        },
        picture: async (drawing) => {
            const to = fresh;
            const made = await drawing;
            if (fresh !== to) return undefined;
            if (made !== null) fresh.set(made.id, made);
            return made;
        },
        again: () =>
            alone(async () => {
                const had = theirs;
                tell('reading');
                const reason = await reread();
                if (reason !== null) return unread(reason, reason === 'step-up' ? 'unproven' : 'unread');
                if (landed !== null) return loose || !same(draft, base) ? ['landed'] : unsaved() ? ['unpictured'] : writes() ? written() : said('saved', landed);
                return [theirs !== null && theirs !== had ? 'changed' : 'ready'];
            }),
        prove,
        no,
    };
};
