import { member, refused } from './answer.ts';
import type { Answer } from './api.ts';
import { count, flag, id, list, text } from './own.ts';

export type Tile = { id: string; name: string; address: string; description: string; heading: string; guide: boolean; logo?: string };
export const DEVICES = ['iphone', 'android', 'mac', 'windows', 'linux'] as const;
export type Device = (typeof DEVICES)[number];
export type App = { name: string; devices: Device[]; link: string; recommended: boolean; logo?: string };
export type Picture = { id: string; width: number; height: number };
export type Guide = Tile & { write_up: string; apps: App[]; pictures: Picture[]; banner?: string };
export type Texts = { write_up: string; sections: { heading: string; write_up: string }[] };
const PLAIN = ['backup-overdue', 'rotate-kek', 'rotate-pepper', 'one-passkey'] as const;
export type Reminder = { kind: 'message'; id: string; text: string; sent: number } | { kind: (typeof PLAIN)[number] } | { kind: 'unseen-services'; services: { id: string; name: string }[] };
export type Me = { id: string; name: string; admin: boolean };

/** Somebody whose home page an administrator can look at, or a group as if somebody were in it alone. */
export type Eyes = { kind: 'group' | 'person'; id: string; name: string; username: string; groups: string[] };
/** `whole` says that everybody could be read, and `prover` is there while a fresh sign-in is asked for. */
export type As = { all: readonly Eyes[]; whole: boolean; one: (Eyes & { tiles: Tile[]; texts: Texts }) | null; prover: { passkey: boolean; pair: boolean } | null };

/** From `as` on they are of the home page as somebody else sees it. */
export type State = 'list' | 'empty' | 'guide' | 'loading' | 'reading' | 'signed-out' | 'missing' | 'busy' | 'limited' | 'unreachable' | 'failed' | 'as' | 'seen' | 'nobody' | 'prove' | 'waiting' | 'checking' | 'check' | 'cancelled' | 'rejected' | 'unmatched';
/** `kept` says that the list stays in sight, though the state is a refusal: that of a dismissal. */
export type Shown = { me: Me | null; tiles: Tile[]; texts: Texts; reminders: Reminder[]; guide: Guide | null; kept: boolean; as: As | null; fields: Readonly<Record<string, string>> };

/** No text for the list, the id of a service for its guide, or null for neither. */
export const placeOf = (address: string): string | null => {
    const { hash } = new URL(address);
    return hash === '' ? '' : (/^#([A-Za-z0-9_-]{22})$/.exec(hash)?.[1] ?? null);
};

/** An iPad says it is a Mac, and Android asked for a desktop site says it is Linux, but those two are touched. */
export const deviceOf = (agent: string, touches: number): Device | null => {
    if (/iPhone|iPad|iPod/.test(agent) || (/Macintosh/.test(agent) && touches > 1)) return 'iphone';
    if (/Android/.test(agent)) return 'android';
    if (/Macintosh/.test(agent)) return 'mac';
    if (/Windows NT/.test(agent)) return 'windows';
    if (/Linux/.test(agent)) return touches > 1 ? 'android' : 'linux';
    return null;
};

export const sectionsOf = <T extends Tile>(tiles: readonly T[]): [heading: string, tiles: T[]][] => [...Map.groupBy(tiles, ({ heading }) => heading)];

/** An address that goes into a link, so it is one of `https`. */
export const address = (json: unknown, name: string): string => {
    const value = text(json, name);
    if (!value.startsWith('https://')) throw new TypeError(name);
    return value;
};
const deviceIn = (value: unknown): Device => {
    const found = DEVICES.find((device) => device === value);
    if (found === undefined) throw new TypeError('devices');
    return found;
};
// it goes into an address
const markIn = (json: unknown, name: string): string => {
    const value = text(json, name);
    if (!/^[A-Za-z0-9_-]{22}$/.test(value)) throw new TypeError(name);
    return value;
};
const logoIn = (json: unknown): { logo?: string } => (member(json, 'logo') === undefined ? {} : { logo: markIn(json, 'logo') });
export const logoAt = ({ id, logo }: Pick<Tile, 'id' | 'logo'>): string => (logo === undefined ? '' : `/api/v1/services/${id}/logo?v=${logo}`);
export const pictureAt = (of: string, { id }: Picture): string => `/api/v1/services/${of}/picture?v=${id}`;
export const logoOf = ({ logo }: App, of: Guide): string => {
    const own = of.pictures.find(({ id }) => id === logo);
    return own === undefined ? logoAt(of) : pictureAt(of.id, own);
};
export const picturesOf = (json: unknown): Picture[] => (member(json, 'pictures') === undefined ? [] : list(json, 'pictures', (one) => ({ id: markIn(one, 'id'), width: count(one, 'width'), height: count(one, 'height') })));
export const tileOf = (json: unknown): Tile => ({ id: id(json), name: text(json, 'name'), address: address(json, 'address'), description: text(json, 'description'), heading: text(json, 'heading'), guide: flag(json, 'guide'), ...logoIn(json) });
export const appOf = (json: unknown): App => ({ name: text(json, 'name'), devices: list(json, 'devices', deviceIn), link: address(json, 'link'), recommended: flag(json, 'recommended'), ...logoIn(json) });
export const bannerIn = (json: unknown): { banner?: string } => (member(json, 'banner') === undefined ? {} : { banner: markIn(json, 'banner') });
const guideOf = (json: unknown): Guide => ({ ...tileOf(json), write_up: text(json, 'write_up'), apps: list(json, 'apps', appOf), pictures: picturesOf(json), ...bannerIn(json) });
const writtenIn = (json: unknown): string => (member(json, 'write_up') === undefined ? '' : text(json, 'write_up'));
export const textsOf = (json: unknown): Texts => ({ write_up: writtenIn(json), sections: member(json, 'sections') === undefined ? [] : list(json, 'sections', (one) => ({ heading: text(one, 'heading'), write_up: writtenIn(one) })) });
/** The host decides what is in it. A kind that this page does not know is left out. */
export const remindersOf = (json: unknown): Reminder[] =>
    member(json, 'reminders') === undefined
        ? []
        : list(json, 'reminders', (one): Reminder[] => {
              const kind = member(one, 'kind');
              if (kind === 'message') return [{ kind, id: id(one), text: text(one, 'text'), sent: count(one, 'sent') }];
              if (kind === 'unseen-services') return [{ kind, services: list(one, 'services', (of) => ({ id: id(of), name: text(of, 'name') })) }];
              return PLAIN.filter((one) => one === kind).map((kind) => ({ kind }));
          }).flat();
export const meOf = (json: unknown): Me => ({ id: id(json), name: text(json, 'name'), admin: text(json, 'role') === 'admin' });

export type Ports = { request: (method: string, path: string, body?: unknown, account?: string) => Promise<Answer>; show: (state: State, shown: Shown) => void; go: (to: string) => void };

export const UNWRITTEN: Texts = { write_up: '', sections: [] };
const NOTHING: Pick<Shown, 'tiles' | 'texts' | 'reminders'> = { tiles: [], texts: UNWRITTEN, reminders: [] };

/** Each time it reads who is signed in too, so nothing of one person stays for another. */
export const visiting = ({ request, show, go }: Ports): { open: (place: string) => Promise<void>; again: () => Promise<void>; dismiss: (id: string) => Promise<void>; leave: () => Me | null } => {
    let me: Me | null = null;
    let held = NOTHING;
    let at = '';
    let turn = 0;
    let listed = false;
    const asked = new Set<string>();
    const tell = (state: State, shown: Partial<Shown> = {}): void => show(state, { me, ...held, guide: null, kept: false, as: null, fields: {}, ...shown });
    const tellList = (): void => {
        listed = true;
        tell(held.tiles.length === 0 ? 'empty' : 'list');
    };

    const open = async (place: string): Promise<void> => {
        const mine = ++turn;
        at = place;
        listed = false;
        const known = held.tiles.find(({ id }) => id === place);
        tell(place === '' ? 'loading' : 'reading', { guide: known === undefined ? null : { ...known, write_up: '', apps: [], pictures: [] } });
        const had = me?.id;
        const [own, all, said] = await Promise.all([request('GET', '/api/v1/account'), place === '' || had === undefined ? request('GET', '/api/v1/services') : null, place === '' ? null : request('GET', `/api/v1/services/${place}`)]);
        if (mine !== turn) return;
        me = null;
        if (all !== null) held = NOTHING;
        try {
            if ('body' in own) me = meOf(own.body);
            if (me !== null && all === null && me.id !== had) {
                [me, held] = [null, NOTHING];
                return await open(place);
            }
            if (all !== null && 'body' in all) held = { tiles: list(all.body, 'services', tileOf), texts: textsOf(all.body), reminders: remindersOf(all.body) };
            for (const answer of [own, said ?? all]) {
                if (answer === null || !('refusal' in answer)) continue;
                const [state, fields] = refused<State>(answer.refusal, { anonymous: 'signed-out', missing: 'missing' });
                if (me === null || state === 'signed-out') [me, held] = [null, NOTHING];
                tell(state, { fields });
                if (state === 'signed-out') go('/login');
                return;
            }
            if (said !== null) return tell('guide', { guide: guideOf('body' in said ? said.body : null) });
            tellList();
        } catch {
            if (me === null) held = NOTHING;
            tell('failed');
        }
    };
    const dismiss = async (id: string): Promise<void> => {
        const who = me?.id;
        if (who === undefined || asked.has(id)) return;
        asked.add(id);
        const answer = await request('DELETE', `/api/v1/reminders/${id}`, undefined, who);
        asked.delete(id);
        if (me?.id !== who) return;
        // the session is over or somebody else's, and nothing of the person may stay
        if ('refusal' in answer && answer.refusal.reason === 'anonymous') return open(at);
        if ('refusal' in answer && answer.refusal.reason !== 'missing') {
            const [state, fields] = refused<State>(answer.refusal, {});
            if (listed) tell(state, { kept: true, fields });
            return;
        }
        held = { ...held, reminders: held.reminders.filter((one) => one.kind !== 'message' || one.id !== id) };
        if (listed) tellList();
    };
    /** Says who is signed in, as far as it is known. */
    const leave = (): Me | null => {
        turn++;
        listed = false;
        return me;
    };
    return { open, again: () => open(at), dismiss, leave };
};
