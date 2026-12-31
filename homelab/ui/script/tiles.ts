import { member, refused } from './api.ts';
import type { Answer } from './api.ts';
import { count, flag, id, list, text } from './own.ts';

export type Tile = { id: string; name: string; address: string; description: string; heading: string; guide: boolean; logo?: string };
export const DEVICES = ['iphone', 'android', 'mac', 'windows', 'linux'] as const;
export type Device = (typeof DEVICES)[number];
export type App = { name: string; devices: Device[]; link: string; recommended: boolean; logo?: string };
export type Picture = { id: string; width: number; height: number };
export type Guide = Tile & { write_up: string; apps: App[]; pictures: Picture[]; banner?: string };
export type Texts = { write_up: string; sections: { heading: string; write_up: string }[] };
export type Me = { id: string; name: string; admin: boolean };

export type State = 'list' | 'empty' | 'guide' | 'loading' | 'reading' | 'signed-out' | 'missing' | 'busy' | 'limited' | 'unreachable' | 'failed';
export type Shown = { me: Me | null; tiles: Tile[]; texts: Texts; guide: Guide | null; fields: Readonly<Record<string, string>> };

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
export const meOf = (json: unknown): Me => ({ id: id(json), name: text(json, 'name'), admin: text(json, 'role') === 'admin' });

export type Ports = { request: (method: string, path: string) => Promise<Answer>; show: (state: State, shown: Shown) => void; go: (to: string) => void };

export const UNWRITTEN: Texts = { write_up: '', sections: [] };
const NOTHING: Pick<Shown, 'tiles' | 'texts'> = { tiles: [], texts: UNWRITTEN };

/** Each time it reads who is signed in too, so nothing of one person stays for another. */
export const visiting = ({ request, show, go }: Ports): { open: (place: string) => Promise<void>; again: () => Promise<void> } => {
    let me: Me | null = null;
    let held = NOTHING;
    let at = '';
    let turn = 0;
    const tell = (state: State, shown: Partial<Shown> = {}): void => show(state, { me, ...held, guide: null, fields: {}, ...shown });

    const open = async (place: string): Promise<void> => {
        const mine = ++turn;
        at = place;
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
            if (all !== null && 'body' in all) held = { tiles: list(all.body, 'services', tileOf), texts: textsOf(all.body) };
            for (const answer of [own, said ?? all]) {
                if (answer === null || !('refusal' in answer)) continue;
                const [state, fields] = refused<State>(answer.refusal, { anonymous: 'signed-out', missing: 'missing' });
                if (me === null || state === 'signed-out') [me, held] = [null, NOTHING];
                tell(state, { fields });
                if (state === 'signed-out') go('/login');
                return;
            }
            if (said !== null) return tell('guide', { guide: guideOf('body' in said ? said.body : null) });
            tell(held.tiles.length === 0 ? 'empty' : 'list');
        } catch {
            if (me === null) held = NOTHING;
            tell('failed');
        }
    };
    return { open, again: () => open(at) };
};
