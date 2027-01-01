import { referred, send } from './api.ts';
import type { Answer } from './api.ts';
import { list } from './own.ts';
import { all, byId, copied, marked, only, say } from './say.ts';
import { logoAt, sectionsOf, tileOf } from './tiles.ts';
import type { Tile } from './tiles.ts';

export type Me = { id: string; admin: boolean; name: string };

export type Ports = {
    request: (method: string, path: string, body: unknown, account: string) => Promise<Answer>;
    show: (region: 'status' | 'alert', state: 'going-out' | 'out' | 'not-out' | 'signed-out', fields?: { reference?: string }) => void;
    go: (to: string) => void;
    again: () => void;
};

/** When another account has signed in here meanwhile, nothing of it is changed and the page is loaded again. */
export const signingOut = ({ request, show, go, again }: Ports): ((account: string) => Promise<void>) => {
    let working = false;
    return async (account) => {
        if (working) return;
        working = true;
        show('status', 'going-out');
        const answer = await request('POST', '/api/v1/logout', {}, account);
        working = false;
        if ('refusal' in answer) {
            const over = answer.refusal.reason === 'anonymous';
            show('alert', over ? 'signed-out' : 'not-out', referred(answer.refusal));
            if (over) again();
            return;
        }
        show('status', 'out');
        go('/login?out');
    };
};

const press = signingOut({ request: send, show: (region, state, fields = {}) => say(region, state, fields), go: (to) => location.replace(to), again: () => location.reload() });

let whose = '';
let drawn = '[]';
let turn = 0;
const whole = (): void => document.documentElement.classList.add('whole');

const services = (tiles: readonly Tile[]): void => {
    if (JSON.stringify(tiles) === drawn) return;
    drawn = JSON.stringify(tiles);
    byId('mine').replaceChildren(
        ...sectionsOf(tiles).map(([heading, own], i) => {
            const copy = copied('mine-section', { heading });
            only(copy, 'heading', heading !== '' ? 'own' : i > 0 ? 'other' : '');
            copy.querySelector('ul')?.append(
                ...own.map((tile) => {
                    const one = copied('mine-tile', { name: tile.name });
                    one.querySelector('a')?.setAttribute('href', tile.guide ? `/#${tile.id}` : tile.address);
                    marked(one.querySelector('.mark'), tile.name, logoAt(tile));
                    return one;
                }),
            );
            return copy;
        }),
    );
};
const read = async (): Promise<void> => {
    const mine = ++turn;
    const answer = await send('GET', '/api/v1/services');
    if (mine !== turn) return;
    try {
        if ('body' in answer) services(list(answer.body, 'services', tileOf));
    } catch {
    }
    whole();
};
export const renewed = (): void => void (whose !== '' && read());

// the browser may keep the page, but nobody in it: somebody else may be signed in when it comes back
globalThis.addEventListener?.('pagehide', ({ persisted }) => {
    if (!persisted) return;
    bar(null, '');
    byId('main').style.visibility = 'hidden';
});

export const bar = (me: Me | null, here: string, tiles?: readonly Tile[]): void => {
    byId('me').textContent = me?.name ?? '';
    const other = whose !== (me?.id ?? '');
    whose = me?.id ?? '';
    if (other || tiles !== undefined) {
        turn++;
        services(me === null ? [] : (tiles ?? []));
    }
    if (me !== null && tiles !== undefined) whole();
    else if (me !== null && other) void read();
    const out = byId('out');
    out.hidden = me === null;
    let moved = false;
    for (const one of all('.top a')) {
        if (one.dataset['admin'] !== undefined) one.hidden = me?.admin !== true;
        const [is, was] = [one.getAttribute('href') === here, one.hasAttribute('aria-current')];
        if (is === was) continue;
        if (is) one.setAttribute('aria-current', 'page');
        else one.removeAttribute('aria-current');
        moved ||= is;
    }
    if (moved) document.querySelector('.top [aria-current]')?.scrollIntoView({ block: 'nearest' });
    out.onclick = () => void (me !== null && out.getAttribute('aria-disabled') !== 'true' && press(me.id));
};
