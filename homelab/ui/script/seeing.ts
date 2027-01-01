import { refused } from './answer.ts';
import type { Answer, Refusal } from './api.ts';
import { confirming } from './confirm.ts';
import { everyone } from './everyone.ts';
import { flag, list, text } from './own.ts';
import { meOf, orNull } from './people.ts';
import type { Me as Prover, Person } from './people.ts';
import { textsOf, tileOf } from './tiles.ts';
import type { As, Eyes, Me, Shown, State } from './tiles.ts';

/** `back` leads to the own services. */
export type Ports = {
    request: (method: string, path: string, body?: unknown, account?: string) => Promise<Answer>;
    asserted: (options: unknown) => Promise<unknown>;
    show: (state: State, shown: Pick<Shown, 'me' | 'fields'> & { as: As }) => void;
    go: (to: string) => void;
    back: () => void;
};

export const CHOOSE = '#as';
export const hashOf = ({ kind, id }: Eyes): string => `#${kind}=${id}`;
export const isSeeing = (hash: string): boolean => hash === CHOOSE || /^#(?:group=[a-z][a-z0-9-]{0,31}|person=[A-Za-z0-9_-]+)$/.test(hash);

/** The groups that are there, and then the people. */
export const eyesOf = (pages: readonly unknown[], people: readonly Person[]): Eyes[] => {
    const names = pages.flatMap((page) => list(page, 'groups', (one) => (flag(one, 'defined') ? [text(one, 'name')] : []))).flat();
    const groups = [...new Set(names)].sort().map((name): Eyes => ({ kind: 'group', id: name, name, username: '', groups: [name] }));
    const sorted = people.toSorted((one, other) => one.name.localeCompare(other.name));
    return [...groups, ...sorted.map(({ id, name, username, groups }): Eyes => ({ kind: 'person', id, name, username, groups }))];
};

/** The home page as somebody else sees it. What they see is the host's word, which it gives to administrators alone. */
export const seeing = ({ request, asserted, show, go, back }: Ports) => {
    let me: Me | null = null;
    let prover: Prover | null = null;
    let known: Pick<As, 'all' | 'whole'> = { all: [], whole: true };
    let turn = 0;
    let here = false;
    const tell = (state: State, one: As['one'] = null, fields: Shown['fields'] = {}): void => {
        if (here) show(state, { me, fields, as: { ...known, one, prover: confirmation.waits() ? prover : null } });
    };
    const confirmation = confirming({
        request,
        asserted,
        me: () => prover,
        tell: (state, fields) => state !== 'unproven' && tell(state, null, fields),
        on: () => tell('reading'),
        over: () => {},
    });
    const refuse = (refusal: Refusal): void => {
        if (refusal.reason === 'forbidden' || refusal.reason === 'step-up') return back();
        const [state, fields] = refused<State>(refusal, { anonymous: 'signed-out' });
        if (state === 'signed-out') me = null;
        tell(state, null, fields);
        if (state === 'signed-out') go('/login');
    };
    const leave = (): void => {
        turn++;
        here = false;
        confirmation.no();
    };
    /** `who` is the person that the page shows as signed in. */
    const see = async (hash: string, who: Me | null): Promise<void> => {
        leave();
        const mine = turn;
        [me, here, known] = [who, true, { all: [], whole: true }];
        tell('reading');
        const own = await request('GET', '/api/v1/account');
        if (mine !== turn) return;
        if ('refusal' in own) return refuse(own.refusal);
        me = prover = meOf(own.body);
        if (me === null) return tell('failed');
        if (!me.admin) return back();
        const read = await everyone(confirmation.ask, '/api/v1/admin/groups');
        if (mine !== turn) return;
        if ('refusal' in read) return refuse(read.refusal);
        const all = orNull(() => eyesOf(read.pages, read.people));
        if (all === null) return tell('failed');
        known = { all, whole: read.whole };
        if (hash === CHOOSE) return tell('as');
        const one = all.find((eyes) => hashOf(eyes) === hash);
        if (one === undefined) return tell('nobody');
        const answer = await confirmation.ask('GET', `/api/v1/admin/services?groups=${one.groups.join(',')}`);
        if (mine !== turn) return;
        if ('refusal' in answer) return refuse(answer.refusal);
        // a guide opens for those alone who see its service
        const seen = orNull(() => ({ ...one, tiles: list(answer.body, 'services', tileOf).map((tile) => ({ ...tile, guide: false })), texts: textsOf(answer.body) }));
        if (seen === null) return tell('failed');
        tell('seen', seen);
    };
    return { see, leave, prove: confirmation.prove, no: confirmation.no };
};
