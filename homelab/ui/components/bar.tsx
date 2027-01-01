/** @jsxImportSource react */
import { Fragment, useEffect, useLayoutEffect, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import { mineOf, saidOut, signingOut } from '../script/bar.ts';
import type { Ports } from '../script/bar.ts';
import { logoAt, sectionsOf } from '../script/tiles.ts';
import type { Me, Tile } from '../script/tiles.ts';
import type { Told } from '../script/told.ts';
import { Button } from './button.tsx';
import { Mark } from './mark.tsx';
import { Tell } from './said.tsx';

/** `here` is the link that is the page now. A page that knows the own services gives them as `mine`, and for another they are read. */
export type Standing = { me: Me | null; here: string; mine?: readonly Tile[] | undefined };
type Given = Standing & { home: boolean; request: Ports['request']; go: Ports['go'] };

const ADMINS = [['/admin', 'People'], ['/groups', 'Groups'], ['/services', 'Edit services'], ['/applications', 'Applications'], ['/history', 'History']] as const;
const NOBODY = { whose: '', tiles: [] as readonly Tile[] };

let read = (): void => {};
/** Reads the services again, since one was changed. */
export const renewed = (): void => read();

const useMine = ({ me, mine, request }: Given): readonly Tile[] => {
    const whose = me?.id ?? '';
    const [known, know] = useState(NOBODY);
    const turn = useRef(0);
    useLayoutEffect(() => {
        const take = (tiles: readonly Tile[] | null): void => {
            if (tiles !== null) know({ whose, tiles });
            // the page before may go now
            document.documentElement.classList.add('whole');
        };
        read = () => {
            const own = ++turn.current;
            if (whose !== '') void request('GET', '/api/v1/services', undefined, '').then((answer) => { if (own === turn.current) take(mineOf(answer)); });
        };
        turn.current++;
        if (whose !== '' && mine !== undefined) take(mine);
        else if (known.whose !== whose) read();
    }, [whose, mine]);
    return known.whose === whose ? known.tiles : [];
};

/** What the bar holds, which leads to every page. Before somebody is known it has the links that everybody has, and the build draws those into the page. */
export const Links = ({ me, here, home, mine, children }: { me: Me | null; here: string; home: boolean; mine: readonly Tile[]; children?: ReactNode }) => {
    const link = (to: string, name: string, admin = false) => <a key={to} href={to} data-admin={admin || undefined} aria-current={to === here ? 'page' : undefined}>{name}</a>;
    return (
        <>
            {link(home ? '#' : '/', 'Services')}
            <div id="mine">{sectionsOf(mine).map(([heading, own], n) => (
                <Fragment key={heading}>
                    {(heading !== '' || n > 0) && <p>{heading || 'Other'}</p>}
                    <ul>{own.map((one) => {
                        const to = one.guide ? `/#${one.id}` : one.address;
                        return <li key={one.id}><a href={to} aria-current={to === here ? 'page' : undefined}><Mark name={one.name} at={logoAt(one)} /><span>{one.name}</span></a></li>;
                    })}</ul>
                </Fragment>
            ))}</div>
            {me?.admin === true && ADMINS.map(([to, name]) => link(to, name, true))}
            <div className="foot"><span id="me">{me?.name}</span>{link('/account', 'Your account')}{children}</div>
        </>
    );
};

/** The bar of whoever is signed in, with `Sign out`. */
export const Bar = (given: Given) => {
    const { me, here, home, request, go } = given;
    const mine = useMine(given);
    const [told, tell] = useState<Told | null>(null);
    const [leave] = useState(() => signingOut({ request, go, show: (state, fields) => tell(saidOut(state, fields)), again: () => location.reload() }));
    useEffect(() => { document.querySelector('#mine [aria-current]')?.scrollIntoView({ block: 'nearest' }); }, [here, mine]);
    return <><Links me={me} here={here} home={home} mine={mine}>{me !== null && <Button does={() => void leave(me.id)}>Sign out</Button>}</Links><Tell told={told} /></>;
};
