import { useState } from 'react';
import { Names } from '../components/box.tsx';
import { Button } from '../components/button.tsx';
import { Dialog } from '../components/dialog.tsx';
import { Find, Note } from '../components/field.tsx';
import { Guide } from '../components/guide.tsx';
import { Link } from '../components/link.tsx';
import { Only, Place, Places, Seen as By } from '../components/place.tsx';
import { Proof } from '../components/proof.tsx';
import { Reminders } from '../components/reminders.tsx';
import { Tell } from '../components/said.tsx';
import type { Page } from '../components/start.tsx';
import { State } from '../components/state.tsx';
import { Tiles } from '../components/tiles.tsx';
import { found } from '../script/listed.ts';
import { hashOf } from '../script/seeing.ts';
import type { As } from '../script/tiles.ts';
import { hereOf, homing, standingAt } from '../script/visited.ts';
import type { Presses, Seen } from '../script/visited.ts';

const TITLE = 'Services';

/** Somebody whose home page an administrator can look at, or a group. */
const Eyes = ({ as: { all, whole } }: { as: As }) => {
    const [asked, ask] = useState('');
    const left = found(all, ({ kind, name, username }) => `${name} ${username} ${kind}`, asked);
    return (
        <Only title="See it as somebody else">
            {!whole && <p>Some people could not be read, so this list is not complete.</p>}
            <Find shown label="Find a person or a group" value={asked} type={ask} />
            <Note>{asked.trim() === '' ? '' : left.length === 0 ? 'Nobody and nothing matches.' : `${left.length} of ${all.length}`}</Note>
            <Names none="" all={left} each={(one) => <><Link to={hashOf(one)}>{one.name}</Link><small>{one.kind === 'group' ? 'Group' : <code>{one.username}</code>}</small></>} />
            <p><Link button="plain" to="#">Back to yours</Link></p>
        </Only>
    );
};

const Home = ({ seen, presses }: { seen: Seen; presses: Presses }) => {
    const { view, of, me, prover, told, wrong, going, keeps, moved } = seen;
    const { as, guide, reminders } = of;
    const one = as?.one ?? null;
    const by = one === null ? '' : hashOf(one);
    const [search, seek] = useState({ by: '', asked: '' });
    const { tiles, texts } = one ?? of;
    const admin = me?.admin === true && as === null;
    return (
        <Places at={standingAt(seen)} moved={moved}>
            <Tell told={view === 'none' && told?.is === 'working' ? null : prover === null ? told : null} />
            {view === 'none' && told?.is === 'working' && <State is="reading" again={presses.again} />}
            <Place on={view === 'list' || view === 'empty'}>
                <Reminders all={reminders} dismiss={presses.dismiss} />
                {one !== null && <By name={one.name}><Link button="plain" to="#as">Somebody else</Link><Link button="plain" to="#">Back to yours</Link></By>}
                <Tiles title={TITLE} tiles={tiles} texts={texts} asked={search.by === by ? search.asked : ''} ask={(asked) => seek({ by, asked })}
                    aside={admin ? <Link button="quiet" to="#as">See it as somebody else</Link> : null} />
                {view === 'empty' && <Only>{admin ? <><p>No services for you yet.</p><Link button to="/services">Edit services</Link></> : <p>Nothing here for you yet.</p>}</Only>}
            </Place>
            {view === 'guide' && guide !== null && <Guide key={guide.id} of={guide} />}
            {view === 'as' && as !== null && <Eyes as={as} />}
            {view === 'again' && <Place><Only><Button does={presses.again}>Read again</Button></Only></Place>}
            {prover !== null && <Proof within={Dialog} me={prover} says={told} busy={going} wrong={wrong} keeps={keeps} prove={presses.prove} no={presses.no} />}
        </Places>
    );
};

export const page: Page<Seen, Presses> = {
    path: '/',
    acts: homing,
    bar: (seen) => ({ me: seen.me, mine: seen.mine, here: hereOf(seen), title: seen.open?.name }),
    draw: (seen, presses) => <Home seen={seen} presses={presses} />,
};
