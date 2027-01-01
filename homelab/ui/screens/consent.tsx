import { useState } from 'react';
import { Asked } from '../components/asked.tsx';
import { Client } from '../components/box.tsx';
import { Button, Choice } from '../components/button.tsx';
import { Whether } from '../components/field.tsx';
import { Link } from '../components/link.tsx';
import type { Page } from '../components/single.tsx';
import { Says } from '../components/words.tsx';
import type { Saids } from '../components/words.tsx';
import { consenting, headingOf } from '../script/decision.ts';
import type { Asked as Question, Presses, Seen, State } from '../script/decision.ts';

const SAYS = {
    loading: 'Reading.',
    sending: 'Sending.',
    sent: 'Taking you back. If this page stays, go back to the application.',
    missing: 'This link is not complete. Go back to the application and start again.',
    gone: 'This question is over. Go back to the application and start again.',
    'signed-out': 'You are signed out. Go back to the application and start again.',
    busy: 'The server is busy. Try again in a moment.',
    limited: ({ seconds }) => <>Too many attempts. Try again in {seconds} seconds.</>,
    unreachable: 'There was no answer. Check your connection, then try again.',
    failed: 'Something went wrong here. Try again later.',
} satisfies Record<Exclude<State, 'ready' | 'closed'>, Saids<State>[State]>;

type Given = { seen: Seen; asked: Question; press: Presses['press'] };
const NO = { allow: false, remember: false };

const Closed = ({ seen: { going, other }, asked: { who, client }, press }: Given) => (
    <>
        {who !== '' && <p>You are signed in as <strong>{who}</strong>.</p>}
        <p><Client strong of={{ client, beside: '' }} /> is not open to this account. If it should be, ask the person who runs this service.</p>
        <Choice><Button busy={going} does={() => press(NO)}>Go back</Button><Link button="plain" to={other}>Use another account</Link></Choice>
    </>
);
/** The two answers look alike, so that the page pushes nobody. */
const Open = ({ seen: { going, other }, asked: { who, client, beside, scope, resource, remember }, press }: Given) => {
    const [kept, keep] = useState(false);
    return (
        <>
            <p>{who !== '' && <>You are signed in as <strong>{who}</strong>. </>}<Link to={other}>Use another account</Link></p>
            <p><Client strong of={{ client, beside }} /> asks to:</p>
            <Asked scope={scope} resource={resource} />
            <p>Allow it only if you know it and came here from it.</p>
            {remember && <Whether label="Remember that I allow this" on={kept} turn={keep} />}
            <Choice><Button busy={going} does={() => press(NO)}>Do not allow</Button><Button busy={going} does={() => press({ allow: true, remember: kept })}>Allow</Button></Choice>
        </>
    );
};

const Consent = ({ seen, presses: { press } }: { seen: Seen; presses: Presses }) => {
    const { said, asked, over } = seen;
    return (
        <>
            <Says said={said} words={SAYS} />
            {asked !== null && !over && (asked.scope === '' ? <Closed seen={seen} asked={asked} press={press} /> : <Open seen={seen} asked={asked} press={press} />)}
        </>
    );
};

export const page: Page<Seen, Presses> = { acts: consenting, heading: headingOf, draw: (seen, presses) => <Consent seen={seen} presses={presses} /> };
