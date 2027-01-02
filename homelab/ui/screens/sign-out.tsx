import { Client } from '../components/box.tsx';
import { Button, Choice } from '../components/button.tsx';
import { Link } from '../components/link.tsx';
import { Places } from '../components/place.tsx';
import type { Page } from '../components/single.tsx';
import { Says } from '../components/words.tsx';
import type { Saids } from '../components/words.tsx';
import { askedOut, headingOf } from '../script/leaving.ts';
import type { Presses, Seen, State } from '../script/leaving.ts';

const SAYS = {
    loading: 'Reading.',
    sending: 'Sending.',
    leaving: 'Taking you back. If this page stays, go back to the application.',
    'signed-out': <>Applications you signed in to may stay open. <Link to="/login">Sign in</Link></>,
    kept: <>You can close this page. <Link to="/">Your services</Link></>,
    missing: <>This link is not complete. You can sign out from <Link to="/account">your account</Link>.</>,
    refused: <>This request was not accepted. You can sign out from <Link to="/account">your account</Link>.</>,
    busy: 'The server is busy. Answer again in a moment.',
    limited: ({ seconds }) => <>Too many attempts. Answer again in {seconds} seconds.</>,
    unreachable: 'There was no answer, so you may still be signed in. Answer again.',
    failed: 'Something went wrong here, and you may still be signed in. Try again later.',
} satisfies Record<Exclude<State, 'ready'>, Saids<State>[State]>;

const SignOut = ({ seen: { said, of, view, moved, going }, presses: { press } }: { seen: Seen; presses: Presses }) => (
    <Places at={view} moved={moved}>
        <Says said={said} words={SAYS} />
        {view === 'question' && of !== null && <>
            <p>{of.client === '' ? 'An application' : <Client strong of={of} />} asks to sign you out.</p>
            <p>Applications you signed in to may stay open.</p>
            <Choice><Button busy={going} does={() => press(false)}>Do not sign out</Button><Button busy={going} does={() => press(true)}>Sign out</Button></Choice>
        </>}
    </Places>
);

export const page: Page<Seen, Presses> = { acts: askedOut, heading: headingOf, draw: (seen, presses) => <SignOut seen={seen} presses={presses} /> };
