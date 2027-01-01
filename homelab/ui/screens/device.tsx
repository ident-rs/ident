import { useState } from 'react';
import { Asked } from '../components/asked.tsx';
import { Client, Step } from '../components/box.tsx';
import { Button, Choice, Send } from '../components/button.tsx';
import { Field, Form } from '../components/field.tsx';
import { Link } from '../components/link.tsx';
import { Places } from '../components/place.tsx';
import { Proof } from '../components/proof.tsx';
import type { Page } from '../components/single.tsx';
import { Says } from '../components/words.tsx';
import type { Saids } from '../components/words.tsx';
import { called } from '../script/resume.ts';
import { allowing } from '../script/user-code.ts';
import type { Presses, Question, Seen, State } from '../script/user-code.ts';

const HERE = <Link to="/device">this page</Link>;
const SAYS = {
    loading: 'Reading.',
    unread: 'Your account could not be read. Check your connection, then load this page again.',
    sending: 'Sending.',
    allowed: 'Done. Go back to your device.',
    denied: 'The device was not signed in.',
    mistyped: 'That is not such a code.',
    missing: 'This code does not work. Check it, or have the device show a new one.',
    over: 'This question is over. Look at your device. If it did not go on, type its code again.',
    lost: 'No answer came. Look at your device. If it did not go on, answer again.',
    stranger: <>This browser is not known here any more. <Link to="/login?new">Sign in again</Link>, then come back to {HERE}.</>,
    'signed-out': <>You are not signed in here any more. <Link to="/login?device">Sign in</Link>, then type the code again.</>,
    passkey: 'This application takes a passkey only.',
    'no-passkey': <>This application takes a passkey only, and you have none yet. Add one under <Link to="/account">Your account</Link>, then come back to {HERE} and type the code again.</>,
    unproven: 'Not confirmed, so nothing was sent.',
    check: 'Fill in the marked field.',
    waiting: 'Waiting for your passkey.',
    checking: 'Checking.',
    cancelled: 'No passkey was used. Try again.',
    rejected: 'That passkey did not work. Try again.',
    unmatched: 'That did not work. Type your password again, and wait for the next code. After several wrong tries, wait an hour.',
    busy: 'The service is busy. Try again in a moment.',
    limited: ({ seconds }) => <>Too many tries. Wait {seconds} seconds.</>,
    unreachable: 'No answer came. Check your connection, then try again.',
    failed: 'Something went wrong here. Try again later, or tell the person who runs this service.',
} satisfies Record<Exclude<State, 'ready' | 'question' | 'prove' | 'forbidden'>, Saids<State>[State]>;
/** Whose account the page is in matters to whoever finds an application closed. */
const closed = (who: string) => <>This application is not open to <strong>{who}</strong>. If that is not you, <Link to="/login?new">sign in as yourself</Link>, then come back to {HERE}. If it is, ask the person who runs this service.</>;

const Typing = ({ seen, code, set, type }: { seen: Seen; code: string; set: (code: string) => void; type: Presses['type'] }) => (
    <Form send={() => void type(code)}>
        <p>A device or a program shows you a code. Type it here.</p>
        <Field label="Code" kind="capitals" rule="Eight letters, none of them a vowel." wrong={seen.wrong === 'code' ? 'Eight letters, none of them a vowel.' : ''} value={code} type={set} />
        <p><strong>Nobody here will ever send you one.</strong> Whoever does wants to get in as you.</p>
        <Send busy={seen.going}>Go on</Send>
    </Form>
);
const Answer = ({ of: { client, name, scope, resource }, who, ago, going, answer }: { of: Question; who: string; ago: number; going: boolean; answer: Presses['answer'] }) => (
    <>
        <p>Sign in a device as <strong>{who}</strong>? If that is not you, <Link to="/login?new">sign in as yourself</Link>, then come back to {HERE}.</p>
        <p><Client strong of={called(client, name)} /> on that device will be signed in as you. The device asked {ago === 0 ? 'less than a minute' : ago === 1 ? '1 minute' : `${ago} minutes`} ago, to:</p>
        <Asked scope={scope} resource={resource} />
        <p>Go on only if you started this yourself, on a device in front of you. <strong>If somebody sent you this code, say no.</strong></p>
        <Choice><Button busy={going} does={() => void answer(false)}>No</Button><Button busy={going} does={() => void answer(true)}>Yes, sign it in</Button></Choice>
    </>
);

const Device = ({ seen, presses }: { seen: Seen; presses: Presses }) => {
    const { said, view, moved, me, question, ago, passkey, wrong, going, keeps } = seen;
    const who = me?.username ?? '';
    const [code, set] = useState('');
    // what was typed stays until it is a question
    if (question !== null && code !== '') set('');
    return (
        <Places at={said.state === 'loading' ? null : view} moved={moved}>
            <Says said={said} words={{ ...SAYS, forbidden: closed(who) }} refers={['failed', 'unread']} />
            {view === 'code' && <Typing seen={seen} code={code} set={set} type={presses.type} />}
            {view === 'question' && question !== null && <Answer of={question} who={who} ago={ago} going={going} answer={presses.answer} />}
            {view === 'proof' && me !== null && <Proof within={Step} me={me} says={null} strict={passkey} busy={going} wrong={wrong} keeps={keeps} prove={(typed) => void presses.prove(typed)} no={presses.no} />}
            {said.state === 'allowed' && <p>You did not start this? Open <Link to="/account">your account</Link> and press <strong>End all, here too</strong>.</p>}
        </Places>
    );
};

export const page: Page<Seen, Presses> = { acts: allowing, draw: (seen, presses) => <Device seen={seen} presses={presses} /> };
