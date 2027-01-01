import { useState } from 'react';
import { Client, Fold } from '../components/box.tsx';
import { Button, Send } from '../components/button.tsx';
import { Field, Form } from '../components/field.tsx';
import { Link } from '../components/link.tsx';
import { Passwords } from '../components/mails.tsx';
import type { Page } from '../components/single.tsx';
import { Aside, Says, Service } from '../components/words.tsx';
import type { Saids } from '../components/words.tsx';
import { entering, FIRST } from '../script/sign-in.ts';
import type { Presses, Seen, State } from '../script/sign-in.ts';

const SAYS = {
    out: 'Signed out.',
    new: 'Now sign in.',
    device: 'Sign in first. Then type the code of your device.',
    passkey: 'You are signed in. Now use your passkey to go on.',
    waiting: 'Waiting for your passkey.',
    checking: 'Checking.',
    'signed-in': 'You are signed in.',
    cancelled: <>No passkey was used. If yours is on another device, choose that one when asked, and scan the code. Is that device lost? Then <Link to="/recover">recover your account</Link>.</>,
    rejected: <>This passkey was not accepted, and may have been removed. Use another one. If you have none left, <Link to="/recover">recover your account</Link>. If your access was turned off, the person who runs this service can say so.</>,
    cookieless: 'This browser keeps no cookies for this page, and signing in needs them. Your passkey is not at fault. Allow cookies here, or use another browser, and start again. If an application sent you here, start there.',
    check: 'Fill in the marked field.',
    unmatched: 'That did not fit. Check your username and password, and type a new code. After several wrong tries, wait an hour.',
    gone: 'You are signed in, but the request of the application ran out. Go back to it and start again.',
    busy: 'The service is busy. Try again in a moment.',
    limited: ({ seconds }) => <>Too many tries. Wait {seconds} seconds.</>,
    unreachable: 'No answer came. Check your connection, then try again.',
    inside: 'Passkeys may not work inside another app. Open this page in your usual browser. If an application sent you here, open the application there instead.',
    'password-only': 'This browser cannot use passkeys. Use a password, or open this page in another browser. If an application sent you here, open the application there instead.',
    unsupported: 'This browser cannot use passkeys. Open this page in another browser. If an application sent you here, open the application there instead.',
    failed: 'Something went wrong here. Try again later, or tell the person who runs this service.',
} satisfies Record<Exclude<State, 'ready'>, Saids<State>[State]>;

const Pair = ({ seen, press }: { seen: Seen; press: Presses['press'] }) => {
    const [identifier, name] = useState('');
    const [password, type] = useState('');
    const [code, count] = useState('');
    const [before, see] = useState(seen);
    if (before !== seen) {
        see(seen);
        if (seen.drops !== null) count('');
        if (seen.drops === 'both') type('');
    }
    const { wrong, next, going } = seen;
    return (
        <Form send={() => void press({ identifier, password, code })}>
            <Field label="Username or email address" kind="username" wrong={wrong.includes('identifier')} value={identifier} type={name} />
            <Field label="Password" kind="password" wrong={wrong.includes('password')} again={next === 'password' ? seen : undefined} value={password} type={type} />
            <Field label="Code from your authenticator app" kind="code" rule="Six digits." wrong={wrong.includes('code') ? 'Six digits.' : ''} again={next === 'code' ? seen : undefined} value={code} type={count} />
            <Send look="plain" busy={going}>Sign in with a password</Send>
        </Form>
    );
};

const Login = ({ seen, presses: { press } }: { seen: Seen; presses: Presses }) => {
    const { said, client, only, device, able, open, going } = seen;
    const by = <Client strong of={{ client, beside: '' }} />;
    const strict = only ? <>{client === '' ? 'This application' : by} takes a passkey only.</> : undefined;
    return (
        <>
            <Says said={said} words={SAYS} />
            <p>{client === '' ? 'Use' : <>Sign in to {by} with</>} your account at <Service />.</p>
            {able ? <Button rests look="main" said={strict} busy={going} does={() => void press()}>Sign in with a passkey</Button> : only && <p>{strict}</p>}
            {able && <Aside>Passkey on your phone or another device? Choose that device when asked, and scan the code.</Aside>}
            <Passwords>
                <Fold name="Use a password instead" must={open} on={!only}>
                    {device && <p>Some applications take a passkey only. If this one does, you still need a passkey after you type the code.</p>}
                    <Pair seen={seen} press={press} />
                </Fold>
                {only && <p>No passkey yet? Add one under <Link to="/account">Your account</Link>, then start again from the application.</p>}
            </Passwords>
            <p><Link button="quiet" to="/recover">I lost my device<Passwords> or password</Passwords></Link></p>
        </>
    );
};

export const page: Page<Seen, Presses> = { first: FIRST, acts: entering, draw: (seen, presses) => <Login seen={seen} presses={presses} /> };
