/** @jsxImportSource react */
import { useState } from 'react';
import type { ReactNode } from 'react';
import type { Acts, Seen, Step as At } from '../script/steps.ts';
import { COMES, Fold, Step } from './box.tsx';
import { Send } from './button.tsx';
import { Form, Fresh, Whether } from './field.tsx';
import { Link } from './link.tsx';
import { Passwords } from './mails.tsx';
import { Codes, Key } from './once.tsx';
import { Place } from './place.tsx';
import { Says, Service } from './words.tsx';
import type { Saids } from './words.tsx';

const LENGTH = 'At least 12 characters, at most 128.';

/** What every page says of the steps. `device` is a link that adds a device, which gives no recovery codes. */
const wordsOf = (device: boolean) => ({
    check: 'Change the marked field.',
    waiting: 'Waiting for your device.',
    checking: 'Checking.',
    rejected: 'This passkey was not accepted. Delete it on your device, then make another.',
    full: <>You have no room for another passkey beside the older ones. Delete the new one on your device. Then {device ? 'remove an older one under Your account' : 'tick the box'} and try again.</>,
    spent: 'The history of this service takes no more today, so nothing is set up yet. Delete the passkey if you just made one, and try again after midnight UTC. Ask the person who runs this service for a new link then.',
    known: 'This device has a passkey for you already. Sign in with it.',
    breached: 'This password is on a list of stolen ones. Choose another.',
    unchecked: 'This password could not be checked against the list of leaked passwords, so it was not set. Try again later.',
    'key-copied': 'Key copied.',
    'key-uncopied': 'Copying did not work. Type the key into your app.',
    miscoded: 'This code does not fit. Type the newest one, and check the clock of the device it is on.',
    codes: 'You can sign in now.',
    copied: 'Codes copied.',
    uncopied: 'Copying did not work. Print the codes, or write them down.',
    done: 'You can sign in now.',
    unmailed: <>You can sign in now.{!device && ' Then make new recovery codes under Your account.'}</>,
    lost: <>No answer came. Try to <Link to="/login?new">sign in</Link>{!device && ', then make new recovery codes under Your account'}. If you cannot sign in, go on here.</>,
    busy: 'The service is busy. Try again in a moment.',
    limited: ({ seconds }) => <>Too many tries. Wait {seconds} seconds.</>,
    unreachable: 'No answer came. Check your connection, then try again.',
    failed: 'Something went wrong here. Try again later, or tell the person who runs this service.',
} satisfies Saids<At>);
/** What a page has to say itself: the states that no step says alike everywhere, but for its `Silent` ones. */
export type Own<S extends string, Silent extends string> = { readonly [one in Exclude<S, keyof ReturnType<typeof wordsOf> | Silent | 'founded' | 'key'>]: Saids<string>[string] };

const Password = ({ seen, acts }: { seen: Seen<never>; acts: Acts }) => {
    const [password, type] = useState('');
    const [before, see] = useState(seen);
    if (before !== seen) {
        see(seen);
        if (!seen.keeps) type('');
    }
    return (
        <Form send={() => acts.password(password)}>
            <p>You also need an authenticator app, for one-time codes.</p>
            <Fresh label="New password" rule={LENGTH} wrong={seen.wrong.includes('password') ? LENGTH : ''} busy={false} value={password} type={type} />
            <Send look="plain" busy={seen.going}>Set the password</Send>
        </Form>
    );
};

/** The steps by which somebody sets up their sign-in: a passkey or a password, the key for its codes, the recovery codes, and the way to the sign-in. Above them the page says what goes on, with its own `words`, and before them stands what it has of its `children`. */
export const Enrolment = <S extends string>({ seen: given, words, acts, children }: { seen: Seen<S>; words: Saids<S | At>; acts: Acts; children?: ReactNode }) => {
    // what follows knows the steps alone
    const seen = given as Seen<never>;
    const { view, way, whose, until, device, older, keep, once, wrong, going, keeps } = seen;
    const on = view === 'passkey';
    return (
        <>
            <Says said={given.said} words={{ ...wordsOf(device), ...words }} refers={['failed', 'lost', 'unchecked'] as (S | At)[]} />
            {children}
            <Place on={on}>
                <p {...(on && COMES)}>{device ? 'This adds a device to your account at' : 'Set up your sign-in to'} <Service />{whose !== '' && <> as <strong>{whose}</strong></>}.</p>
                {device && <p>Your other devices keep working. Make a passkey on this one, then sign in with it.</p>}
                {until !== '' && <p>This link works once, until <strong>{until}</strong>.</p>}
                {older && <Whether label="Remove my older ways to sign in" small={<>Your passkeys<Passwords> and your password</Passwords>, which a lost device could still use. Untick to keep them if you still have your devices.<Passwords> A new password always replaces the old one.</Passwords></>} on={!keep} turn={(yes) => acts.keep(!yes)} />}
                {way !== 'password-only' && way !== 'unsupported' && <Form send={acts.passkey}>
                    <p>A passkey replaces a password: your device keeps it and asks for your fingerprint, face or PIN.</p>
                    <Send busy={going}>Make a passkey</Send>
                </Form>}
                <Passwords><Fold name="Use a password instead" must={way === 'password-only'} on={!device}><Password seen={seen} acts={acts} /></Fold></Passwords>
            </Place>
            {view === 'key' && <Key within={Step} word="Back" secret={once} told={null} busy={going} wrong={wrong.includes('otp')} keeps={keeps} copy={(key) => acts.copy('key', key)} send={acts.code} no={acts.back} />}
            {view === 'codes' && <Codes within={Step} codes={once.codes} username={whose} past={once.past} ways={once.ways} told={null} busy={false} copy={(text) => acts.copy('codes', text)} kept={acts.kept} />}
            {view === 'over' && <p><Link comes button to="/login?new">Sign in</Link></p>}
        </>
    );
};
/** The heading of a page whose link adds a device. */
export const headingOf = ({ device }: { device: boolean }): string | undefined => (device ? 'Add this device' : undefined);
