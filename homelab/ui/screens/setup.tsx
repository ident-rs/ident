import { useState } from 'react';
import { Send } from '../components/button.tsx';
import { Enrolment } from '../components/enrolment.tsx';
import type { Own } from '../components/enrolment.tsx';
import { Field, Form } from '../components/field.tsx';
import { Link } from '../components/link.tsx';
import { Place, Places } from '../components/place.tsx';
import type { Page } from '../components/single.tsx';
import { settingUp } from '../script/found.ts';
import type { Setup, State } from '../script/found.ts';
import { begun } from '../script/steps.ts';
import type { Seen } from '../script/steps.ts';

const ANEW = <>run <code>ident cloudflare deploy --new-link</code>, or ask the person who gave you the link</>;
const SAYS = {
    inside: 'Passkeys may not work inside another app. Open the setup link in your usual browser.',
    'password-only': 'This browser cannot make passkeys. Open the setup link in another browser, or use a password in the next step.',
    unsupported: 'This browser cannot make passkeys. Open the setup link in another browser.',
    cookieless: <>This page needs cookies, and this browser did not keep them. Allow cookies here, or use another browser. Then open the whole setup link again. If you created your account already, the link is used up, and you need a new one: {ANEW}.</>,
    unlinked: <>Open the whole setup link again, or <Link to="/login">sign in</Link>.</>,
    sending: 'Creating your account.',
    malformed: 'The service did not take these names. Check each field.',
    gone: <>This setup link was used or is not right. Sign in. If you never finished, get a new one: {ANEW}.</>,
    cancelled: 'No passkey was made. Check that this device has a screen lock and try again, or choose your phone when asked.',
    ended: <>This took too long, or was finished elsewhere. If you finished, sign in. If not, get a new setup link: {ANEW}.</>,
    unkept: <>This took too long, or was finished elsewhere. Delete the new passkey on your device. If you finished elsewhere, sign in. If not, get a new setup link: {ANEW}.</>,
    unseen: <>Try to sign in, then make new recovery codes under Your account. If you cannot sign in, get a new setup link: {ANEW}.</>,
    replaced: <>Another account was opened in this browser meanwhile, so nothing was set here. Get a new setup link: {ANEW}.</>,
} satisfies Own<State, 'names'>;
const RULES = {
    username: 'A small letter first, then small letters, digits, - or _, or a dot between two of them, at most 32.',
    email: 'A whole address, such as ada@example.com.',
    name: '1 to 64 characters.',
};

const Naming = ({ seen: { wrong, going }, found }: { seen: Seen<State>; found: Setup['found'] }) => {
    const [typed, set] = useState({ username: '', email: '', name: '' });
    const field = (which: keyof typeof RULES, label: string, kind: 'username' | 'own-email' | 'own-name') => <Field label={label} kind={kind} rule={RULES[which]} wrong={wrong.includes(which) ? RULES[which] : ''} value={typed[which]} type={(to) => set({ ...typed, [which]: to })} />;
    return (
        <Form send={() => found(typed)}>
            <p>You become the first administrator. The username cannot be changed later. The email address counts as confirmed, so give your own.</p>
            {field('username', 'Username', 'username')}
            {field('email', 'Email address', 'own-email')}
            {field('name', 'Full name', 'own-name')}
            <Send busy={going}>Create my account</Send>
        </Form>
    );
};

const First = ({ seen, acts }: { seen: Seen<State>; acts: Setup }) => <Places at={seen.view} moved={seen.moved}><Enrolment seen={seen} words={SAYS} acts={acts}><Place on={seen.view === 'names'}><Naming seen={seen} found={acts.found} /></Place></Enrolment></Places>;

export const page: Page<Seen<State>, Setup> = { first: begun('names', 'names'), acts: settingUp, draw: (seen, acts) => <First seen={seen} acts={acts} /> };
