import { useState } from 'react';
import { Section } from '../components/box.tsx';
import { Send } from '../components/button.tsx';
import { Enrolment } from '../components/enrolment.tsx';
import type { Own } from '../components/enrolment.tsx';
import { Field, Form } from '../components/field.tsx';
import { Link } from '../components/link.tsx';
import { Mails, Passwords } from '../components/mails.tsx';
import { Place, Places } from '../components/place.tsx';
import type { Page } from '../components/single.tsx';
import { recovering } from '../script/regain.ts';
import type { Recovering, State } from '../script/regain.ts';
import { begun } from '../script/steps.ts';
import type { Seen } from '../script/steps.ts';

const SAYS = {
    inside: 'Passkeys may not work inside another app. Open this page in your usual browser.',
    'password-only': 'This browser cannot make passkeys. Open this page in another browser, or use a password in the next step.',
    unsupported: 'This browser cannot make passkeys. Open this page in another browser.',
    cookieless: <>This page needs cookies, and this browser did not keep them. Allow cookies here, or use another browser. Then <Link to="/recover">start again</Link>. A recovery code that you sent already is used up, so take another. If none is left, ask the person who runs this service.</>,
    sending: 'Asking the service.',
    unmatched: 'That did not work. Check the name and the code, or use another code: each works once. After several wrong tries, wait an hour.',
    cancelled: 'No passkey was made. Check that this device has a screen lock and try again, or choose your phone when asked.',
    ended: <>This took too long, or was finished elsewhere. Sign in, or <Link to="/recover">start again</Link> with another code. If no code works, ask the person who runs this service.</>,
    unkept: <>This took too long, or was finished elsewhere. Delete the new passkey on your device, then sign in, or <Link to="/recover">start again</Link> with another code. If no code works, ask the person who runs this service.</>,
    unseen: <>Try to sign in, then make new recovery codes under Your account. If you cannot, <Link to="/recover">start again</Link>.</>,
    replaced: <>Another account was opened in this browser meanwhile, so nothing was set here. <Link to="/recover">Start again</Link> with another code.</>,
} satisfies Own<State, 'ready' | 'mailed'>;
const GROUPS = '24 letters and digits, in four groups.';
const WHOLE = 'The whole address, such as ada@example.com.';

const ByCode = ({ seen, regain }: { seen: Seen<State>; regain: Recovering['regain'] }) => {
    const [who, name] = useState('');
    const [code, type] = useState('');
    const [before, see] = useState(seen);
    if (before !== seen) {
        see(seen);
        if (!seen.keeps) type('');
    }
    const { wrong, going } = seen;
    return (
        <Section title="With a recovery code">
            <Form send={() => regain(who, code)}>
                <p>This uses the code up, so finish within 15 minutes.</p>
                <Field label="Username or email address" kind="username" wrong={wrong.includes('identifier')} value={who} type={name} />
                <Field label="Recovery code" kind="capitals" rule={GROUPS} wrong={wrong.includes('recovery-code') ? GROUPS : ''} value={code} type={type} />
                <Send busy={going}>Use this code</Send>
            </Form>
        </Section>
    );
};
const ByMail = ({ seen: { wrong, going }, mail }: { seen: Seen<State>; mail: Recovering['mail'] }) => {
    const [to, type] = useState('');
    return (
        <Section apart title="With a link by mail">
            <Form send={() => mail(to)}>
                <Field label="Email address" kind="own-email" rule={WHOLE} wrong={wrong.includes('email') ? WHOLE : ''} value={to} type={type} />
                <Send look="plain" busy={going}>Send me a link</Send>
            </Form>
        </Section>
    );
};

const Recover = ({ seen, acts }: { seen: Seen<State>; acts: Recovering }) => (
    <Places at={seen.view} moved={seen.moved}>
        <Enrolment seen={seen} words={SAYS} acts={acts}>
            <Place on={seen.view === 'start'}>
                <p>This is for a lost device<Passwords> or a forgotten password</Passwords>, and it signs you out here on all your devices.</p>
                <p>Is your passkey only on another device? Nothing is lost. <Link to="/login">Sign in</Link> here and scan the code with that device, or press “Set up another device” there, under Your account.</p>
                <ByCode seen={seen} regain={acts.regain} />
                <Mails><ByMail seen={seen} mail={acts.mail} /></Mails>
                <p>Does this not help? Ask the person who runs this service.</p>
            </Place>
            {seen.view === 'mailed' && <Section comes title="Look at your mail">
                <p>If an account has this address, a link is on its way and works for 15 minutes. Administrators get none: ask another administrator.</p>
                <p><Link button="quiet" to="/recover">Back</Link></p>
            </Section>}
        </Enrolment>
    </Places>
);

export const page: Page<Seen<State>, Recovering> = { first: begun('ready', 'start'), acts: recovering, draw: (seen, acts) => <Recover seen={seen} acts={acts} /> };
