import { useState } from 'react';
import { Box, Client, Facts, Line, Lines, Section } from '../components/box.tsx';
import { Button, Choice, Send } from '../components/button.tsx';
import { Dialog, Question } from '../components/dialog.tsx';
import { Field, Form, Fresh, InPlace } from '../components/field.tsx';
import { Passwords } from '../components/mails.tsx';
import { Codes, Handed, Key } from '../components/once.tsx';
import { Place } from '../components/place.tsx';
import { Proof } from '../components/proof.tsx';
import { Tell } from '../components/said.tsx';
import type { Page } from '../components/start.tsx';
import { State } from '../components/state.tsx';
import { Here } from '../components/words.tsx';
import { calledOf, clock, day, lastOf, openedBy, usedHere } from '../script/own.ts';
import type { Action, Opened, Own } from '../script/own.ts';
import { owning } from '../script/owned.ts';
import type { Presses, Seen } from '../script/owned.ts';
import { called } from '../script/resume.ts';

const LINE = '1 to 64 characters.';
const LENGTH = 'At least 12 characters, at most 128.';
type Given = { seen: Seen; own: Own; presses: Presses };
/** What an action is about, to tell several alike apart. */
type Asked<K extends Action['does']> = Extract<Action, { does: K }>;

/** A question, for each action that asks one. The name of a passkey is typed in its own. */
const ASKS = {
    remove: { act: 'Remove', title: ({ label }: Asked<'remove'>) => <>Remove the passkey <strong>{label}</strong>?</>, text: 'It stops working for good, and other browsers that signed in with it are signed out. Applications opened there may stay signed in.' },
    unpair: { act: 'Remove', title: () => 'Remove the password?', text: 'It stops working for good, and other browsers that signed in with it are signed out. Applications opened there may stay signed in.' },
    codes: { act: 'Make new codes', title: () => 'Make new recovery codes?', text: 'The codes you have now stop working.' },
    end: { act: 'End', title: ({ label, since }: Asked<'end'>) => <>End the session in <strong>{label}</strong>, signed in {since}?</>, text: 'Applications opened there may stay signed in.' },
    others: { act: 'End all others', title: () => 'End all other sessions?', text: <>Applications opened there may stay signed in. Devices signed in with a code stay so too: <strong>End all, here too</strong> stops them.</> },
    all: { act: 'End all', title: () => 'End all sessions?', text: 'You are signed out here too, and applications lose their access.' },
    revoke: { act: 'Withdraw', title: (of: Asked<'revoke'>) => <>Withdraw what you allowed <Client strong of={of} />?</>, text: <>The application may stay signed in, for up to 30 days unless that was changed here. <strong>End all, here too</strong> stops it from getting new access.</> },
};

const Renaming = ({ seen: { told, going, wrong }, presses, now }: { seen: Seen; presses: Presses; now: { label: string; name: string } }) => {
    const [to, type] = useState(now.label);
    return (
        <Dialog title={<>Rename the passkey <strong>{now.name}</strong></>} close={presses.no}>
            <Form send={() => void presses.yes(to)}>
                <Here told={told} />
                <Field label="New name" kind="line" rule={LINE} wrong={wrong === 'to' ? LINE : ''} value={to} type={type} />
                <Choice><Button busy={going} does={presses.no}>Cancel</Button><Send busy={going}>Rename</Send></Choice>
            </Form>
        </Dialog>
    );
};
const Ask = ({ seen, presses, of }: { seen: Seen; presses: Presses; of: Action }) => {
    const { own, told, going } = seen;
    if (of.does === 'rename') return <Renaming key={of.id} seen={seen} presses={presses} now={{ name: of.label, label: own?.passkeys.find(({ id }) => id === of.id)?.label ?? of.label }} />;
    if (of.does === 'name' || of.does === 'add' || of.does === 'pair' || of.does === 'confirm' || of.does === 'device') return null;
    const { act, text } = ASKS[of.does];
    const title = of.does === 'remove' ? ASKS.remove.title(of) : of.does === 'end' ? ASKS.end.title(of) : of.does === 'revoke' ? ASKS.revoke.title(of) : ASKS[of.does].title();
    return (
        <Question title={title} act={act} look={of.does === 'codes' ? 'main' : 'away'} busy={going} does={() => void presses.yes('')} close={presses.no}>
            {of.does === 'remove' && usedHere(own, of.id) && <p><strong>This is the one you signed in with here.</strong></p>}
            <p>{text}</p>
            <Here told={told} />
        </Question>
    );
};

const Passkeys = ({ seen, own, presses }: Given) => {
    const { going, wrong } = seen;
    const [label, type] = useState('');
    const [before, see] = useState(seen);
    if (before !== seen) {
        see(seen);
        if (seen.state === 'added' && before.state !== 'added') type('');
    }
    const names = calledOf(own.passkeys);
    return (
        <Section rests title="Passkeys" notes={['Keep one on a second device, in case you lose the first.']}>
            <Lines all={own.passkeys.map(({ id, label: bare, added }) => {
                const { name, twin } = names.get(id) ?? { name: bare, twin: false };
                const last = twin ? lastOf(own, id) : undefined;
                return {
                    id,
                    name: <>{name}{usedHere(own, id) && ', used here'}</>,
                    small: <>Added {twin ? `${day(added)}, ${clock(added)}` : day(added)}{last && `. Signed in: ${last.browser}, last seen ${day(last.last_seen)}`}</>,
                    acts: <Choice><Button opens about={name} busy={going} does={() => presses.act({ does: 'rename', id, label: name, to: '' })}>Rename</Button><Button opens look="away" about={name} busy={going} does={() => presses.act({ does: 'remove', id, label: name })}>Remove</Button></Choice>,
                };
            })} />
            <Box><Line name="A phone, tablet or another computer" small="Scan a code or open a link there. You stay signed in here."><Button opens busy={going} does={() => presses.act({ does: 'device' })}>Set up another device</Button></Line></Box>
            <Form send={() => presses.act({ does: 'add', label })}>
                <Field label="Name of a new passkey" kind="line" rule={LINE} wrong={wrong === 'label' ? LINE : ''} value={label} type={type} beside={<Send busy={going}>Add a passkey</Send>} />
            </Form>
        </Section>
    );
};
const Password = ({ seen, own, presses }: Given) => {
    const { going, wrong } = seen;
    const [password, type] = useState('');
    const [before, see] = useState(seen);
    if (before !== seen) {
        see(seen);
        if (!seen.keeps) type('');
    }
    return (
        <Section title="Password">
            {own.pair && <Box><Line name="Password and one-time codes"><Button opens look="away" about="the password" busy={going} does={() => presses.act({ does: 'unpair' })}>Remove</Button></Line></Box>}
            <Passwords>
                <Form send={() => presses.act({ does: 'pair', password })}>
                    <p>{own.pair ? 'A new password replaces this one and its key in your authenticator app, and ends the other sessions that this one opened.' : 'You also need an authenticator app, for one-time codes.'}</p>
                    <Fresh label="New password" rule={LENGTH} wrong={wrong === 'password' ? LENGTH : ''} busy={going} value={password} type={type}>
                        <Send look="plain" busy={going}>Set the password</Send>
                    </Fresh>
                </Form>
            </Passwords>
        </Section>
    );
};
const withOf = (one: Opened, own: Own, label: string): string => {
    const by = openedBy(one, own.passkeys);
    return by === 'named' ? `the passkey ${label}` : by === 'gone' ? 'a passkey you removed' : by === 'passkey' ? 'a passkey' : 'a password';
};
const Sessions = ({ seen: { going }, own, presses }: Given) => {
    const names = calledOf(own.passkeys);
    return (
        <Section title="Where you are signed in">
            <Lines all={own.sessions.map((one) => {
                const { id, created, last_seen, browser, passkey, current } = one;
                const since = day(created);
                return {
                    id,
                    name: <>{browser}{current && ', this one'}</>,
                    small: <>Signed in {since} with {withOf(one, own, names.get(passkey)?.name ?? '')}{!current && `, last used ${day(last_seen)}`}</>,
                    acts: !current && <Button opens look="away" about={`the session in ${browser}, signed in ${since}`} busy={going} does={() => presses.act({ does: 'end', id, label: browser, since })}>End</Button>,
                };
            })} />
            <Choice>
                {own.sessions.length > 1 && <Button opens look="away" busy={going} does={() => presses.act({ does: 'others' })}>End all others</Button>}
                <Button opens look="away" busy={going} does={() => presses.act({ does: 'all' })}>End all, here too</Button>
            </Choice>
        </Section>
    );
};
const Allowed = ({ seen: { going }, own, presses }: Given) => (
    <Section title="Applications you allowed">
        <Lines all={own.consents.map(({ id, client_id, client_name, resource, expires }) => {
            const of = called(client_id, client_name);
            return {
                id,
                name: <><Client of={of} />{resource !== '' && ` for ${resource}`}</>,
                small: `Until ${day(expires)}`,
                acts: <Button opens look="away" about={<>what you allowed <Client of={{ ...of, beside: '' }} /></>} busy={going} does={() => presses.act({ does: 'revoke', id, ...of })}>Withdraw</Button>,
            };
        })} />
    </Section>
);

const Everything = ({ seen, own, presses }: Given) => {
    const { going, wrong, state } = seen;
    const { name, username, email, end, codes_left, codes_made } = own;
    return (
        <Place>
            <Facts short all={[
                { name: 'Name', lines: [<InPlace key={own.id} label="Name" about="your name" rule={LINE} wrong={wrong === 'name'} busy={going} value={name} saved={state === 'named'} save={(to) => presses.act({ does: 'name', name: to })} />] },
                { name: 'Username', lines: [<code>{username}</code>] },
                { name: 'Email address', lines: [email] },
                ...(end === null ? [] : [{ name: 'Last day of access', lines: [day(end - 1)] }]),
            ]} />
            <Passkeys seen={seen} own={own} presses={presses} />
            {own.pair ? <Password seen={seen} own={own} presses={presses} /> : <Passwords><Password seen={seen} own={own} presses={presses} /></Passwords>}
            <Sessions seen={seen} own={own} presses={presses} />
            <Section title="Recovery codes" notes={['If you lose your device, one of these lets you back in.']}>
                <Box><Line name={`${codes_left} left${codes_made === null ? '' : `, made ${day(codes_made)}, ${clock(codes_made)}`}`}><Button opens busy={going} does={() => presses.act({ does: 'codes' })}>Make new codes</Button></Line></Box>
            </Section>
            {own.consents.length > 0 && <Allowed seen={seen} own={own} presses={presses} />}
            <Section title="What administrators see" notes={[
                'They can see when you were last here, your passkeys, when and in which browser you signed in, and what happened in your account over the last year, but not which applications you use, except one you let in on a device with its code and one that could not be told that you signed out.',
                'What an administrator does with your account is noted, with your username and what was changed, and every administrator can read it. It is kept for a year, also if your account is deleted.',
            ]} />
        </Place>
    );
};

const Account = ({ seen, presses }: { seen: Seen; presses: Presses }) => {
    const { view, under, own, asked, once, told, wrong, going, keeps } = seen;
    const over = view !== under;
    const late = under === 'none' && told?.is === 'working';
    const { no } = presses;
    return (
        <>
            <Tell told={over || late ? null : told} field={wrong !== undefined} />
            {late && <State is="reading" again={() => void presses.load()} />}
            {under === 'account' && own !== null && <Everything seen={seen} own={own} presses={presses} />}
            {under === 'again' && <Place><Section rests title="Your account cannot be shown"><Button busy={going} does={() => void presses.load()}>Read again</Button></Section></Place>}
            {view === 'ask' && asked !== null && <Ask seen={seen} presses={presses} of={asked} />}
            {view === 'proof' && <Proof within={Dialog} me={{ passkey: (own?.passkeys.length ?? 0) > 0, pair: own?.pair ?? false }} says={told} busy={going} wrong={wrong === 'own-password' ? 'password' : wrong === 'own-code' ? 'code' : undefined} keeps={keeps} prove={(typed) => void presses.prove(typed)} no={no} />}
            {view === 'key' && <Key within={Dialog} secret={once} told={told} busy={going} wrong={wrong === 'otp'} keeps={keeps} copy={(key) => presses.copy('key', key)} send={(code) => void presses.confirm(code)} no={no} />}
            {view === 'device' && <Handed within={Dialog} link={once.link} told={told} busy={going} copy={(address) => presses.copy('link', address)} done={() => void presses.load()} no={no} />}
            {view === 'codes' && <Codes within={Dialog} codes={once.codes} username={own?.username ?? ''} told={told} busy={going} copy={(text) => presses.copy('codes', text)} kept={() => void presses.load()} />}
        </>
    );
};

export const page: Page<Seen, Presses> = { path: '/account', acts: owning, draw: (seen, presses) => <Account seen={seen} presses={presses} /> };
