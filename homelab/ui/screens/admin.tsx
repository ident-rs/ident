import { useState } from 'react';
import { Box, Facts, Line, Missing, Names, Value } from '../components/box.tsx';
import { Button, Choice, Send } from '../components/button.tsx';
import { Conflict, Kept } from '../components/conflict.tsx';
import { Dialog, Question } from '../components/dialog.tsx';
import { Either } from '../components/either.tsx';
import { Day, Field, Form, Pair, Whether } from '../components/field.tsx';
import { Frame } from '../components/frame.tsx';
import { Groups, Link } from '../components/link.tsx';
import { List, More } from '../components/list.tsx';
import { Mails } from '../components/mails.tsx';
import { Acting, Chosen } from '../components/many.tsx';
import { Past } from '../components/past.tsx';
import { Partly, Standing } from '../components/people.tsx';
import { Picker, PickOne } from '../components/picker.tsx';
import { Proof } from '../components/proof.tsx';
import { Prose } from '../components/prose.tsx';
import { Said } from '../components/said.tsx';
import { Leave, Save } from '../components/save.tsx';
import { State } from '../components/state.tsx';
import { Tabs } from '../components/tabs.tsx';
import { Writing } from '../components/writing.tsx';
import { WHO } from '../script/differs.ts';
import { nameOf } from '../script/entry.ts';
import { options, statusWord } from '../script/group.ts';
import type { Option } from '../script/group.ts';
import type { Line as Pasted } from '../script/invitees.ts';
import { MOST } from '../script/messages.ts';
import type { Message } from '../script/messages.ts';
import { day } from '../script/own.ts';
import { toldOf } from '../script/past.ts';
import { hashOf, hasJoined, isOver, LIST } from '../script/people.ts';
import type { Live, Part, Person } from '../script/people.ts';
import { backupSays, calledIn, canLink, differences, entered, follow, invitedWord, isTyped, KINDS, lastDay, listedOf, lockedWord, MANY, openHeld, personIn, questionOf, RULES, seenWord, sentWord, statusMore, textOf, titleOf, typedIn, underOf, wordOf, WORDS } from '../script/peopled.ts';
import type { Listed, Shown } from '../script/peopled.ts';
import { peopling } from '../script/peopling.ts';
import type { Presses } from '../script/peopling.ts';
import { fewOf } from '../script/regroup.ts';
import { counted } from '../script/told.ts';
import { time } from '../script/when.ts';

type Given = { shown: Shown; presses: Presses };
type About = Given & { one: Person };

const PERSON = { one: 'person', more: 'people' };
const NO_GROUP = 'No group has this name. New ones are made under Groups.';
const NOBODY = 'Nobody has this name.';
const personOptions = (people: readonly Person[]): Option[] => people.map(({ id, name, username }) => ({ id, name, small: username })).sort((a, b) => a.name.localeCompare(b.name));

const CopyGroups = ({ shown, presses, one, close }: About & { close: () => void }) => {
    const [from, pick] = useState('');
    const [wrong, tell] = useState('');
    const add = (): void => {
        if (from === '') return tell('Choose a person.');
        close();
        presses.copyFrom(from);
    };
    return (
        <Dialog title="Copy groups from a person" close={close}>
            <Form send={add}>
                <p>Their groups are added to those of {one.name}. No group is taken away, and nothing is saved yet.</p>
                <PickOne label="Person" kind={PERSON} options={personOptions(shown.people.filter(({ id }) => id !== one.id))} value={from} pick={(id) => { pick(id); tell(''); }} none={NOBODY} wrong={wrong} />
                <Choice><Button does={close}>Cancel</Button><Send>Add these groups</Send></Choice>
            </Form>
        </Dialog>
    );
};

const Saving = ({ shown, presses }: Given) => <Save on={typedIn(shown) !== null} why={follow(shown)} word={shown.over === null ? 'Save' : `Save mine over ${WHO.whose(shown.by)}`} busy={shown.working} undo={presses.undo} />;

const Access = ({ shown, presses, one }: About) => {
    const { draft, from, wrong, applications } = shown;
    const [copying, copy] = useState(false);
    const all = entered(one.groups, applications);
    return (
        <>
            <Form send={() => void presses.save()}>
                <Picker label="Groups" options={options(shown, draft.groups, from.groups)} picked={draft.groups} pick={(groups) => presses.type({ groups })} none={NO_GROUP} wrong={wrong['groups'] ?? ''} />
                <Button opens does={() => copy(true)}>Copy groups from a person</Button>
                {one.admin ? <p>An administrator has no last day.</p> : <Day label="Last day of access" hint="They can sign in until the end of that day. Without a day their access does not end." rule={RULES['day'] ?? ''} wrong={wrong['day'] ?? ''} value={draft.day} type={(day) => presses.type({ day })} />}
                {!one.admin && draft.day !== '' && <Button look="quiet" does={() => presses.type({ day: '' })}>No last day</Button>}
                <Saving shown={shown} presses={presses} />
            </Form>
            <h3>{hasJoined(one) ? 'Can enter' : 'Can enter, once they can sign in'}</h3>
            <List label={`What ${one.name} can enter`} rows={typeof applications === 'string' ? applications : all} id={({ row }) => row.id} text={({ row, by }) => `${row.application === null ? '' : nameOf(row.application)} ${by.join(' ')}`} under={({ by }) => `Through ${by.join(', ')}`}
                find="Filter by name or group" one="application" more="applications" empty="Can enter no application." again={() => void presses.load()}
                columns={[
                    { head: 'Name', sort: ({ row }) => (row.application === null ? '' : nameOf(row.application)), cell: ({ row }) => <Link to={`/applications#application=${row.id}`}>{row.application === null ? row.id : nameOf(row.application)}</Link> },
                    { head: 'Through', cell: ({ by }) => <Groups names={by} /> },
                ]} />
            {copying && <CopyGroups shown={shown} presses={presses} one={one} close={() => copy(false)} />}
        </>
    );
};

const openedWith = ({ method, passkey }: Live, { ways }: Person): string => {
    if (method === 'pair') return 'with a password and a code';
    const label = (ways === 'unread' ? null : ways)?.passkeys.find(({ id }) => id === passkey)?.label;
    return label === undefined ? 'with a passkey' : `with the passkey ${label}`;
};
const SignIn = ({ shown, presses, one }: About) => {
    const { live, working } = shown;
    const { ways } = one;
    const joined = hasJoined(one);
    const barred = canLink(one);
    const link = (delivery: 'mail' | 'copy'): void => void presses.link(delivery);
    return (
        <>
            {joined && (
                <>
                    <h3>Ways to sign in</h3>
                    {ways === null || ways === 'unread' ? <State is={ways ?? 'reading'} again={() => void presses.again()} /> : (
                        <>
                            <Names all={ways.passkeys} none="No passkey." each={({ label, added }) => <Line name={label} small={`A passkey, added ${day(added)}.`} />} />
                            <Facts short all={[{ name: 'Password and code', lines: [one.pair ? 'Set' : 'Not set'] }, { name: 'Recovery codes', lines: [ways.codes_left === 0 ? <Missing key="none">None left</Missing> : `${ways.codes_left} left`] }]} />
                        </>
                    )}
                </>
            )}
            <h3>{joined ? 'Recovery' : 'Invitation'}</h3>
            <p>{joined ? 'With a recovery link they set up a new way to sign in, get new recovery codes and are signed out elsewhere. Their older passkeys and password are removed, unless they keep them. ' : `${invitedWord(one)}. `}A new link ends the one before.</p>
            {barred !== '' ? <p>{barred}</p> : (
                <Choice>
                    {!joined && one.standing === 'pending' && <Mails><Button busy={working} does={() => link('mail')}>Send again by mail</Button></Mails>}
                    <Button busy={working} does={() => link('copy')}>{joined ? 'Make a recovery link' : 'Make an invitation link'}</Button>
                </Choice>
            )}
            {joined && (
                <>
                    <h3>Signed in</h3>
                    {typeof live === 'string' ? <State is={live} again={() => void presses.again()} /> : (
                        <Names all={live} none="Nowhere." each={(there) => <Line name={there.browser} small={`Since ${time(there.created)}, ${openedWith(there, one)}. Last here ${day(there.last_seen)}.`}><Button opens busy={working} about={there.browser} does={() => presses.ask('there', there.id)}>Sign out there</Button></Line>} />
                    )}
                    <Choice><Button opens busy={working} does={() => presses.ask('out')}>Sign out everywhere</Button></Choice>
                </>
            )}
        </>
    );
};

const History = ({ shown, presses, one }: About) => {
    const { past, older, working } = shown;
    const log = <Box><Past of={{ person: one.id }} small={one.admin ? 'What administrators did to this account, and what this one did.' : 'What administrators did to this account.'} /></Box>;
    if (typeof past === 'string') return <>{log}<State is={past} again={() => void presses.past()} /></>;
    return (
        <>
            {log}
            <Names all={past.map((entry, n) => ({ id: String(n), ...toldOf(entry, one.id, (id) => calledIn(shown, id)) }))} none="Nothing here yet." each={({ text, small }) => <Line name={text} small={small} />} />
            {one.admin && <p>What an administrator does is noted before it is done, so it says Asked to.</p>}
            {past.length > 0 && <More on={older !== null} end="There is nothing older." busy={working} does={() => void presses.past(true)} />}
        </>
    );
};

const PROOFS = { mailed: 'By a link sent to it.', vouched: 'By an administrator.', none: 'Confirm it if you know that it is theirs.' } as const;
const Account = ({ shown, presses, one }: About) => {
    const { draft, from, wrong, working } = shown;
    const off = one.standing === 'disabled';
    return (
        <>
            <Form send={() => void presses.save()}>
                <Field label="Name" kind="text" rule={RULES['name'] ?? ''} wrong={wrong['name'] ?? ''} value={draft.name} type={(name) => presses.type({ name })} />
                <Field label="Email address" kind="email" rule={RULES['email'] ?? ''} wrong={wrong['email'] ?? ''} value={draft.email} type={(email) => presses.type({ email })} />
                {draft.email.trim() !== from.email && <Whether label="I know that this address is theirs" small="Else it is not confirmed until they open a link sent to it." on={draft.vouched} turn={(vouched) => presses.type({ vouched })} />}
                <Saving shown={shown} presses={presses} />
            </Form>
            <Box>
                <Value name="Account id. The logs name a person by it." value={one.id} copy={(_, text) => void presses.copy('The account id', text)} />
                <Line name={one.proof === 'none' ? 'Address not confirmed' : 'Address confirmed'} small={PROOFS[one.proof]}>{one.proof === 'none' && <Button busy={working} does={() => void presses.now('vouch')}>Confirm</Button>}</Line>
                <Line name={one.admin ? 'Administrator' : 'Member'} small={one.admin ? 'They can change every person, service and application.' : 'They cannot open these pages.'}><Button opens busy={working} does={() => presses.ask('role')}>{one.admin ? 'Make member' : 'Make administrator'}</Button></Line>
                <Line name={off ? 'Sign-in is off' : 'Sign-in is on'} small={off ? 'They cannot sign in until you turn it on.' : 'They keep their account if you turn it off.'}>{off ? <Button busy={working} does={() => void presses.now('on')}>Turn on</Button> : <Button opens look="away" busy={working} does={() => presses.ask('off')}>Turn off</Button>}</Line>
                <Line name="Delete the account" small="This cannot be undone."><Button opens look="away" busy={working} does={() => presses.ask('delete')}>Delete</Button></Line>
            </Box>
        </>
    );
};

const PARTS: readonly { id: Part; name: string }[] = [{ id: 'access', name: 'Access' }, { id: 'sign-in', name: 'Sign-in' }, { id: 'history', name: 'History' }, { id: 'account', name: 'Account' }];

const Opened = ({ shown, presses, one }: About) => {
    const { link, live, part, theirs, over, by, met, working, me } = shown;
    const joined = hasJoined(one);
    const more = statusMore(one);
    const locked = lockedWord(one);
    const signedIn = live === 'reading' ? 'Reading' : live === 'unread' ? 'Could not be read' : live.length === 0 ? 'Nowhere' : `In ${counted(live.length, 'place', 'places')}`;
    return (
        <>
            {one.id === me?.id && <p><Missing>{WORDS.own}</Missing></p>}
            {theirs !== null && <Conflict thing="person" by={by} all={differences(shown, theirs)} met={met} busy={working} keep={presses.keep} discard={presses.discard} />}
            {over !== null && <Kept by={by} took={over.took} left={differences(shown, over.theirs)} />}
            {link !== '' && <Box><Value name={`The link. It works once, for ${joined ? 'one day' : 'seven days'}, and is shown only now.`} value={link} copy={(_, text) => void presses.copy('The link', text)} /></Box>}
            {one.held && <Box><Line name="A restore holds this account" small={one.standing === 'disabled' ? WORDS.off : joined ? 'They cannot sign in until you open it. Open it when you are sure that they still have what they sign in with, and that nobody else has it.' : 'They have no way to sign in yet. Open it, then make a new link under Sign-in.'}>{one.standing !== 'disabled' && <Button busy={working} does={() => void presses.now('open')}>Open</Button>}</Line></Box>}
            {locked !== '' && <p><Missing>{locked}</Missing></p>}
            <Facts short all={[
                { name: 'Status', lines: [<Standing key="status" one={one} />, ...(more === '' ? [] : [more])] },
                ...(one.held && one.standing !== 'disabled' ? [{ name: 'Once open', lines: [statusWord({ ...one, held: false })] }] : []),
                { name: 'Role', lines: [one.admin ? 'Administrator' : 'Member'] },
                ...(joined ? [{ name: 'Last here', lines: [seenWord(one)] }, { name: 'Signed in', lines: [signedIn] }] : []),
                ...(one.end === null ? [] : [{ name: isOver(one) ? 'Access ended' : 'Access ends', lines: [lastDay(one.end)] }]),
            ]} />
            <Tabs label={one.name} all={PARTS} value={part} turn={presses.turn}>
                {part === 'access' && <Access shown={shown} presses={presses} one={one} />}
                {part === 'sign-in' && <SignIn shown={shown} presses={presses} one={one} />}
                {part === 'history' && <History shown={shown} presses={presses} one={one} />}
                {part === 'account' && <Account shown={shown} presses={presses} one={one} />}
            </Tabs>
        </>
    );
};

/** An entry without a person: what can be done about it. */
const Lost = ({ shown, presses, row }: Given & { row: Listed }) => (row.read === 'missing'
    ? <><p><Missing>{WORDS.cut}</Missing></p><Choice><Button opens look="away" busy={shown.working} does={() => presses.ask('delete')}>Delete</Button></Choice></>
    : <State is="unread" again={() => void presses.load()} />);

const InviteForm = ({ shown, presses, mails }: Given & { mails: boolean }) => {
    const { newcomer, wrong, working } = shown;
    return (
        <Form send={() => void presses.invite(mails ? 'mail' : 'copy')}>
            <Pair>
                <Field label="Name" kind="text" rule={RULES['in-name'] ?? ''} wrong={wrong['in-name'] ?? ''} value={newcomer.name} type={(name) => presses.fill({ name })} />
                <Field label="Email address" kind="email" rule={RULES['in-email'] ?? ''} wrong={wrong['in-email'] ?? ''} value={newcomer.email} type={(email) => presses.fill({ email })} />
            </Pair>
            <Field label="Username" kind="name" rule={RULES['in-username'] ?? ''} wrong={wrong['in-username'] ?? ''} value={newcomer.username} type={(username) => presses.fill({ username })} />
            <Picker label="Groups" options={options(shown, newcomer.groups)} picked={newcomer.groups} pick={(groups) => presses.fill({ groups })} none={NO_GROUP} wrong={wrong['in-groups'] ?? ''} />
            {!newcomer.admin && <Day label="Last day of access" hint="Without a day their access does not end." rule={RULES['in-day'] ?? ''} wrong={wrong['in-day'] ?? ''} value={newcomer.day} type={(day) => presses.fill({ day })} />}
            <Whether label="I know that this address is theirs" small="Else it is not confirmed until they open a link sent to it." on={newcomer.vouched} turn={(vouched) => presses.fill({ vouched })} />
            <Whether label="Administrator" small="They can change every person, service and application, and have no last day." on={newcomer.admin} turn={(admin) => presses.fill({ admin })} />
            <p>The link in the invitation works once, for seven days.</p>
            <Choice>{mails && <Button busy={working} does={() => void presses.invite('copy')}>Make a link</Button>}<Send busy={working}>{mails ? 'Send by mail' : 'Make a link'}</Send></Choice>
        </Form>
    );
};
const InviteOne = (given: Given) => <Mails none={<InviteForm shown={given.shown} presses={given.presses} mails={false} />}><InviteForm shown={given.shown} presses={given.presses} mails /></Mails>;

const Checked = ({ lines, groups, presses, busy }: { lines: readonly Pasted[]; groups: readonly string[]; presses: Presses; busy: boolean }) => {
    const good = lines.filter(({ fault }) => fault === '').length;
    const groupsOf = (line: Pasted): string[] => [...new Set([...line.groups, ...groups])].sort();
    const result = ({ fault }: Pasted): string => (fault === '' ? 'Can be sent' : `Left out: ${fault}`);
    return (
        <>
            <h3>{good} of {counted(lines.length, 'line', 'lines')} can be sent</h3>
            <p>Nothing is sent yet. A username cannot be changed later, so look at each.{good < lines.length && ' Lines with a fault are left out, unless you correct them above and check again.'}</p>
            <List label="The list, checked" rows={lines} id={({ n }) => String(n)} text={({ name, username, email }) => `${name} ${username} ${email}`} under={(line) => `Line ${line.n}. ${groupsOf(line).join(', ') || 'No group'}. ${result(line)}`}
                find="Filter by name" one="line" more="lines" empty="" again={presses.check}
                columns={[
                    { head: 'Person', cell: ({ name, username, email }) => <>{name || email}<small><code>{username}</code> {email}</small></> },
                    { head: 'Line', sort: ({ n }) => String(n), cell: ({ n }) => String(n) },
                    { head: 'Groups', cell: (line) => <Groups names={groupsOf(line)} /> },
                    { head: 'Result', sort: result, cell: (line) => (line.fault === '' ? result(line) : <Missing>{result(line)}</Missing>) },
                ]} />
            {good > 0 && <Choice><Button look="main" busy={busy} does={() => void presses.sendAll()}>Send {counted(good, 'invitation', 'invitations')}</Button></Choice>}
        </>
    );
};
const InviteMany = ({ shown, presses }: Given) => {
    const { pasted: { text, groups, lines }, wrong, working } = shown;
    return (
        <Mails none={<p>This service sends no mail. Invite one person at a time, and give them the link yourself.</p>}>
            <Form send={presses.check}>
                <Field label="List of people" kind="list" hint="One line for each person: name, email, username, groups. Paste it from a spreadsheet, or type it with commas. Username and groups may be left out; several groups have a blank between them." wrong={wrong['list'] ?? ''} value={text} type={(text) => presses.paste({ text })} />
                <Picker label="Groups for everybody in the list" options={options(shown, groups)} picked={groups} pick={(groups) => presses.paste({ groups })} none={NO_GROUP} />
                <p>Each address counts as confirmed, so paste only those that you know.</p>
                <Choice><Send look={lines === null ? 'main' : 'plain'} busy={working}>Check the list</Send></Choice>
            </Form>
            {lines !== null && <Checked lines={lines} groups={groups} presses={presses} busy={working} />}
        </Mails>
    );
};
const Inviting = ({ shown, presses }: Given) => (
    <Tabs label="Whom to invite" all={[{ id: 'one', name: 'One person' }, { id: 'many', name: 'A list of people' }]} value={shown.pasting ? 'many' : 'one'} turn={(to) => presses.pasting(to === 'many')}>
        {shown.pasting ? <InviteMany shown={shown} presses={presses} /> : <InviteOne shown={shown} presses={presses} />}
    </Tabs>
);

const Messages = ({ shown, presses }: Given) => {
    const { message, messages, people, wrong, working } = shown;
    const again = (): void => void presses.again();
    const full = typeof messages !== 'string' && messages.length >= MOST;
    return (
        <>
            <Form send={() => void presses.send()}>
                <p>It shows on their Services page until they dismiss it, you remove it or its last day is over. No mail is sent. Every administrator can read it.</p>
                <Either label="To" value={message.to} pick={(to) => presses.write({ to })} options={[{ id: 'everybody', name: 'Everybody' }, { id: 'some', name: 'Groups and people' }]} />
                {message.to === 'some' && (
                    <>
                        <Picker label="Groups" options={options(shown, message.groups)} picked={message.groups} pick={(groups) => presses.write({ groups })} none="No group has this name." wrong={wrong['m-to'] ?? ''} />
                        <Picker label="People" kind={PERSON} options={personOptions(people)} picked={message.people} pick={(people) => presses.write({ people })} none={NOBODY} />
                    </>
                )}
                <Writing id="m-text" label="Message" form="message" most={500} rule={RULES['m-text'] ?? ''} heading="h3" value={message.text} type={(text) => presses.write({ text })} wrong={'m-text' in wrong} settles={presses.settles} />
                <Day label="Last day" hint="Without a day it stays until you remove it." rule={RULES['m-day'] ?? ''} wrong={wrong['m-day'] ?? ''} value={message.day} type={(day) => presses.write({ day })} />
                {full ? <p><Missing>{WORDS.crowded}</Missing></p> : <Choice><Send busy={working}>Send</Send></Choice>}
            </Form>
            <h3>Sent</h3>
            {typeof messages === 'string' ? <State is={messages} again={again} /> : (
                <Names all={messages} none="Nothing sent." each={(one: Message) => <Line name={<Prose text={one.text} />} small={sentWord(shown, one)}><Button opens look="away" busy={working} about={`the message ${sentWord(shown, one)}`} does={() => presses.ask('remove', one.id)}>Remove</Button></Line>} />
            )}
        </>
    );
};

const Held = ({ shown, presses }: Given) => {
    const all = openHeld(shown);
    return all.length === 0 ? null : <Box><Line name={`A restore holds ${counted(all.length, 'account', 'accounts')}`} small="They cannot sign in until you open them."><Button opens busy={shown.working} does={() => presses.gather('open')}>Open all</Button></Line></Box>;
};
const All = ({ shown, presses }: Given) => {
    const { is, place, partly, working, backup } = shown;
    const again = (): void => void presses.load();
    if (is !== 'ready' && is !== 'loading') return <State is={is} again={again} reference={shown.reference} />;
    const rows = listedOf(shown);
    const chosen = rows.filter(({ id }) => shown.chosen.includes(id)).map(({ id }) => id);
    return (
        <>
            {partly && <Partly again={again} />}
            <Held shown={shown} presses={presses} />
            <List kept label="List of people" rows={is === 'loading' ? 'reading' : rows} id={({ id }) => id} text={textOf} under={underOf} find="Name, username, email or group" one="person" more="people" whole={!partly} again={again} empty="There is nobody yet."
                note={backupSays(backup)} kinds={KINDS}
                ticks={{ name: titleOf, chosen, choose: presses.choose, busy: working, bar: (hidden) => (
                    <Chosen one="person" more="people" n={chosen.length} hidden={hidden} nothing="Choose nobody" none={() => presses.choose([])}>
                        <Button opens busy={working} does={() => presses.gather('groups')}>Groups</Button>
                        <Button opens busy={working} does={() => presses.gather('day')}>Last day</Button>
                        <Button opens busy={working} does={() => presses.gather('off')}>Turn off</Button>
                        <Button opens busy={working} does={() => presses.gather('out')}>Sign out</Button>
                    </Chosen>
                ) }}
                columns={[
                    { head: 'Name', sort: titleOf, cell: (row) => <><Link to={hashOf({ at: 'person', id: row.id })} here={row.id === place.id}>{titleOf(row)}</Link>{row.person !== null && <small>{row.person.email}</small>}</> },
                    { head: 'Groups and role', cell: ({ person }) => person !== null && <>{person.groups.length === 0 ? 'No group' : <Groups names={person.groups} />}{person.admin && <small>Administrator</small>}</> },
                    { head: 'Status', sort: wordOf, cell: (row) => (row.person === null ? <Missing>{wordOf(row)}</Missing> : <><Standing one={row.person} />{statusMore(row.person) !== '' && <small>{statusMore(row.person)}</small>}</>) },
                    // one that is not known goes before all others
                    { head: 'Last here', sort: ({ person }) => String(person?.seen ?? 0), cell: ({ person }) => person !== null && hasJoined(person) && seenWord(person) },
                ]} />
        </>
    );
};

const Many = ({ shown, presses }: Given) => {
    const { many, working } = shown;
    const [wrong, tell] = useState('');
    if (many === null) return null;
    const { act, all, is, waits, groups, how, never } = many;
    const words = MANY[act];
    const n = counted(all.length, 'person', 'people');
    const done = all.filter((one) => one.is === 'done').length;
    const start = (): void => {
        tell(act === 'day' && !never ? 'Choose a day, today or later.' : '');
        void presses.start();
    };
    return (
        <Acting title={words.title(n)} over={words.over(done, n)} act={words.act(n)} all={all} is={is} waits={waits} can={act !== 'groups' || groups.length > 0} busy={working} start={start} stop={presses.stop} close={presses.close}>
            <p>{fewOf(all)}</p>
            {act === 'groups' && (
                <>
                    <Either label="What to do with the groups" value={how} pick={(how) => presses.change({ how })} options={[{ id: 'add', name: 'Add them to the people' }, { id: 'remove', name: 'Take them out of the people' }]} />
                    <Picker label="Groups" options={options(shown, groups)} picked={groups} pick={(groups) => presses.change({ groups })} none={NO_GROUP} />
                </>
            )}
            {act === 'day' && (
                <>
                    {!never && <Day label="Last day of access" rule="Today or later." wrong={wrong} value={many.day} type={(day) => { tell(''); presses.change({ day }); }} />}
                    <Whether label="No last day" on={never} turn={(never) => { tell(''); presses.change({ never }); }} />
                </>
            )}
            <p>{words.says}</p>
        </Acting>
    );
};

const Asked = ({ shown, presses }: Given) => {
    const question = questionOf(shown);
    return question === null ? null : <Question title={question.title} act={question.act} does={() => void presses.act()} close={presses.close}>{question.says.map((one) => <p key={one}>{one}</p>)}</Question>;
};

const openedOf = ({ shown, presses }: Given) => {
    const { place, lost } = shown;
    if (shown.is !== 'ready' || place.at === 'list') return null;
    const common = { back: hashOf(LIST), at: hashOf(place) };
    if (place.at === 'invite') return { ...common, title: 'Invite', children: <Inviting shown={shown} presses={presses} /> };
    if (place.at === 'messages') return { ...common, title: 'Messages', children: <Messages shown={shown} presses={presses} /> };
    const one = personIn(shown);
    if (one !== undefined) return { ...common, title: one.name, id: one.username, beside: one.email, logo: null, children: <Opened key={common.at} shown={shown} presses={presses} one={one} /> };
    const row = lost.find(({ id }) => id === place.id);
    return { ...common, title: row === undefined ? 'This person is not here' : titleOf(row), children: row === undefined ? <p>{WORDS.missing}</p> : <Lost shown={shown} presses={presses} row={row} /> };
};

const People = ({ shown, presses }: Given) => (
    <>
        <Frame label="List of people" acts={shown.is === 'ready' && <Choice><Link button="plain" to="#messages">Messages</Link><Link button to="#invite">Invite</Link></Choice>} list={<All shown={shown} presses={presses} />} opened={openedOf({ shown, presses })} />
        {shown.proof === null && <Asked shown={shown} presses={presses} />}
        {shown.proof === null && <Many key={shown.many === null ? '' : shown.many.act} shown={shown} presses={presses} />}
        <Leave holds={isTyped(shown) ? 'typed' : shown.link !== '' ? 'link' : null} asked={shown.asks?.act === 'leave'} stay={presses.close} go={() => void presses.act()} />
        {shown.proof !== null && shown.me !== null && <Proof within={Dialog} me={shown.me} says={shown.proof} strict={shown.strict} prove={(typed) => void presses.prove(typed)} no={presses.no} />}
        <Said said={shown.said} again={() => void presses.load()} />
    </>
);

export const page = { path: '/admin', acts: peopling, draw: (shown: Shown, presses: Presses) => <People shown={shown} presses={presses} /> };
