import { Box, Facts, Fold, Line, Missing, Repeating, Value } from '../components/box.tsx';
import { Button } from '../components/button.tsx';
import { Conflict, Kept } from '../components/conflict.tsx';
import { Dialog, Question } from '../components/dialog.tsx';
import { Either } from '../components/either.tsx';
import { Field, Form, Group, Select, Whether } from '../components/field.tsx';
import { Frame } from '../components/frame.tsx';
import { Groups, Link } from '../components/link.tsx';
import { List } from '../components/list.tsx';
import { Chosen, Regroup } from '../components/many.tsx';
import { Past } from '../components/past.tsx';
import { Partly, People, Untold } from '../components/people.tsx';
import { Picker } from '../components/picker.tsx';
import { Proof } from '../components/proof.tsx';
import { Said } from '../components/said.tsx';
import { Entered, Leave, Save } from '../components/save.tsx';
import { State } from '../components/state.tsx';
import { entering, through } from '../script/access.ts';
import { beginsAnew, differences, follow, holdsSecret, isFolded, isTyped, losing, manyFollow, mends, METHODS, rowOf, RULES, settingsOf, titleOf, underOf, waits, WORDS } from '../script/applied.ts';
import type { Shown } from '../script/applied.ts';
import { connecting } from '../script/connect.ts';
import type { Presses } from '../script/connect.ts';
import { WHO } from '../script/differs.ts';
import { hashOf, LIST, NEW, stepsOf } from '../script/entry.ts';
import type { Draft, Row } from '../script/entry.ts';
import { GROUP_RULE, options } from '../script/group.ts';

type Given = { shown: Shown; presses: Presses };

/** What its own settings want, with the secret as long as that is shown. */
const Enter = ({ shown: { made, issuer }, presses, client_id, name }: Given & { client_id: string; name: string }) => {
    const copy = (what: string, text: string): void => void presses.copy(what, text);
    const secret = made?.secret ?? '';
    return (
        <>
            {secret !== '' && <p>The client secret is shown only now, so enter it before you go on.{made?.again && ' The one before does not work any more.'}</p>}
            <Box>
                <Value name="Client ID" value={client_id} copy={copy} />
                {secret !== '' && <Value name="Client secret" value={secret} copy={copy} />}
                <Value name="Issuer, the address of this service" value={issuer} copy={copy} />
                <Value name="Discovery address, if it asks for one" value={`${issuer}/.well-known/openid-configuration`} copy={copy} />
            </Box>
            {made !== null && made.ready !== null && (
                <>
                    <h3>What to do in {name}</h3>
                    <ul>{stepsOf(made.ready.steps, made.address, issuer).map((step, n) => <li key={n}>{step.map(({ text, code }, n) => (code ? <code key={n}>{text}</code> : text))}</li>)}</ul>
                    {!made.ready.tried && <p>This is from its manual. Nobody has reported yet that it works.</p>}
                </>
            )}
            {made !== null && !made.again && <p>For a tile on the home page, add it under <Link to="/services#new">Edit services</Link> as well.</p>}
            {secret !== '' && <Entered does={presses.forget} />}
        </>
    );
};

const Basics = ({ shown, presses }: Given) => {
    const { draft, wrong } = shown;
    return (
        <>
            <Field label="Name" kind="text" rule={RULES['name'] ?? ''} wrong={wrong['name'] ?? ''} value={draft.name} type={(name) => presses.type({ name })} />
            <Field label="Redirect addresses" kind="lines" hint="Where people come back to after the sign-in, one on each line. Its manual names them, also as callback URL." rule={RULES['redirects'] ?? ''} wrong={wrong['redirects'] ?? ''} value={draft.redirects} type={(redirects) => presses.type({ redirects })} />
            <Either label="Where it runs" value={draft.secret ? 'server' : 'device'} pick={(to) => presses.type({ secret: to === 'server' })}
                options={[{ id: 'server', name: 'On a server', small: 'It gets a client secret. Manuals call it confidential.' }, { id: 'device', name: 'Only on people\'s devices', small: 'An app or a page that can keep no secret. Manuals call it public.' }]} />
            {beginsAnew(shown) && <p><Missing>{WORDS.anew}</Missing></p>}
        </>
    );
};

const Roles = ({ shown, presses }: Given) => {
    const { draft: { roles, claim }, wrong, known } = shown;
    const keeps = typeof known !== 'string' && known.some((one) => one.kept && one.application.client_id === shown.draft.ready);
    const set = (n: number, more: Partial<Draft['roles'][number]>): void => presses.type({ roles: roles.map((one, i) => (i === n ? { ...one, ...more } : one)) });
    const groups = options(shown, [...shown.draft.groups, ...roles.map(({ group }) => group).filter((group) => group !== '')]).map(({ id }) => ({ id, name: id }));
    return (
        <Group label="Roles in the application" note={`Who is in the group gets the role. If somebody is in several, the first line counts.${keeps ? ' Give everybody a role: who gets none keeps the one from before.' : ''}`}>
            <Repeating count={roles.length} add="Add a role" more={() => presses.type({ roles: [...roles, { group: '', value: '' }] })}>
                {roles.map(({ group, value }, n) => (
                    <Box key={n}>
                        <Select label={`Group of role ${n + 1}`} options={[{ id: '', name: 'No group' }, ...groups]} wrong={wrong[`role-${n}-group`] ?? ''} value={group} pick={(group) => set(n, { group })} />
                        <Field label={`Role ${n + 1}`} kind="name" wrong={wrong[`role-${n}-value`] ?? ''} value={value} type={(value) => set(n, { value })} />
                        <Button look="quiet" about={`role ${n + 1}`} does={() => presses.type({ roles: roles.filter((_, i) => i !== n) })}>Remove</Button>
                    </Box>
                ))}
            </Repeating>
            {roles.length > 0 && <Field label="Claim that tells it the role" kind="name" rule={RULES['claim'] ?? ''} wrong={wrong['claim'] ?? ''} value={claim} type={(claim) => presses.type({ claim })} />}
        </Group>
    );
};

const More = ({ shown, presses }: Given) => {
    const { draft, wrong, place, algorithms } = shown;
    const isNew = place.at === 'new';
    const withReady = isNew && draft.ready !== null && draft.ready !== '';
    return (
        <Fold name={withReady ? 'Settings' : 'More settings'} small={withReady ? `Filled in for ${draft.name || draft.ready}` : ''} must={isFolded(wrong, withReady)}>
            {withReady && <Basics shown={shown} presses={presses} />}
            {isNew && <Field label="Client ID" kind="name" hint="It cannot be changed later." rule={RULES['client-id'] ?? ''} wrong={wrong['client-id'] ?? ''} value={draft.client_id} type={(client_id) => presses.type({ client_id })} />}
            <Field label="Addresses after a sign-out" kind="lines" hint="Where it may send people once they have signed out. Manuals say post-logout redirect." rule={RULES['after'] ?? ''} wrong={wrong['after'] ?? ''} value={draft.after} type={(after) => presses.type({ after })} />
            <Field label="Address that is told of a sign-out" kind="address" hint="Then a sign-out here ends the session there too. Manuals say back-channel logout." rule={RULES['logout'] ?? ''} wrong={wrong['logout'] ?? ''} value={draft.logout} type={(logout) => presses.type({ logout })} />
            <Whether label="It needs the number of the session" small="Manuals say sid or session required." on={draft.logout_session} turn={(logout_session) => presses.type({ logout_session })} />
            <Select label="Signature" wrong={wrong['alg'] ?? ''} options={[...new Set([...algorithms, draft.alg])].map((id) => ({ id, name: id, off: algorithms.length > 0 && !algorithms.includes(id) }))} value={draft.alg} pick={(alg) => presses.type({ alg })} />
            {draft.secret && <Select label="How it sends the secret" options={Object.entries(METHODS).map(([id, name]) => ({ id, name }))} value={draft.method} pick={(method) => presses.type({ method })} />}
            <Whether label="It stays signed in by itself" small="It gets refresh tokens, for the scope offline_access." on={draft.refresh} turn={(refresh) => presses.type({ refresh })} />
            {(shown.devices || draft.device_grant) && <Whether label="People can sign in with a code" small="For a television or a command line without a browser." on={draft.device_grant} turn={(device_grant) => presses.type({ device_grant })} />}
            {draft.secret && <Whether label="It cannot do PKCE" small="Tick this only if its manual says so: PKCE protects the sign-in." on={draft.pkce_optional} turn={(pkce_optional) => presses.type({ pkce_optional })} />}
            {draft.secret && <Whether label="Do not ask people first" small="Else everybody is asked whether it may know their name, address and groups, and stay signed in if it can." on={draft.preauthorized} turn={(preauthorized) => presses.type({ preauthorized })} />}
            <Roles shown={shown} presses={presses} />
        </Fold>
    );
};

const Who = ({ shown, presses }: Given) => {
    const { draft, from, wrong, adding, place } = shown;
    return (
        <>
            <Picker label="Groups that can enter" options={options(shown, draft.groups, from.groups)} picked={draft.groups} pick={(groups) => presses.type({ groups })} wrong={wrong['group'] ?? ''}
                none="No group has this name." fresh={{ value: adding, type: presses.naming, add: presses.add, rule: GROUP_RULE, wrong: wrong['new-group'] ?? '' }} />
            {draft.groups.length === 0 && <p><Missing>{place.at === 'new' ? WORDS.nobodyNew : WORDS.nobody}</Missing></p>}
            <Whether label="Passkey only" small="Who signed in with a password is asked for their passkey before they enter. Who has none cannot enter." on={draft.passkey_only} turn={(passkey_only) => presses.type({ passkey_only })} />
        </>
    );
};

const Choosing = ({ shown, presses }: Given) => {
    const { known, draft, wrong } = shown;
    return (
        <>
            <Select label="Application" value={draft.ready ?? '-'} pick={presses.pick}
                options={[{ id: '-', name: 'Choose one', off: true }, ...(typeof known === 'string' ? [] : known.map(({ application: { client_id, client_name } }) => ({ id: client_id, name: client_name ?? client_id }))), { id: '', name: 'Another application' }]} />
            {known === 'reading' && <p>Reading the applications we have settings for.</p>}
            {known === 'unread' && <Box><Line name="The applications we have settings for could not be read."><Button does={() => void presses.known()}>Read again</Button></Line></Box>}
            {draft.ready !== null && draft.ready !== '' && <Field label="Its address" kind="address" rule={RULES['address'] ?? ''} wrong={wrong['address'] ?? ''} value={draft.address} type={(address) => presses.type({ address })} />}
        </>
    );
};

const Waiting = ({ shown }: { shown: Shown }) => (waits(shown) === '' ? null : <Box><Line name={waits(shown)} /></Box>);

const Editing = ({ shown, presses }: Given) => {
    const { draft, over, place, working } = shown;
    const isNew = place.at === 'new';
    return (
        <Form send={() => void presses.save()}>
            <Waiting shown={shown} />
            {isNew && <Choosing shown={shown} presses={presses} />}
            {draft.ready !== null && (
                <>
                    {isNew && !draft.ready && <Basics shown={shown} presses={presses} />}
                    <Who shown={shown} presses={presses} />
                    {!isNew && <Basics shown={shown} presses={presses} />}
                    <More shown={shown} presses={presses} />
                    {isNew
                        ? <Save on why={follow(shown)} word="Add" busy={working} />
                        : <Save on={isTyped(shown) || mends(shown)} why={follow(shown)} word={over === null ? 'Save' : `Save mine over ${WHO.whose(shown.by)}`} busy={working} undo={presses.undo} />}
                </>
            )}
        </Form>
    );
};

const OfFile = ({ shown, row }: { shown: Shown; row: Row }) => (
    <>
        <h3>Groups that can enter</h3>
        <p>{row.application?.groups?.length ? <Groups names={row.application.groups} /> : <Missing>{WORDS.nobodyFile}</Missing>}</p>
        <p>{WORDS.file} <code>ident cloudflare deploy --clients</code>. {WORDS.fileAfter}</p>
        <h3>Its settings</h3>
        <Facts all={settingsOf(shown.from)} />
    </>
);

const Opened = ({ shown, presses, row }: Given & { row: Row }) => {
    const { application, declared, fault, enters } = row;
    const { people, made, working, issuer, theirs, by, over, met } = shown;
    const name = titleOf(row);
    const client_id = application?.client_id ?? '';
    if (holdsSecret(shown)) return <><h3>Enter this in {name}</h3><Enter shown={shown} presses={presses} client_id={client_id || (made?.client_id ?? '')} name={name} /></>;
    return (
        <>
            {theirs !== null && <Conflict thing="application" by={by} all={differences(shown, theirs)} met={met} busy={working} keep={presses.keep} discard={presses.discard} />}
            {over !== null && <Kept by={by} took={over.took} left={differences(shown, over.theirs)} />}
            {fault !== '' && <p><Missing><strong>{WORDS.fault}.</strong> {application === null ? WORDS.unreadable : fault}</Missing></p>}
            <Untold all={shown.untold.filter((one) => one.client_id === client_id)} people={people} />
            {application !== null && issuer !== '' && (made === null ? <Fold name={`What to enter in ${name}`}><Enter shown={shown} presses={presses} client_id={client_id} name={name} /></Fold> : <><h3>What to enter in {name}</h3><Enter shown={shown} presses={presses} client_id={client_id} name={name} /></>)}
            {application !== null && (
                <>
                    <h3>Who can enter</h3>
                    <People label={`Who can enter ${name}`} rows={entering(people, row)} partly={shown.partly} through={(one) => through(one.groups, row) ?? []} empty={declared || enters === 'groups' ? 'Nobody can enter.' : 'Nobody can enter. Pick a group below.'} again={() => void presses.load()} />
                    {declared ? <OfFile shown={shown} row={row} /> : <Editing shown={shown} presses={presses} />}
                </>
            )}
            <Box>
                <Past of={{ kind: 'application', thing: row.id }} />
                {!declared && application !== null && shown.from.secret && <Line name="Client secret" small="It is not kept here. Make a new one if it is lost or was seen."><Button opens busy={working} does={() => presses.ask('renew')}>New secret</Button></Line>}
                {!declared && <Line name="Remove the application" small="You see first whom it affects."><Button opens look="away" busy={working} does={() => presses.ask('remove')}>Remove</Button></Line>}
            </Box>
        </>
    );
};

const All = ({ shown, presses }: Given) => {
    const { is, rows, place, people, partly, working, untold } = shown;
    const again = (): void => void presses.load();
    if (is !== 'ready' && is !== 'loading') return <State is={is} again={again} reference={shown.reference} />;
    const chosen = rows.filter(({ id }) => shown.chosen.includes(id)).map(({ id }) => id);
    const list = (
        <List kept label="List of applications" rows={is === 'loading' ? 'reading' : rows} id={({ id }) => id} text={(row) => `${titleOf(row)} ${row.application?.client_id ?? ''} ${row.application?.groups?.join(' ') || 'nobody'}`}
            under={(row) => underOf(shown, row)} find="Filter by name or group" one="application" more="applications" again={again}
            empty="There are no applications yet. An application is a program of yours that people sign in to from here, such as a photo library or a wiki."
            tools={<Button busy={working} does={() => void presses.sheet()}>Export as CSV</Button>} note={WORDS.sheet}
            ticks={{ name: titleOf, chosen, choose: presses.choose, busy: working, bar: (hidden) => <Chosen one="application" more="applications" n={chosen.length} hidden={hidden} none={() => presses.choose([])}><Button opens busy={working} does={presses.gather}>Groups</Button></Chosen> }}
            columns={[
                { head: 'Name', sort: titleOf, cell: (row) => <><Link to={hashOf({ at: 'application', id: row.id })} here={row.id === place.id}>{titleOf(row)}</Link>{row.fault !== '' && <small><Missing>{WORDS.fault}</Missing></small>}{untold.some(({ client_id }) => client_id === row.application?.client_id) && <small>Not told of a sign-out</small>}</> },
                { head: 'Who can enter', cell: ({ application }) => (application?.groups?.length ? <Groups names={application.groups} /> : <Missing>Nobody</Missing>) },
                ...(partly ? [] : [{ head: 'People', cell: (row: Row) => String(entering(people, row).length) }]),
            ]} />
    );
    return <>{is === 'ready' && place.at === 'list' && <Waiting shown={shown} />}{partly && <Partly again={again} />}{list}</>;
};

const Asked = ({ shown, presses }: Given) => {
    const row = rowOf(shown);
    if (row === undefined || shown.asks === null || shown.asks === 'leave') return null;
    const name = titleOf(row);
    const act = (): void => void presses.act();
    return shown.asks === 'renew'
        ? <Question title={`Make a new secret for ${name}?`} act="Make a new secret" does={act} close={presses.close}><p>The one before stops at once: nobody can sign in to {name} until you have entered the new one there.</p></Question>
        : <Question title={`Remove ${name}?`} act="Remove" does={act} close={presses.close}><p>{losing(shown, row)} Who is signed in there now stays so until {name} ends it. If you add it again, it gets another secret.</p><p>This cannot be undone.</p></Question>;
};

const openedOf = ({ shown, presses }: Given) => {
    const { place } = shown;
    if (shown.is !== 'ready' || place.at === 'list') return null;
    const back = hashOf(LIST);
    const at = hashOf(place);
    const row = rowOf(shown);
    if (place.at === 'new') return { at, back, title: 'New application', children: <Editing key={at} shown={shown} presses={presses} /> };
    // one that was added a moment ago is not in the list yet
    if (row === undefined) return shown.made === null ? { at, back, title: 'This application is not here', children: <p>{WORDS.gone}</p> } : { at, back, title: shown.from.name || shown.made.client_id, id: shown.made.client_id, children: <Enter shown={shown} presses={presses} client_id={shown.made.client_id} name={shown.from.name || shown.made.client_id} /> };
    return { at, back, title: titleOf(row), id: row.application?.client_id, children: <Opened key={at} shown={shown} presses={presses} row={row} /> };
};

const Applications = ({ shown, presses }: Given) => (
    <>
        <Frame label="List of applications" acts={shown.is === 'ready' && <Link button to={hashOf(NEW)}>New application</Link>} list={<All shown={shown} presses={presses} />} opened={openedOf({ shown, presses })} />
        {shown.proof === null && <Asked shown={shown} presses={presses} />}
        {shown.many !== null && shown.proof === null && <Regroup one="application" more="applications" many={shown.many} options={options(shown)} follow={manyFollow(shown, shown.many)} busy={shown.working} presses={presses} close={presses.close} />}
        <Leave holds={holdsSecret(shown) ? 'secret' : isTyped(shown) ? 'typed' : null} asked={shown.asks === 'leave'} stay={presses.close} go={() => void presses.act()} />
        {shown.proof !== null && shown.me !== null && <Proof within={Dialog} me={shown.me} says={shown.proof} prove={(typed) => void presses.prove(typed)} no={presses.no} />}
        <Said said={shown.said} again={() => void presses.load()} />
    </>
);

export const page = { path: '/applications', acts: connecting, draw: (shown: Shown, presses: Presses) => <Applications shown={shown} presses={presses} /> };
