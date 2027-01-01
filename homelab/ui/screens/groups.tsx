import { useState } from 'react';
import { Box, Line, Names } from '../components/box.tsx';
import { Button, Choice, Send } from '../components/button.tsx';
import { Dialog, Question } from '../components/dialog.tsx';
import { Field, Form, Note } from '../components/field.tsx';
import { Frame } from '../components/frame.tsx';
import { Link } from '../components/link.tsx';
import { List } from '../components/list.tsx';
import { Past } from '../components/past.tsx';
import { People } from '../components/people.tsx';
import { Proof } from '../components/proof.tsx';
import { Said } from '../components/said.tsx';
import { State } from '../components/state.tsx';
import { definedOf, heldBefore, namesOf, peopleIn } from '../script/group.ts';
import { besides, follows, hashOf, openedBy, straysOf, strayed, usedBy, WORDS } from '../script/grouped.ts';
import type { Asks, Shown } from '../script/grouped.ts';
import { grouping } from '../script/grouping.ts';
import type { Presses } from '../script/grouping.ts';
import { TOLD } from '../script/told.ts';

const Naming = ({ shown, asks: { act, name: from }, presses }: { shown: Shown; asks: Asks; presses: Presses }) => {
    const [name, type] = useState(from);
    const making = act === 'make';
    return (
        <Dialog title={making ? 'New group' : `Rename ${from}`} open={shown.proof === null} close={presses.close}>
            <Form send={() => void presses.act(name)}>
                <Field label="Name" kind="name" rule={WORDS.rule} wrong={shown.wrong} value={name} type={(to) => { type(to); presses.typed(); }} />
                <Note>{shown.working ? TOLD.working : making ? heldBefore(shown, name.trim()) : ''}</Note>
                {!making && <p>{WORDS.follow}</p>}
                <Choice><Button busy={shown.working} does={presses.close}>Cancel</Button><Send busy={shown.working}>{making ? 'Make the group' : 'Rename'}</Send></Choice>
            </Form>
        </Dialog>
    );
};

const Opened = ({ shown, presses }: { shown: Shown; presses: Presses }) => {
    const name = shown.open;
    const group = definedOf(shown).find((one) => one.name === name);
    const again = (): void => void presses.load();
    if (group === undefined) return <p>{WORDS.gone}</p>;
    return (
        <>
            <h3>People in {name}</h3>
            <People label={`People in ${name}`} rows={peopleIn(shown, name)} partly={shown.partly} empty="Nobody is in this group." again={again} />
            <h3>Applications that {name} opens</h3>
            <Names all={openedBy(group)} none="None." each={(one) => <Link to={`/applications#application=${one.id}`}>{one.name}</Link>} />
            <h3>Services that {name} sees on the home page</h3>
            <Names all={group.services} none="None." each={(one) => <Link to={`/services#service=${one.id}`}>{one.name}</Link>} />
            {besides(group).map((one) => <p key={one}>{one}</p>)}
            {group.declared && <p>{WORDS.declared}</p>}
            <Box>
                <Past of={{ kind: 'group', thing: name }} small="Who made or renamed it, and when. Who was put in it stands in the history of each person." />
                {!group.declared && <Line name="Rename the group"><Button opens busy={shown.working} does={() => void presses.ask('rename', name)}>Rename</Button></Line>}
                {!group.declared && <Line name="Remove the group" small="You see first what it affects."><Button opens look="away" busy={shown.working} does={() => void presses.ask('remove', name)}>Remove</Button></Line>}
            </Box>
        </>
    );
};

const All = ({ shown, presses }: { shown: Shown; presses: Presses }) => {
    const again = (): void => void presses.load();
    if (shown.is !== 'ready' && shown.is !== 'loading') return <State is={shown.is} again={again} reference={shown.reference} />;
    return (
        <>
            {shown.following && <Box><Line name={WORDS.following} small={WORDS.followed}><Button busy={shown.working} does={again}>Read again</Button></Line></Box>}
            {straysOf(shown).map((one) => <Box key={one.name}><Line name={strayed(shown, one)}><Button opens busy={shown.working} does={() => void presses.ask('make', one.name)}>Make it a group</Button></Line></Box>)}
            <List kept label="List of groups" rows={shown.is === 'loading' ? 'reading' : definedOf(shown)} id={(one) => one.name} text={(one) => one.name} under={usedBy}
                find="Filter by name" one="group" more="groups" empty="There are no groups yet. A group opens applications and shows services to the people in it." again={again}
                columns={[
                    { head: 'Name', sort: (one) => one.name, cell: (one) => <Link to={hashOf(one.name)} here={one.name === shown.open}>{one.name}</Link> },
                    { head: 'People', cell: (one) => String(one.people) },
                    { head: 'Applications', cell: (one) => namesOf(openedBy(one)) || 'None' },
                    { head: 'Services', cell: (one) => namesOf(one.services) || 'None' },
                ]} />
        </>
    );
};

const Groups = ({ shown, presses }: { shown: Shown; presses: Presses }) => {
    const { asks } = shown;
    return (
        <>
            <Frame label="List of groups" acts={shown.is === 'ready' && <Button opens look="main" busy={shown.working} does={() => void presses.ask('make')}>New group</Button>} list={<All shown={shown} presses={presses} />}
                opened={shown.is === 'ready' && shown.open !== '' ? { at: hashOf(shown.open), title: definedOf(shown).some(({ name }) => name === shown.open) ? shown.open : 'This group is not here', back: hashOf(''), children: <Opened key={shown.open} shown={shown} presses={presses} /> } : null} />
            {asks !== null && (asks.act === 'remove'
                ? <Question title={`Remove ${asks.name}?`} act="Remove the group" does={() => void presses.act('')} close={presses.close}><ul>{follows(shown, asks.name).map((one) => <li key={one}>{one}</li>)}</ul><p>This cannot be undone.</p></Question>
                : <Naming key={asks.act} shown={shown} asks={asks} presses={presses} />)}
            {shown.proof !== null && shown.me !== null && <Proof within={Dialog} me={shown.me} says={shown.proof} prove={(typed) => void presses.prove(typed)} no={presses.no} />}
            <Said said={shown.said} again={() => void presses.load()} />
        </>
    );
};

export const page = { path: '/groups', acts: grouping, draw: (shown: Shown, presses: Presses) => <Groups shown={shown} presses={presses} /> };
