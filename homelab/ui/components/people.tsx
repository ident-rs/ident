/** @jsxImportSource react */
import type { Untold as One } from '../script/entry.ts';
import { inside, statusWord } from '../script/group.ts';
import { statusOf } from '../script/people.ts';
import type { Person } from '../script/people.ts';
import { TOLD } from '../script/told.ts';
import { time } from '../script/when.ts';
import { Box, Dot, Line } from './box.tsx';
import { Button } from './button.tsx';
import { headed } from './frame.tsx';
import { Groups, Link } from './link.tsx';
import { List } from './list.tsx';
import type { Column } from './list.tsx';

const DOTS = { active: 'good', pending: 'pending', held: 'held', disabled: 'off', ended: 'off' } as const;

export const Standing = ({ one }: { one: Person }) => <Dot is={DOTS[statusOf(one)]}>{statusWord(one)}</Dot>;
/** Stands in the place of every number of people, as long as some of them could not be read. */
export const Partly = ({ again }: { again: () => void }) => <Box><Line name={TOLD.partly}><Button does={() => { again(); headed(); }}>Read again</Button></Line></Box>;

/** People and whether they can sign in, each with the groups that they come in `through`, if that is the question. */
export const People = ({ label, rows, partly, through, empty, again }: { label: string; rows: readonly Person[]; partly: boolean; through?: (one: Person) => readonly string[]; empty: string; again: () => void }) => {
    const by: Column<Person>[] = through === undefined ? [] : [{ head: 'Through', cell: (one) => <Groups names={through(one)} /> }];
    const list = (
        <List label={label} rows={rows} id={(one) => one.id} text={(one) => `${one.name} ${one.username} ${through?.(one).join(' ') ?? ''}`}
            under={(one) => (through === undefined ? statusWord(one) : `Through ${through(one).join(', ')}${statusOf(one) === 'active' ? '' : `. ${statusWord(one)}`}`)}
            find={through === undefined ? 'Filter by name' : 'Filter by name or group'} one="person" more="people" also={inside(rows)} whole={!partly} empty={empty} again={again}
            columns={[
                { head: 'Name', sort: (one) => one.name, cell: (one) => <Link to={`/admin#person=${one.id}`}>{one.name}</Link> },
                { head: 'Username', cell: (one) => <code>{one.username}</code> },
                ...by,
                { head: 'Status', sort: statusWord, cell: (one) => <Standing one={one} /> },
            ]} />
    );
    return partly ? <><Partly again={again} />{rows.length > 0 && list}</> : list;
};

const WHY = { refused: 'It answered that it does not take this.', unreached: 'It could not be reached.' } as const;
/** The sign-outs that an application was not told of. */
export const Untold = ({ all, people }: { all: readonly One[]; people: readonly Person[] }) =>
    (all.length === 0 ? null : <Box>{all.map(({ account, at, why }) => <Line key={`${account} ${at}`} name={`Not told that ${people.find(({ id }) => id === account)?.name ?? 'somebody'} signed out`} small={`${time(at)}. ${WHY[why]} They may still be signed in there.`} />)}</Box>);
