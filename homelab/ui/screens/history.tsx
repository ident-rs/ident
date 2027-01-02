import { Box, Dot, Facts, Fold, Line, Value } from '../components/box.tsx';
import { Button } from '../components/button.tsx';
import { Dialog } from '../components/dialog.tsx';
import { Day, Pair, Select } from '../components/field.tsx';
import { Frame } from '../components/frame.tsx';
import { Link } from '../components/link.tsx';
import { List, More, Versions } from '../components/list.tsx';
import { Proof } from '../components/proof.tsx';
import { Said } from '../components/said.tsx';
import { State } from '../components/state.tsx';
import { ALL, hashOf } from '../script/log.ts';
import type { Entry, Line as Logged } from '../script/log.ts';
import { aboutOf, actOptions, byOf, changesOf, endOf, filterWord, kindOptions, othersOf, personOptions, shortOf, shownWord, thingAt, thingOptions, titleOf, underOf, WORDS } from '../script/logged.ts';
import type { Shown } from '../script/logged.ts';
import { logging } from '../script/logging.ts';
import type { Presses } from '../script/logging.ts';
import { time } from '../script/when.ts';

type Given = { shown: Shown; presses: Presses };

const Filters = ({ shown, presses }: Given) => {
    const { filter: { person, kind, thing, act }, days: { from, until } } = shown;
    const things = thingOptions(shown);
    return (
        <>
            <Pair>
                <Select label="Person" rule="Who did it, or had it done to them." options={personOptions(shown)} value={person} pick={(person) => presses.narrow({ person })} />
                <Select label="About" options={kindOptions()} value={kind} pick={(kind) => presses.narrow({ kind })} />
                {things !== null && <Select label={things.label} options={things.all} value={thing} pick={(thing) => presses.narrow({ thing })} />}
                <Select label="Act" options={actOptions(shown)} value={act} pick={(act) => presses.narrow({ act })} />
            </Pair>
            <Pair>
                <Day label="From" value={from} type={(from) => presses.narrow({ from })} />
                <Day label="Until" value={until} type={(until) => presses.narrow({ until })} />
            </Pair>
        </>
    );
};

const Told = ({ shown, presses, entry }: Given & { entry: Entry }) => {
    const { at, who, end, reference } = entry;
    const [changes, others, outcome, thing, about] = [changesOf(shown, entry), othersOf(entry), endOf(entry), thingAt(entry), aboutOf(entry)];
    return (
        <>
            <p><Dot is={outcome.is}>{outcome.word}</Dot> {outcome.says}</p>
            <Facts all={[
                { name: 'When', lines: [time(at)] },
                { name: 'By', lines: [who.kind === 'operator' || who.kind === 'machine' ? byOf(shown, entry) : <Link key="by" to={`/admin#person=${who.id}`}>{byOf(shown, entry)}</Link>] },
                ...(who.browser === '' ? [] : [{ name: 'Browser', lines: [who.browser] }]),
            ]} />
            {changes.length > 0 && <Versions label="What was changed" heads={['What', 'Before', end !== null && end.why !== null ? 'Asked for' : 'After']} rows={changes.map(({ name, old, new: now }) => ({ name, small: '', cells: [old, now] }))} />}
            {others.length > 0 && <p>{WORDS.valueless} {others.join(', ')}.</p>}
            <Box>
                {reference !== '' && <Value name="Reference, the same as in the log of the server" value={reference} copy={(what, text) => void presses.copy(what, text)} />}
                {about !== null && <Line name="What else happened to it"><Button does={() => presses.narrow({ ...ALL, ...about })}>Show only this</Button></Line>}
                {thing !== null && <Line name="As it is today"><Link button="plain" to={thing.to}>{thing.name}</Link></Line>}
            </Box>
        </>
    );
};
const Opened = ({ shown, presses }: Given) => {
    const { one } = shown;
    if (one === null) return <p>{WORDS.gone}</p>;
    if (typeof one === 'string') return <State is={one} again={() => void presses.look()} />;
    return 'entry' in one ? <Told shown={shown} presses={presses} entry={one.entry} /> : <p>{one.lost === 'missing' ? WORDS.missingWhy : WORDS.unreadWhy}</p>;
};

const All = ({ shown, presses }: Given) => {
    const { is, lines, older, open, working } = shown;
    if (is !== 'ready' && is !== 'loading') return <State is={is} again={() => void presses.load()} reference={shown.reference} />;
    const only = filterWord(shown);
    return (
        <>
            {is === 'ready' && <Fold name="Filter" small={only === '' ? 'Everything' : only}><Filters shown={shown} presses={presses} /></Fold>}
            <Box on={only !== ''}><Line name="Only a part is shown."><Button does={() => presses.narrow(ALL)}>Show everything</Button></Line></Box>
            <List label="Entries of the history" rows={is === 'loading' ? 'reading' : lines} id={({ number }) => String(number)}
                text={(line) => ('entry' in line ? `${titleOf(shown, line)} ${shortOf(shown, line.entry)} ${byOf(shown, line.entry)}` : titleOf(shown, line))}
                under={(line) => underOf(shown, line)} find="Find in what is shown" one="entry" more="entries" whole={false} empty={only === '' ? WORDS.none : WORDS.nothing} again={() => void presses.again()}
                note={`${shownWord(shown)}. ${WORDS.sheet}`}
                columns={[
                    { head: 'What', cell: (line) => <Link to={hashOf(line.number)} here={line.number === open}>{titleOf(shown, line)}</Link> },
                    { head: 'Changed', cell: (line) => ('entry' in line ? shortOf(shown, line.entry) : '') },
                    { head: 'By', cell: (line) => ('entry' in line ? byOf(shown, line.entry) : '') },
                    { head: 'When', cell: (line) => ('entry' in line ? time(line.entry.at) : '') },
                    { head: 'Outcome', cell: (line) => { if (!('entry' in line)) return ''; const { is, word } = endOf(line.entry); return <Dot is={is}>{word}</Dot>; } },
                ]} />
            {typeof lines !== 'string' && <More on={older !== null} end={WORDS.year} busy={working} does={() => void presses.older()} />}
        </>
    );
};

const title = (shown: Shown, one: Logged | 'reading' | 'unread' | null): string => (one === null ? 'This entry is not here' : typeof one === 'string' ? `Entry ${shown.open}` : titleOf(shown, one));
const History = ({ shown, presses }: Given) => (
    <>
        <Frame label="History" acts={shown.is === 'ready' && <Button busy={shown.working} does={() => void presses.sheet()}>Export as CSV</Button>} list={<All shown={shown} presses={presses} />}
            opened={shown.is === 'ready' && shown.open !== null ? { at: hashOf(shown.open), title: title(shown, shown.one), back: hashOf(null), children: <Opened key={shown.open} shown={shown} presses={presses} /> } : null} />
        {shown.proof !== null && shown.me !== null && <Proof within={Dialog} me={shown.me} says={shown.proof} strict={shown.strict} prove={(typed) => void presses.prove(typed)} no={presses.no} />}
        <Said said={shown.said} again={() => void presses.load()} />
    </>
);

export const page = { path: '/history', follows: true, acts: logging, draw: (shown: Shown, presses: Presses) => <History shown={shown} presses={presses} /> };
