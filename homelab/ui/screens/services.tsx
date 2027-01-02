import { useState } from 'react';
import { Box, Fold, Line, Missing } from '../components/box.tsx';
import { Button, Choice, Send } from '../components/button.tsx';
import { Cards } from '../components/cards.tsx';
import { Conflict, Kept } from '../components/conflict.tsx';
import { Dialog, Question } from '../components/dialog.tsx';
import { Field, Form, Pair, Select, Several, Whether } from '../components/field.tsx';
import { Frame } from '../components/frame.tsx';
import { Groups, Link } from '../components/link.tsx';
import { List } from '../components/list.tsx';
import { Chosen, Regroup } from '../components/many.tsx';
import { Marked } from '../components/mark.tsx';
import { Menu, returning } from '../components/menu.tsx';
import { Past } from '../components/past.tsx';
import { Partly } from '../components/people.tsx';
import { Picker } from '../components/picker.tsx';
import { Badge, Banner, Logo } from '../components/pictures.tsx';
import { Proof } from '../components/proof.tsx';
import { Said } from '../components/said.tsx';
import { Leave, Save } from '../components/save.tsx';
import { State } from '../components/state.tsx';
import { Writing } from '../components/writing.tsx';
import { WHO } from '../script/differs.ts';
import { hashOf, headingsOf, isFree, LIST, MOST_APPS, mostOf, namedIn, NEW, PAGE } from '../script/form.ts';
import { GROUP_RULE, options } from '../script/group.ts';
import { DEVICE_NAMES, differences, follow, goingWith, headingsIn, isFolded, isUnsaved, manyFollow, NO_SECTION, picturesIn, rowOf, RULES, seenBy, titleOf, unseenOf, WORDS, writes } from '../script/served.ts';
import type { Naming, Shown } from '../script/served.ts';
import { serving } from '../script/serving.ts';
import type { Presses } from '../script/serving.ts';
import { DEVICES, logoAt } from '../script/tiles.ts';
import { counted } from '../script/told.ts';

type Given = { shown: Shown; presses: Presses };

const logoOf = (shown: Shown): string => {
    const row = rowOf(shown);
    return shown.logo === null ? (row === undefined ? '' : logoAt(row)) : shown.logo === '' ? '' : shown.logo.url;
};

const Apps = ({ shown, presses }: Given) => {
    const { draft, wrong, cards } = shown;
    const pictures = picturesIn(shown);
    const own = logoOf(shown);
    return (
        <>
            <h3>Apps</h3>
            <Cards label="Apps" add="Add an app" most={MOST_APPS} move={presses.moveApp} remove={presses.removeApp} more={presses.addApp}
                all={draft.apps.map(({ name, link, devices, recommended, logo }, n) => {
                    const title = name.trim() || 'New app';
                    const at = logo === undefined ? own : (pictures[logo]?.at ?? '');
                    const missing = wrong[`app-${n}-logo`] ?? (logo !== undefined && pictures[logo] === undefined ? 'The logo is missing.' : '');
                    return {
                        id: cards[n] ?? n, name: title, at, children: (
                            <>
                                <Pair>
                                    <Field label="Name" kind="text" wrong={wrong[`app-${n}-name`] ?? ''} value={name} type={(name) => presses.app(n, { name })} />
                                    <Field label="Link" kind="address" wrong={wrong[`app-${n}-link`] ?? ''} value={link} type={(link) => presses.app(n, { link })} />
                                </Pair>
                                <Several label="Devices" wrong={wrong[`app-${n}-devices`] ?? ''} options={DEVICES.map((id) => ({ id, name: DEVICE_NAMES[id] }))} picked={devices} pick={(devices) => presses.app(n, { devices })} />
                                <Whether label="Recommended" on={recommended} turn={(recommended) => presses.app(n, { recommended })} />
                                <Badge name={title} own={logo !== undefined} missing={missing !== ''} says={missing || (logo !== undefined ? '' : own === '' ? 'No logo' : 'Logo of the service')}
                                    choose={(drawing) => void presses.image(cards[n] ?? n, drawing)} remove={() => void presses.image(cards[n] ?? n, null)} />
                            </>
                        ),
                    };
                })} />
        </>
    );
};

const Guide = ({ shown, presses }: Given) => {
    const { draft, wrong } = shown;
    const pictures = picturesIn(shown);
    const banner = draft.banner === undefined ? null : (pictures[draft.banner] ?? null);
    const has = [...(draft.banner === undefined ? [] : ['Banner']), ...(draft.write_up.trim() === '' ? [] : ['Text']), ...(draft.apps.length === 0 ? [] : [counted(draft.apps.length, 'app', 'apps')])];
    return (
        <Fold name="Guide" small={has.join(', ')} must={isFolded(wrong)}>
            <Banner banner={banner} missing={wrong['banner'] ?? (draft.banner !== undefined && banner === null ? (RULES['banner'] ?? '') : '')} note={draft.banner !== undefined && draft.write_up.trim() === '' && draft.apps.length === 0 ? 'Readers see it once the guide has a text or an app.' : ''}
                choose={(drawing) => void presses.image(null, drawing)} remove={() => void presses.image(null, null)} />
            <Writing id="write-up" label="Text of the guide" form="text" most={8000} value={draft.write_up} type={(write_up) => presses.type({ write_up })} wrong={'write-up' in wrong} settles={presses.settles}
                pictures={{ all: pictures, drawn: presses.picture, named: () => namedIn(draft) }} />
            <Apps shown={shown} presses={presses} />
        </Fold>
    );
};

const Fields = ({ shown, presses }: Given) => {
    const { draft, from, wrong, adding, titling, sections } = shown;
    const known = [...new Set([...sections, ...(titling || draft.heading === '' ? [] : [draft.heading])])];
    return (
        <>
            <Pair>
                <Field label="Name" kind="text" rule={RULES['name'] ?? ''} wrong={wrong['name'] ?? ''} value={draft.name} type={(name) => presses.type({ name })} />
                <Select label="Section" value={titling ? '+' : `-${draft.heading}`} pick={(to) => presses.section(to === '+' ? null : to.slice(1))}
                    options={[{ id: '-', name: 'None' }, ...known.map((one) => ({ id: `-${one}`, name: one })), { id: '+', name: 'New section' }]} />
            </Pair>
            {titling && <Field label="Name of the new section" kind="text" rule={RULES['heading'] ?? ''} wrong={wrong['heading'] ?? ''} value={draft.heading} type={(heading) => presses.type({ heading })} />}
            <Field label="Address" kind="address" rule={RULES['address'] ?? ''} wrong={wrong['address'] ?? ''} value={draft.address} type={(address) => presses.type({ address })} />
            <Writing id="description" label="Description" form="line" most={300} value={draft.description} type={(description) => presses.type({ description })} wrong={'description' in wrong} settles={presses.settles} />
            <Picker label="Who sees it" options={options(shown, draft.groups, from.groups)} picked={draft.groups} pick={(groups) => presses.type({ groups })} wrong={wrong['group'] ?? ''}
                none="No group has this name." fresh={{ value: adding, type: presses.naming, add: presses.add, rule: GROUP_RULE, wrong: wrong['new-group'] ?? '' }} />
            {draft.groups.length === 0 && <p><Missing>{WORDS.nobody}</Missing></p>}
            <p><small>{WORDS.open}</small></p>
            <Guide shown={shown} presses={presses} />
        </>
    );
};

const Editing = ({ shown, presses }: Given) => {
    const { place, draft, over, wrong, working } = shown;
    const isNew = place.at === 'new';
    return (
        <Form send={() => void presses.save()}>
            {writes(place)
                ? <Writing id="write-up" label="Text" form="text" most={mostOf(place)} heading={place.at === 'section' ? 'h3' : 'h2'} value={draft.write_up} type={(write_up) => presses.type({ write_up })} wrong={'write-up' in wrong} settles={presses.settles} />
                : <Fields shown={shown} presses={presses} />}
            {isNew
                ? <Save on why={follow(shown)} word="Add" busy={working} />
                : <Save on={isUnsaved(shown)} why={follow(shown)} word={over === null ? 'Save' : `Save mine over ${WHO.whose(shown.by)}`} busy={working} undo={presses.undo} />}
        </Form>
    );
};

const Opened = ({ shown, presses }: Given) => {
    const { place, held, theirs, over, met, working, unseen } = shown;
    const row = rowOf(shown);
    const pictures = picturesIn(shown);
    const at = (id: string): string => pictures[id]?.at ?? '';
    const thing = writes(place) ? 'text' : 'service';
    if (held !== 'done') return <State is={held} again={() => void presses.load()} />;
    return (
        <>
            {theirs !== null && <Conflict thing={thing} by={shown.by} all={differences(shown, theirs)} met={met} busy={working} keep={presses.keep} discard={presses.discard} at={at} />}
            {over !== null && <Kept by={shown.by} took={over.took} left={differences(shown, over.theirs)} at={at} />}
            <Box on={row !== undefined && shown.from.groups.length === 0 && (unseen === null || unseen.includes(row.id))}>
                <Line name="Nobody sees it, as it is in no group." small="Pick its groups below, or say that it shall be so. Until then the administrators are reminded of it."><Button busy={working} does={() => void presses.hide()}>Nobody shall see it</Button></Line>
            </Box>
            {!writes(place) && <Logo name={shown.draft.name} at={logoOf(shown)} chosen={shown.logo !== null} choose={(drawing) => void presses.logo(drawing)} cancel={() => void presses.logo(null)} remove={() => void presses.logo('')} />}
            <Editing shown={shown} presses={presses} />
            {row !== undefined && <Box><Past of={{ kind: 'service', thing: row.id }} /><Line name="Remove the service" small="What it leads to stays as it is."><Button opens look="away" busy={working} does={() => presses.ask('remove')}>Remove</Button></Line></Box>}
        </>
    );
};

const Unseen = ({ shown }: { shown: Shown }) => {
    const all = unseenOf(shown);
    return all.length === 0 ? null : (
        <Box><Line name={<>Seen by nobody, as they are in no group: {all.map(({ id, name }, n) => [n > 0 && ', ', <Link key={id} to={hashOf({ at: 'service', id })}>{name}</Link>])}</>} small="Pick the groups of each, or open it and say that nobody shall see it." /></Box>
    );
};

const Section = ({ shown, heading }: { shown: Shown; heading: string }) => {
    const { texts, place } = shown;
    const to = { at: 'section' as const, id: heading };
    const has = texts.sections.some((one) => one.heading === heading && one.write_up !== '');
    const named = heading || NO_SECTION;
    return <>{named} <Link fast to={hashOf(to)} here={place.at === 'section' && place.id === heading} about={`for ${named}`}>{has ? 'Text' : 'Add a text'}</Link></>;
};

const All = ({ shown, presses }: Given) => {
    const { is, rows, place, partly, working } = shown;
    const again = (): void => void presses.load();
    if (is !== 'ready' && is !== 'loading') return <State is={is} again={again} reference={shown.reference} />;
    const headings = headingsOf(rows);
    const countIn = (heading: string): number => rows.filter((row) => row.heading === heading).length;
    const chosen = rows.filter(({ id }) => shown.chosen.includes(id)).map(({ id }) => id);
    const text = <Link button="plain" to={hashOf(PAGE)} here={place.at === 'page'}>Text of the home page</Link>;
    return (
        <>
            {partly && <Partly again={again} />}
            <Unseen shown={shown} />
            {is === 'ready' && rows.length === 0 && <Choice>{text}</Choice>}
            <List kept label="List of services" rows={is === 'loading' ? 'reading' : rows} id={({ id }) => id} text={({ name, groups }) => `${name} ${groups.join(' ') || 'nobody'}`}
                under={seenBy} find="Filter by name or group" one="service" more="services" again={again} empty={WORDS.empty} tools={text}
                ticks={{ name: ({ name }) => name, chosen, choose: presses.choose, busy: working, bar: (hidden) => <Chosen one="service" more="services" n={chosen.length} hidden={hidden} none={() => presses.choose([])}><Button opens busy={working} does={presses.gather}>Groups</Button></Chosen> }}
                arranged={{
                    of: ({ heading }) => heading,
                    named: (heading) => heading || NO_SECTION,
                    head: (heading) => (heading === '' && headings.length === 0 && !shown.texts.sections.some((one) => one.heading === '') ? null : <Section shown={shown} heading={heading} />),
                    still: WORDS.still,
                    move: (moved, { heading, at }) => void presses.arrange('id' in moved ? { does: 'put', ids: [moved.id], heading, at } : { does: 'shift', heading: moved.heading, at }),
                    menu: (what, { n, count }) => {
                        const to = (at: number): void => void presses.arrange(typeof what === 'string' ? { does: 'shift', heading: what, at } : { does: 'put', ids: [what.id], heading: what.heading, at });
                        const first = [{ name: 'Move up', does: () => to(n - 1), off: n === 0, stays: true }, { name: 'Move down', does: () => to(n + 1), off: n === count - 1, stays: true }];
                        return typeof what === 'string'
                            ? <Menu name={`Change section ${what || NO_SECTION}`} first={first} last={[{ name: 'Rename', does: () => presses.ask('rename', what) }]} />
                            : <Menu name={`Move ${what.name}`} first={first} last={[{ name: 'New section', does: () => presses.ask('make', what.id) }]}
                                pick={{ label: 'Section', value: what.heading, options: ['', ...headings].map((id) => ({ id, name: id || NO_SECTION })), does: (heading) => void presses.arrange({ does: 'put', ids: [what.id], heading, at: countIn(heading) }) }} />;
                    },
                }}
                columns={[
                    { head: 'Name', sort: ({ name }) => name, cell: (row) => <Marked name={row.name} at={logoAt(row)}><Link fast to={hashOf({ at: 'service', id: row.id })} here={row.id === place.id}>{row.name}</Link></Marked> },
                    { head: 'Section', sort: ({ heading }) => heading, cell: ({ heading }) => heading || NO_SECTION },
                    { head: 'Seen by', cell: ({ groups }) => (groups.length > 0 ? <Groups names={groups} /> : <Missing>Nobody</Missing>) },
                ]} />
        </>
    );
};

const Rename = ({ shown, presses, asks: { heading, typed: before = heading, wrong: why = '' } }: Given & { asks: Extract<Naming, { act: 'rename' }> }) => {
    const [typed, type] = useState(before);
    const [wrong, mark] = useState(why);
    const send = (): void => {
        const to = typed.trim();
        if (to === heading) return presses.close();
        if (!isFree(to, shown.rows)) return mark(WORDS.free);
        returning(`Change section ${to}`);
        void presses.arrange({ does: 'rename', heading, to });
    };
    return (
        <Dialog title={`Rename ${heading || NO_SECTION}`} close={presses.close}>
            <Form send={send}>
                <Field label="Name of the section" kind="text" rule={WORDS.free} wrong={wrong} value={typed} type={(to) => { type(to); mark(''); }} />
                <Choice><Button does={presses.close}>Cancel</Button><Send>Rename</Send></Choice>
            </Form>
        </Dialog>
    );
};

const Make = ({ shown, presses, asks: { ids, typed: before = '', wrong: why = '' } }: Given & { asks: Extract<Naming, { act: 'make' }> }) => {
    const [typed, type] = useState(before);
    const [picked, pick] = useState(ids);
    const [wrong, mark] = useState({ name: why, services: '' });
    const send = (): void => {
        const to = typed.trim();
        const found = { name: isFree(to, shown.rows) ? '' : WORDS.free, services: picked.length > 0 ? '' : 'Pick a service.' };
        mark(found);
        if (found.name !== '' || found.services !== '') return;
        const [one, more] = shown.rows.filter(({ id }) => picked.includes(id));
        if (one !== undefined && more === undefined) returning(`Move ${one.name}`);
        void presses.arrange({ does: 'put', ids: picked, heading: to, at: 0 });
    };
    return (
        <Dialog title="New section" close={presses.close}>
            <Form send={send}>
                <Field label="Name of the section" kind="text" rule={WORDS.free} wrong={wrong.name} value={typed} type={(to) => { type(to); mark({ ...wrong, name: '' }); }} />
                <Several label="Services in it" wrong={wrong.services} options={shown.rows.map(({ id, name }) => ({ id, name }))} picked={picked} pick={(to) => { pick(to); mark({ ...wrong, services: '' }); }} />
                <Choice><Button does={presses.close}>Cancel</Button><Send>Add</Send></Choice>
            </Form>
        </Dialog>
    );
};

const Asked = ({ shown, presses }: Given) => {
    const { asks } = shown;
    const act = (): void => void presses.act();
    if (asks === null || asks.act === 'leave') return null;
    if (asks.act === 'rename') return <Rename key={asks.wrong} shown={shown} presses={presses} asks={asks} />;
    if (asks.act === 'make') return <Make key={asks.wrong} shown={shown} presses={presses} asks={asks} />;
    if (asks.act === 'losing') return <Question title={`Remove the text of ${headingsIn(asks.headings)} too?`} act="Remove both" does={act} close={presses.close}><p>A section goes with its last service, and its text with it.</p></Question>;
    const text = goingWith(shown);
    return <Question title={`Remove ${titleOf(shown)}?`} act={text === null ? 'Remove' : 'Remove both'} does={act} close={presses.close}><p>It goes from the home page with its guide and its pictures.{text !== null && ` It is the last service there, so the text of ${headingsIn([text])} goes too.`}</p><p>This cannot be undone.</p></Question>;
};

const openedOf = ({ shown, presses }: Given) => {
    const { place } = shown;
    if (shown.is !== 'ready' || place.at === 'list') return null;
    const at = hashOf(place);
    const service = place.at === 'service' ? { id: shown.from.address || (rowOf(shown)?.address ?? ''), logo: logoOf(shown) } : {};
    return { at, back: hashOf(LIST), title: titleOf(shown), ...service, children: <Opened key={at} shown={shown} presses={presses} /> };
};

const Services = ({ shown, presses }: Given) => (
    <>
        <Frame label="List of services" acts={shown.is === 'ready' && <Choice>{shown.rows.length > 0 && <Button opens does={() => presses.ask('make')}>New section</Button>}<Link button to={hashOf(NEW)}>New service</Link></Choice>}
            list={<All shown={shown} presses={presses} />} opened={openedOf({ shown, presses })} />
        {shown.proof === null && <Asked shown={shown} presses={presses} />}
        {shown.many !== null && shown.proof === null && <Regroup one="service" more="services" many={shown.many} options={options(shown)} follow={manyFollow(shown, shown.many)} busy={shown.working} presses={presses} close={presses.close} />}
        <Leave holds={isUnsaved(shown) ? 'typed' : null} asked={shown.asks?.act === 'leave'} stay={presses.close} go={() => void presses.act()} />
        {shown.proof !== null && shown.me !== null && <Proof within={Dialog} me={shown.me} says={shown.proof} prove={(typed) => void presses.prove(typed)} no={presses.no} />}
        <Said said={shown.said} again={() => void presses.load()} />
    </>
);

export const page = { path: '/services', acts: serving, draw: (shown: Shown, presses: Presses) => <Services shown={shown} presses={presses} /> };
