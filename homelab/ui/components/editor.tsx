/** @jsxImportSource react */
import { Button as Base } from '@base-ui/react/button';
import { Toolbar } from '@base-ui/react/toolbar';
import { useContext, useEffect, useLayoutEffect, useRef, useState } from 'react';
import type { ReactNode, RefObject } from 'react';
import { createPortal } from 'react-dom';
import { adding } from '../script/adding.ts';
import type { Pictures } from '../script/adding.ts';
import { textOf } from '../script/messages.ts';
import { pictured } from '../script/picture.ts';
import type { Heading, Picture } from '../script/prose.ts';
import { Unfold } from './box.tsx';
import { Button, Choice } from './button.tsx';
import { Large } from './dialog.tsx';
import { dropping } from './drag.tsx';
import { attend, Field, Files } from './field.tsx';
import { writing } from './writer.ts';
import type { Form, Kind, Seen, Stands, Writer } from './writer.ts';

/** A `line` has no blocks and no link, since the tile that it stands on is one. What stands around a line or a message is not saved with it. */
export type Given = { id: string; label: string; form: Form | 'message'; most: number; rule?: string; heading?: Heading; value: string; type: (to: string) => void; wrong: boolean; settles: (settle: () => Promise<boolean>) => () => void; pictures?: Pictures };

const TOOLS: readonly { kind: Kind; name: string; face: ReactNode; keys?: string }[] = [
    { kind: 'heading', name: 'Heading', face: <b>H</b> },
    { kind: 'list', name: 'Bulleted list', face: '•–' },
    { kind: 'steps', name: 'Numbered list', face: '1.–' },
    { kind: 'strong', name: 'Bold', face: <b>B</b>, keys: 'Control+B Meta+B' },
    { kind: 'code', name: 'Code', face: <code>{'<>'}</code>, keys: 'Control+E Meta+E' },
];

/** Where the text is written. It is the same text in the form and in the large editor, at the same place. */
const Sheet = ({ writer, id, line, amiss, large = false, scrolled }: { writer: Writer; id: string; line: boolean; amiss: boolean; large?: boolean; scrolled: RefObject<number> }) => {
    const sheet = useRef<HTMLDivElement>(null);
    const words = useRef<HTMLDivElement>(null);
    useLayoutEffect(() => {
        const at = sheet.current;
        writer.editor.setRootElement(words.current);
        if (at !== null && !large) at.scrollTop = scrolled.current;
        if (large) writer.focus();
        return () => {
            if (at !== null && !large) scrolled.current = at.scrollTop;
            writer.editor.setRootElement(null);
        };
    }, []);
    return <div className="sheet look small" ref={sheet}><div id={id} className="words" ref={words} contentEditable suppressContentEditableWarning role="textbox" aria-multiline={!line} aria-labelledby={`${id}-label`} aria-describedby={`${id}-says`} aria-invalid={amiss || undefined} /></div>;
};
const Linking = ({ put, close }: { put: (address: string) => boolean; close: () => void }) => {
    const [address, type] = useState('');
    const [wrong, mark] = useState(false);
    const row = useRef<HTMLDivElement>(null);
    useEffect(() => row.current?.querySelector('input')?.focus(), []);
    const send = (): void => {
        if (put(address.trim())) return close();
        mark(true);
        attend();
    };
    return (
        <div className="linking" role="group" aria-label="Link" ref={row} onKeyDown={(event) => { if (event.key === 'Escape') { event.stopPropagation(); close(); } }}>
            <Field label="Address of the link" kind="address" value={address} type={(to) => { type(to); mark(false); }} wrong={wrong ? 'A whole address with https://, such as https://photos.example.org.' : ''} enter={send} />
            <Choice><Button does={send}>Insert</Button><Button does={close}>Cancel</Button></Choice>
        </div>
    );
};
/** A picture in the text, with what it says to people who cannot see it. */
const Shown = ({ writer, of: { key, says, first, last }, shown, fresh, wordless }: { writer: Writer; of: Stands; shown: Picture | undefined; fresh: RefObject<string>; wordless: boolean }) => {
    const own = useRef<HTMLDivElement>(null);
    useEffect(() => {
        if (fresh.current !== key) return;
        fresh.current = '';
        own.current?.querySelector('input')?.focus();
    }, []);
    return (
        <>
            {shown === undefined ? <p className="missing">This picture is missing.</p> : <img src={shown.at} width={shown.width} height={shown.height} alt="" />}
            <div ref={own}>
                <Field label="What it shows" kind="text" most={200} value={says} type={(to) => writer.say(key, to)} wrong={wordless ? 'Say it for people who cannot see it.' : ''} />
                <div className="tools"><Button look="quiet" off={first} about="the picture" does={() => writer.move(key, -1)}>Up</Button><Button look="quiet" off={last} about="the picture" does={() => writer.move(key, 1)}>Down</Button><Button look="quiet away" about="the picture" does={() => { writer.remove(key); writer.focus(); }}>Remove</Button></div>
            </div>
        </>
    );
};

/** Where the editor is drawn. What it says stands with it, since nobody hears what is behind a dialog. */
export const Room = ({ title, large, until, close, says, children }: { title: string; large: boolean; until: string; close: () => void; says: ReactNode; children: ReactNode }) => (large ? <><Large title={title} until={until} close={close}>{children}{says}</Large><div className="stand-in">Open in the large editor.</div></> : <>{children}{says}</>);

/** What is seen in it is what readers see. What it gives is the text in our marks. */
export const Editor = ({ id, label, form, most, rule = '', heading = 'h2', value, type, wrong, settles, pictures }: Given) => {
    const line = form === 'line';
    const now = useRef({ type, pictures });
    now.current = { type, pictures };
    const [seen, see] = useState<Seen>({ pressed: [], pictures: [] });
    const [linking, link] = useState(false);
    const [large, enlarge] = useState(false);
    const [says, say] = useState('');
    const [wordless, mark] = useState('');
    const unfold = useContext(Unfold);
    const [box, chooser, grow, scrolled] = [useRef<HTMLDivElement>(null), useRef<HTMLInputElement>(null), useRef<HTMLButtonElement>(null), useRef(0)];
    const standing = useRef(seen.pictures);
    const fresh = useRef('');

    const [writer] = useState(() => writing(line ? 'line' : 'text', heading, {
        changed: (to) => now.current.type(to),
        seen: (to) => { standing.current = to.pictures; see(to); },
        linking: () => link(true),
        files: (files) => added.take(files),
        has: (one) => now.current.pictures?.all[one] !== undefined,
    }));
    const [added] = useState(() => adding({ pictures: () => now.current.pictures, draw: pictured, place: writer.place, put: writer.picture, say }));
    const settled = async (): Promise<boolean> => {
        const fine = await added.done();
        const one = standing.current.find(({ says }) => says.trim() === '');
        mark(one?.key ?? '');
        if (!fine || one !== undefined) unfold();
        if (!fine) document.getElementById(`${id}-says`)?.scrollIntoView({ block: 'nearest' });
        return fine && one === undefined;
    };
    useLayoutEffect(() => { if (writer.text() !== value) writer.put(value); }, [value]);
    useEffect(() => settles(settled), []);
    useEffect(() => () => writer.gone(), []);
    useEffect(() => { if (wrong) attend(); }, [wrong]);
    useEffect(() => { if (box.current !== null) dropping(box.current, (files) => added.take([...files])); }, [large]);
    const was = useRef(large);
    useEffect(() => {
        if (was.current && !large) grow.current?.focus();
        was.current = large;
    }, [large]);

    const more = [...(form === 'text' ? value : form === 'message' ? textOf(value) : value.trim())].length - most;
    const Tool = line ? Base : Toolbar.Button;
    const tools = TOOLS.filter(({ kind }) => !line || kind === 'strong' || kind === 'code').map(({ kind, name, face, keys }) => (
        <Tool key={kind} className="tool" aria-label={name} data-tip={name} aria-keyshortcuts={keys} aria-pressed={seen.pressed.includes(kind)} onClick={() => writer.press(kind)}>{face}</Tool>
    ));
    const bar = { 'className': 'marks', 'aria-label': `Marks for: ${label}`, 'aria-controls': id, 'onMouseDown': (event: { preventDefault: () => void }) => event.preventDefault() };
    const drawn = (
        <div className="editor" data-form={form} ref={box}>
            {line ? <div role="group" {...bar}>{tools}</div> : (
                <Toolbar.Root {...bar} onKeyDown={(event) => {
                    if (event.key !== 'Home' && event.key !== 'End') return;
                    event.preventDefault();
                    [...event.currentTarget.querySelectorAll('button')].at(event.key === 'Home' ? 0 : -1)?.focus();
                }}>
                    {tools}
                    <Toolbar.Button className="tool" aria-keyshortcuts="Control+K Meta+K" aria-expanded={linking} onClick={() => link(!linking)}>Link</Toolbar.Button>
                    {pictures !== undefined && <Toolbar.Button className="tool" onClick={() => chooser.current?.click()}>Picture</Toolbar.Button>}
                    {!large && <Toolbar.Button ref={grow} className="tool grow" aria-haspopup="dialog" onClick={() => { link(false); enlarge(true); }}>Open large</Toolbar.Button>}
                </Toolbar.Root>
            )}
            {linking && <Linking put={writer.link} close={() => { link(false); writer.focus(); }} />}
            <Sheet writer={writer} id={id} line={line} amiss={wrong || more > 0} large={large} scrolled={scrolled} />
            {pictures !== undefined && <Files label="Pictures for the text" ref={chooser} take={(files) => added.take(files, (key) => { fresh.current = key; })} />}
            {seen.pictures.map((one) => one.place !== null && createPortal(<Shown writer={writer} of={one} shown={pictures?.all[one.id]} fresh={fresh} wordless={wordless === one.key && one.says.trim() === ''} />, one.place, one.key))}
        </div>
    );
    return <Room title={label} large={large} until={form === 'message' ? 'Nothing is sent until you choose Send there.' : 'Nothing is saved until you choose Save there.'} close={() => { link(false); enlarge(false); }} says={<p id={`${id}-says`} className="wrong" role="status">{[more > 0 ? `At most ${most.toLocaleString('en')} characters. ${more.toLocaleString('en')} too many.` : wrong ? rule : '', says].filter(Boolean).join(' ')}</p>}>{drawn}</Room>;
};
