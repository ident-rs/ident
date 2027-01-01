/** @jsxImportSource react */
import { Checkbox } from '@base-ui/react/checkbox';
import { Field as Base } from '@base-ui/react/field';
import { Fieldset } from '@base-ui/react/fieldset';
import { Form as BaseForm } from '@base-ui/react/form';
import { Radio } from '@base-ui/react/radio';
import { RadioGroup } from '@base-ui/react/radio-group';
import { useEffect, useId, useRef, useState } from 'react';
import type { ReactNode, Ref } from 'react';
import { flushSync } from 'react-dom';
import { HALF } from '../script/people.ts';
import { Button, Send } from './button.tsx';

/** The focus goes to the first of what is wrong, once it is drawn. */
export const attend = (): void => void setTimeout(() => document.querySelector<HTMLElement>('#half :is([aria-invalid="true"], [data-wrong]), :is(.ask, #own) [aria-invalid="true"]')?.focus());

export const Form = ({ send, children }: { send: () => void; children: ReactNode }) => <BaseForm onSubmit={(event) => { event.preventDefault(); send(); attend(); }}>{children}</BaseForm>;

type Kind = 'name' | 'text' | 'line' | 'email' | 'address' | 'lines' | 'list' | 'password' | 'fresh' | 'code';
const KINDS = {
    name: { type: 'text', autoComplete: 'off', autoCapitalize: 'none', spellCheck: false, className: 'mono' },
    text: { type: 'text', autoComplete: 'off' },
    line: { type: 'text', autoComplete: 'off', 'aria-required': true },
    email: { type: 'email', autoComplete: 'off', autoCapitalize: 'none', spellCheck: false },
    address: { type: 'text', inputMode: 'url', autoComplete: 'off', autoCapitalize: 'none', spellCheck: false, placeholder: 'https://', className: 'mono' },
    lines: { render: <textarea rows={3} />, autoCapitalize: 'none', spellCheck: false, className: 'mono' },
    list: { render: <textarea rows={8} />, autoCapitalize: 'none', spellCheck: false, className: 'mono long' },
    password: { type: 'password', autoComplete: 'current-password', 'aria-required': true },
    fresh: { type: 'password', autoComplete: 'new-password', autoCapitalize: 'none', spellCheck: false, 'aria-required': true },
    code: { type: 'text', inputMode: 'numeric', autoComplete: 'one-time-code', 'aria-required': true },
} as const;

/** Below a field: its rule, or what is wrong in the place of it. */
const Rule = ({ rule, wrong }: { rule: string | undefined; wrong: string | boolean }) => {
    useEffect(() => { if (wrong !== '' && wrong !== false) attend(); }, [wrong]);
    return typeof wrong === 'string' && wrong !== '' ? <Base.Error match role="alert" className="wrong">{wrong}</Base.Error> : rule !== undefined && <Base.Description className="note">{rule}</Base.Description>;
};
/** What is wrong with something that is no field. */
export const Wrong = ({ says }: { says: string }) => {
    useEffect(() => { if (says !== '') attend(); }, [says]);
    return says === '' ? null : <p className="wrong" role="alert">{says}</p>;
};
/** Two fields side by side, as long as there is room. */
export const Pair = ({ children }: { children: ReactNode }) => <div className="pair">{children}</div>;
/** A label, its field and its rule. What is wrong is not `invalid` to Base UI, whose form would not send it again; `true` marks the field without a word. `enter` is what the key does instead of sending the form, and `beside` the field stand its buttons. A field whose place says what it is has a label that is `unseen`, and a password is `clear` as long as somebody wants to read it. */
export const Field = ({ label, unseen = false, hint, rule, wrong = '', kind, clear = false, most, value, type, enter, beside, ref }: { label: string; unseen?: boolean; hint?: string; rule?: string; wrong?: string | boolean; kind: Kind; clear?: boolean; most?: number; value: string; type: (to: string) => void; enter?: () => void; beside?: ReactNode; ref?: Ref<HTMLInputElement> }) => {
    const field = <Base.Control {...KINDS[kind]} {...(clear && { type: 'text' })} ref={ref} maxLength={most} aria-invalid={(wrong !== '' && wrong !== false) || undefined} value={value} onValueChange={type} onKeyDown={(event) => { if (enter !== undefined && event.key === 'Enter') { event.preventDefault(); enter(); } }} />;
    return (
        <Base.Root className="one">
            <Base.Label className={unseen ? 'unseen' : undefined}>{label}</Base.Label>
            {hint !== undefined && <Base.Description className="note">{hint}</Base.Description>}
            {beside === undefined ? field : <div className="with">{field}{beside}</div>}
            <Rule rule={rule} wrong={wrong} />
        </Base.Root>
    );
};
/** Drops what was typed when the page is left: the browser may keep the page, but no password or code in it. */
export const useLeft = (drop: () => void): void => {
    const now = useRef(drop);
    now.current = drop;
    useEffect(() => {
        const left = (): void => flushSync(() => now.current());
        addEventListener('pagehide', left);
        return () => removeEventListener('pagehide', left);
    }, []);
};
/** A new password, which its button shows until the form is sent or the field is emptied. */
export const Fresh = ({ label, rule, wrong, busy, value, type, children }: { label: string; rule: string; wrong: string; busy: boolean; value: string; type: (to: string) => void; children: ReactNode }) => {
    const [clear, show] = useState(false);
    useEffect(() => { if (value === '') show(false); }, [value]);
    useEffect(() => {
        const sent = (): void => show(false);
        addEventListener('submit', sent);
        return () => removeEventListener('submit', sent);
    }, []);
    return <Field label={label} kind="fresh" clear={clear} rule={rule} wrong={wrong} value={value} type={type} beside={<><Button about="the password" busy={busy} pressed={clear} does={() => show(!clear)}>Show</Button>{children}</>} />;
};
/** A value that a press makes a field in its own place. `about` says what it is, and it is `saved` when the host has it. */
export const InPlace = ({ label, about, rule, wrong, busy, value, saved, save }: { label: string; about: string; rule: string; wrong: boolean; busy: boolean; value: string; saved: boolean; save: (to: string) => void }) => {
    const [typed, type] = useState<string | null>(null);
    const [field, button] = [useRef<HTMLInputElement>(null), useRef<HTMLButtonElement>(null)];
    const open = typed !== null;
    const was = useRef(open);
    useEffect(() => {
        if (open && !was.current) field.current?.select();
        if (!open && was.current) button.current?.focus();
        was.current = open;
    }, [open]);
    useEffect(() => { if (saved) type(null); }, [saved]);
    if (!open) return <>{value}<Button ref={button} look="quiet" about={about} busy={busy} does={() => type(value)}>Change</Button></>;
    return (
        <div className="in-place" onKeyDown={({ key }) => { if (key === 'Escape') type(null); }}>
            <Form send={() => save(typed)}><Field unseen label={label} kind="line" wrong={wrong ? rule : ''} ref={field} value={typed} type={type} beside={<><Send busy={busy}>Save</Send><Button busy={busy} does={() => type(null)}>Cancel</Button></>} /></Form>
        </div>
    );
};
/** A day. One that is half typed is `HALF`, which is none that there is. */
export const Day = ({ label, hint, rule, wrong = '', value, type }: { label: string; hint?: string; rule?: string; wrong?: string; value: string; type: (to: string) => void }) => (
    <Base.Root className="one day">
        <Base.Label>{label}</Base.Label>
        {hint !== undefined && <Base.Description className="note">{hint}</Base.Description>}
        <Base.Control type="date" aria-invalid={wrong !== '' || undefined} value={value === HALF ? '' : value} onChange={({ currentTarget }) => type(currentTarget.validity.badInput ? HALF : currentTarget.value)} />
        <Rule rule={rule} wrong={wrong} />
    </Base.Root>
);
/** One of a few that are known. */
export const Select = ({ label, rule, wrong = '', options, value, pick }: { label: string; rule?: string; wrong?: string; options: readonly { id: string; name: string; off?: boolean }[]; value: string; pick: (id: string) => void }) => (
    <Base.Root className="one">
        <Base.Label>{label}</Base.Label>
        <Base.Control aria-invalid={wrong !== '' || undefined} value={value} onValueChange={pick} render={<select>{options.map(({ id, name, off }) => <option key={id} value={id} disabled={off}>{name}</option>)}</select>} />
        <Rule rule={rule} wrong={wrong} />
    </Base.Root>
);
/** A tick alone, whose name stands elsewhere. `some` is between yes and no. */
export const Tick = ({ name, on, some = false, busy = false, wrong = false, turn }: { name?: string; on: boolean; some?: boolean; busy?: boolean; wrong?: boolean; turn: (to: boolean) => void }) => (
    <Checkbox.Root className="tickbox" aria-label={name} aria-invalid={wrong || undefined} checked={on} indeterminate={some} disabled={busy} onCheckedChange={turn}><Checkbox.Indicator className="ticked" /></Checkbox.Root>
);
/** Something that is so or not. */
export const Whether = ({ label, small, mono = false, missing = false, on, turn }: { label: string; small?: string; mono?: boolean; missing?: boolean; on: boolean; turn: (to: boolean) => void }) => (
    <label className="whether"><Tick on={on} turn={turn} /><span><span className={mono ? 'mono' : undefined}>{label}</span>{small && <small className={missing ? 'missing' : undefined}>{small}</small>}</span></label>
);
/** Fields that belong together. */
export const Group = ({ label, note, children }: { label: string; note?: string; children: ReactNode }) => <Fieldset.Root><Fieldset.Legend render={<legend />}>{label}</Fieldset.Legend>{note !== undefined && <p className="note">{note}</p>}{children}</Fieldset.Root>;
/** Any of a few, and at least one. */
export const Several = <T extends string>({ label, options, picked, pick, wrong = '' }: { label: string; options: readonly { id: T; name: string }[]; picked: readonly T[]; pick: (to: T[]) => void; wrong?: string }) => (
    <Group label={label}>
        <div className="several">{options.map(({ id, name }, n) => <label key={id} className="whether"><Tick wrong={wrong !== '' && n === 0} on={picked.includes(id)} turn={(on) => pick(options.map((one) => one.id).filter((one) => (one === id ? on : picked.includes(one))))} /><span>{name}</span></label>)}</div>
        <Wrong says={wrong} />
    </Group>
);
/** One of two or three, each with what it means. One of many is `long`, and scrolls. */
export const Either = <T extends string>({ label, long = false, options, value, pick }: { label: string; long?: boolean; options: readonly { id: T; name: string; small?: string }[]; value: T; pick: (to: T) => void }) => (
    <Group label={label}>
        <RadioGroup className={long ? 'box picks' : 'box'} aria-label={label} value={value} onValueChange={pick}>
            {options.map(({ id, name, small }) => <label key={id} className="whether"><Radio.Root className="tickbox round" value={id}><Radio.Indicator className="ticked" /></Radio.Root><span>{name}{small !== undefined && <small>{small}</small>}</span></label>)}
        </RadioGroup>
    </Group>
);
/** What a list is searched for. Enter sends no form around it. The label is `shown` where the list has no other. */
export const Find = ({ label, shown = false, value, type }: { label: string; shown?: boolean; value: string; type: (to: string) => void }) => {
    const id = useId();
    const field = <input type="search" id={id} className="find" autoComplete="off" spellCheck={shown ? false : undefined} placeholder={shown ? undefined : label} aria-label={shown ? undefined : label} value={value} onChange={(event) => type(event.currentTarget.value)} onKeyDown={(event) => { if (event.key === 'Enter') event.preventDefault(); }} />;
    return shown ? <div className="finding"><label htmlFor={id}>{label}</label>{field}</div> : field;
};
/** Opens the browser's own choice of pictures once it is clicked by a button. */
export const Files = ({ label, one = false, ref, take }: { label: string; one?: boolean; ref: Ref<HTMLInputElement>; take: (files: File[]) => void }) => (
    <input type="file" accept="image/*" multiple={!one} aria-label={label} hidden ref={ref} onChange={({ currentTarget }) => {
        const files = [...(currentTarget.files ?? [])];
        // the same file can be chosen again
        currentTarget.value = '';
        if (files.length > 0) take(files);
    }} />
);
/** Takes a picture from the device. `back` takes one away again, and as its button can go with the picture, the focus goes to the other. */
export const Choose = ({ about, label, take, wrong = false, back, children }: { about: string; label: string; wrong?: boolean; take: (file: File) => void; back: { word: string; about: string; does: () => void; look?: 'plain' } | null; children: string }) => {
    const button = useRef<HTMLButtonElement>(null);
    const input = useRef<HTMLInputElement>(null);
    return (
        <>
            {back !== null && <Button look={back.look ?? 'away'} about={back.about} does={() => { back.does(); button.current?.focus(); }}>{back.word}</Button>}
            <Button ref={button} about={about} wrong={wrong} does={() => input.current?.click()}>{children}</Button>
            <Files one label={label} ref={input} take={([file]) => { if (file !== undefined) take(file); }} />
        </>
    );
};
/** Changes with what is typed, and is read out. */
export const Note = ({ children }: { children: string }) => <p className="note" aria-live="polite">{children}</p>;
