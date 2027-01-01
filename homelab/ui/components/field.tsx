/** @jsxImportSource react */
import { Checkbox } from '@base-ui/react/checkbox';
import { Field as Base } from '@base-ui/react/field';
import { Fieldset } from '@base-ui/react/fieldset';
import { Form as BaseForm } from '@base-ui/react/form';
import { Radio } from '@base-ui/react/radio';
import { RadioGroup } from '@base-ui/react/radio-group';
import { useEffect, useRef } from 'react';
import type { ReactNode, Ref } from 'react';
import { HALF } from '../script/people.ts';
import { Button } from './button.tsx';

/** The focus goes to the first of what is wrong, once it is drawn. */
export const attend = (): void => void setTimeout(() => document.querySelector<HTMLElement>('#half :is([aria-invalid="true"], [data-wrong]), .ask [aria-invalid="true"]')?.focus());

export const Form = ({ send, children }: { send: () => void; children: ReactNode }) => <BaseForm onSubmit={(event) => { event.preventDefault(); send(); attend(); }}>{children}</BaseForm>;

type Kind = 'name' | 'text' | 'email' | 'address' | 'lines' | 'list' | 'password' | 'code';
const KINDS = {
    name: { type: 'text', autoComplete: 'off', autoCapitalize: 'none', spellCheck: false, className: 'mono' },
    text: { type: 'text', autoComplete: 'off' },
    email: { type: 'email', autoComplete: 'off', autoCapitalize: 'none', spellCheck: false },
    address: { type: 'text', inputMode: 'url', autoComplete: 'off', autoCapitalize: 'none', spellCheck: false, placeholder: 'https://', className: 'mono' },
    lines: { render: <textarea rows={3} />, autoCapitalize: 'none', spellCheck: false, className: 'mono' },
    list: { render: <textarea rows={8} />, autoCapitalize: 'none', spellCheck: false, className: 'mono long' },
    password: { type: 'password', autoComplete: 'current-password' },
    code: { type: 'text', inputMode: 'numeric', autoComplete: 'one-time-code' },
} as const;

/** Below a field: its rule, or what is wrong in the place of it. */
const Rule = ({ rule, wrong }: { rule: string | undefined; wrong: string }) => {
    useEffect(() => { if (wrong !== '') attend(); }, [wrong]);
    return wrong !== '' ? <Base.Error match role="alert" className="wrong">{wrong}</Base.Error> : rule !== undefined && <Base.Description className="note">{rule}</Base.Description>;
};
/** What is wrong with something that is no field. */
export const Wrong = ({ says }: { says: string }) => {
    useEffect(() => { if (says !== '') attend(); }, [says]);
    return says === '' ? null : <p className="wrong" role="alert">{says}</p>;
};
/** Two fields side by side, as long as there is room. */
export const Pair = ({ children }: { children: ReactNode }) => <div className="pair">{children}</div>;
/** A label, its field and its rule. What is wrong is not `invalid` to Base UI, whose form would not send it again. `enter` is what the key does instead of sending the form. */
export const Field = ({ label, hint, rule, wrong = '', kind, most, value, type, enter }: { label: string; hint?: string; rule?: string; wrong?: string; kind: Kind; most?: number; value: string; type: (to: string) => void; enter?: () => void }) => (
    <Base.Root className="one">
        <Base.Label>{label}</Base.Label>
        {hint !== undefined && <Base.Description className="note">{hint}</Base.Description>}
        <Base.Control {...KINDS[kind]} maxLength={most} aria-invalid={wrong !== '' || undefined} value={value} onValueChange={type} onKeyDown={(event) => { if (enter !== undefined && event.key === 'Enter') { event.preventDefault(); enter(); } }} />
        <Rule rule={rule} wrong={wrong} />
    </Base.Root>
);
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
/** What a list is searched for. Enter sends no form around it. */
export const Find = ({ label, value, type }: { label: string; value: string; type: (to: string) => void }) => <input type="search" className="find" autoComplete="off" placeholder={label} aria-label={label} value={value} onChange={(event) => type(event.currentTarget.value)} onKeyDown={(event) => { if (event.key === 'Enter') event.preventDefault(); }} />;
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
