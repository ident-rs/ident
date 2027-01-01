/** @jsxImportSource react */
import { useEffect, useRef } from 'react';
import type { ReactNode } from 'react';
import type { Reminder } from '../script/tiles.ts';
import { date } from '../script/when.ts';
import { Button } from './button.tsx';
import { Link } from './link.tsx';
import { Prose } from './prose.tsx';

type Of<K extends Reminder['kind']> = Extract<Reminder, { kind: K }>;
const ROWS: { [K in Reminder['kind']]: (of: Of<K>, dismiss: (id: string) => void) => ReactNode } = {
    'message': ({ id, text, sent }, dismiss) => <><div><Prose text={text} heading="h2" /><small>From an administrator, {date(sent)}</small></div><Button about="this message" does={() => dismiss(id)}>Dismiss</Button></>,
    'backup-overdue': () => <><p>No recent backup<small>The nightly backup is late, or none was made with the current key yet.</small></p><Link button="plain" to="/admin">See People</Link></>,
    'rotate-kek': () => <p>The key-encryption key is not fully replaced<small>The old one stays until whoever runs this service runs <code>ident cloudflare rotate kek</code> again.</small></p>,
    'rotate-pepper': () => <p>The pepper is not fully replaced<small>Each password moves when its person signs in. Whoever runs this service runs <code>ident cloudflare rotate pepper</code> again now and then, until the old one is gone.</small></p>,
    'one-passkey': () => <><p>You have one passkey<small>Set up a second device, in case you lose the first.</small></p><Link button="plain" to="/account">Add a second<span className="unseen"> device</span></Link></>,
    'unseen-services': ({ services }) => <><p>Seen by nobody, as they are in no group: {services.map(({ id, name }, n) => <span key={id}>{n > 0 && ', '}<a href={`/services#service=${id}`}>{name}</a></span>)}<small>Each is shown to the groups that you pick for it.</small></p><Link button="plain" to="/services">Edit services</Link></>,
};
const rowOf = <K extends Reminder['kind']>(of: Of<K>, dismiss: (id: string) => void): ReactNode => (ROWS[of.kind as K] as (of: Of<K>, dismiss: (id: string) => void) => ReactNode)(of, dismiss);

/** What the host reminds somebody of, a row for each. The focus of a row that goes moves to the next button, or else to the main part. */
export const Reminders = ({ all, dismiss }: { all: readonly Reminder[]; dismiss: (id: string) => void }) => {
    const box = useRef<HTMLDivElement>(null);
    const held = useRef(-1);
    useEffect(() => {
        if (held.current < 0 || document.activeElement !== document.body) return;
        const [next] = [...(box.current?.children ?? [])].slice(held.current).map((row) => row.querySelector<HTMLElement>('button, .button'));
        held.current = -1;
        (next ?? document.getElementById('main'))?.focus();
    }, [all]);
    return (
        <div className="box reminders" role="group" aria-label="Reminders" ref={box}
            onFocus={({ target }) => { held.current = [...(box.current?.children ?? [])].findIndex((row) => row.contains(target)); }} onBlur={({ relatedTarget }) => { if (relatedTarget !== null) held.current = -1; }}>
            {all.map((one) => <div key={JSON.stringify(one)}>{rowOf(one, dismiss)}</div>)}
        </div>
    );
};
