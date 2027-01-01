import { prose } from './prose.ts';
import { byId, copied, day, focused, put } from './say.ts';
import type { Reminder } from './tiles.ts';

let rows = new Map<string, Element>();

const made = (one: Reminder, dismiss: (id: string) => void): Element => {
    const copy = copied(`reminder-${one.kind}`, one.kind === 'message' ? { sent: day(one.sent) } : {});
    if (one.kind === 'message') {
        copy.querySelector('.said')?.append(...prose(one.text, {}));
        copy.querySelector('button')?.addEventListener('click', () => dismiss(one.id));
    }
    if (one.kind === 'unseen-services') {
        const links = one.services.map(({ id, name }) => {
            const link = document.createElement('a');
            link.href = `/services#service=${id}`;
            link.textContent = name;
            return link;
        });
        copy.querySelector('[data-field="services"]')?.append(...links.flatMap((link, i) => (i === 0 ? [link] : [', ', link])));
    }
    const [row] = copy.children;
    if (row === undefined) throw new Error(`no row for ${one.kind}`);
    return row;
};

/** A row that stays is not touched, and the focus of one that goes moves to the next button, or else to the main part. */
export const drawn = (reminders: readonly Reminder[], dismiss: (id: string) => void): void => {
    const box = byId('reminders');
    const before = [...box.children];
    const at = before.findIndex((row) => row.contains(document.activeElement));
    rows = new Map(reminders.map((one) => [JSON.stringify(one), rows.get(JSON.stringify(one)) ?? made(one, dismiss)]));
    put(box, [...rows.values()]);
    if (at < 0 || before[at]?.isConnected) return;
    const next = before.slice(at).find((row) => row.isConnected);
    if (!focused(next?.querySelector('button, .button'))) byId('main').focus();
};
