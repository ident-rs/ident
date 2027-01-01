/** A page without it is a fault of the page. */
export const byId = (id: string): HTMLElement => {
    const found = document.getElementById(id);
    if (found === null) throw new Error(`no element ${id}`);
    return found;
};

export const all = (selector: string, within: ParentNode = document): NodeListOf<HTMLElement> => within.querySelectorAll<HTMLElement>(selector);

/** Whether people can have a password in this deployment. */
export const passwords = (): boolean => document.documentElement.dataset['passwords'] !== undefined;

export const only = (within: ParentNode, name: string, ...is: string[]): void => {
    for (const one of all(`[data-${name}]`, within)) one.hidden = !(one.dataset[name] ?? '').split(' ').some((word) => is.includes(word));
};

export const focused = (one: Element | null | undefined): boolean => {
    if (!(one instanceof HTMLElement) || !one.isConnected || !one.checkVisibility()) return false;
    one.focus();
    return true;
};

/** The heading `data-heading` of a part, and the same title. */
export const headed = (part: HTMLElement): void => {
    const { heading } = part.dataset;
    if (heading === undefined) return;
    document.title = heading;
    for (const one of all('h1')) one.textContent = heading;
};

export const hush = (): void => {
    for (const one of all('#status, #alert')) one.replaceChildren();
    byId('alert').blur();
};

export const revealed = (yes: boolean): void => {
    for (const button of all('[data-reveals]')) {
        button.setAttribute('aria-pressed', String(yes));
        (byId(button.dataset['reveals'] ?? '') as HTMLInputElement).type = yes ? 'text' : 'password';
    }
};

export const emptied = (): void => {
    revealed(false);
    for (const input of document.querySelectorAll<HTMLInputElement>('[data-secret]')) input.value = '';
};

/** As text, never as markup. */
export const filled = (within: ParentNode, fields: Readonly<Record<string, string>>): void => {
    for (const slot of within.querySelectorAll<HTMLElement>('[data-field]')) slot.textContent = fields[slot.dataset['field'] ?? ''] ?? '';
};

export const copied = (id: string, fields: Readonly<Record<string, string>>): DocumentFragment => {
    const text = byId(id);
    if (!(text instanceof HTMLTemplateElement)) throw new Error(`${id} is no template`);
    const copy = document.importNode(text.content, true);
    filled(copy, fields);
    return copy;
};

/** WCAG 2.2, 4.1.3: an alert takes the focus. */
export const say = (region: 'status' | 'alert', name: string, fields: Readonly<Record<string, string>>): void => {
    const copy = copied(`say-${name}`, fields);
    for (const one of all('[data-reference]', copy)) one.hidden = !fields['reference'];
    hush();
    const place = byId(region);
    place.dataset['say'] = name;
    place.replaceChildren(copy);
    if (region === 'alert') place.focus();
};

export const dropping = (place: HTMLElement, take: (files: FileList, event: DragEvent) => void): void => {
    const has = ({ dataTransfer }: DragEvent): boolean => dataTransfer?.types.includes('Files') === true;
    place.addEventListener('dragover', (event) => {
        if (!has(event)) return;
        event.preventDefault();
        place.dataset['over'] = '';
    });
    place.addEventListener('dragleave', ({ relatedTarget }) => {
        if (!(relatedTarget instanceof Node && place.contains(relatedTarget))) delete place.dataset['over'];
    });
    place.addEventListener('drop', (event) => {
        delete place.dataset['over'];
        if (!has(event) || event.dataTransfer === null) return;
        event.preventDefault();
        take(event.dataTransfer.files, event);
    });
};
