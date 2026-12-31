/** A page without it is a fault of the page. */
export const byId = (id: string): HTMLElement => {
    const found = document.getElementById(id);
    if (found === null) throw new Error(`no element ${id}`);
    return found;
};

export const all = (selector: string, within: ParentNode = document): NodeListOf<HTMLElement> => within.querySelectorAll<HTMLElement>(selector);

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

export const lost = (had: Element | null): boolean => had !== null && had !== document.body && !had.checkVisibility();

/** `scroll-padding` in homelab/ui/style/base.css has the height of the bar. */
export const uncovered = (): void => {
    const at = document.activeElement;
    if (at !== null && at.matches(':focus-visible:not(textarea)')) at.scrollIntoView({ block: 'nearest' });
};

export const uncovering = (within: HTMLElement): void => within.addEventListener('focusin', uncovered);

export const hush = (): void => {
    byId('status').replaceChildren();
    byId('alert').replaceChildren();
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
    hush();
    byId(region).dataset['say'] = name;
    byId(region).replaceChildren(copy);
    if (region === 'alert') byId(region).focus();
};

export const initials = (name: string): string => name.split(/\s+/).filter(Boolean).slice(0, 2).map((word) => [...word][0]).join('').toUpperCase();

export const marked = (place: Element | null, name: string, logo: string): void => {
    if (!(place instanceof HTMLElement)) throw new Error('no place for a logo');
    if (logo !== '' && place.dataset['src'] === logo) return;
    place.dataset['src'] = logo;
    place.textContent = initials(name);
    place.classList.toggle('drawn', logo !== '');
    if (logo === '') return;
    const image = new Image();
    image.alt = '';
    image.decoding = 'sync';
    const put = (): void => void (place.dataset['src'] === logo && place.replaceChildren(image));
    image.addEventListener('load', put);
    image.addEventListener('error', () => place.dataset['src'] === logo && place.classList.remove('drawn'));
    image.src = logo;
    if (image.complete && image.naturalWidth > 0) put();
};

/** Its size is known before it loads. */
export const across = (place: HTMLElement, banner: { at: string; width: number; height: number } | null): void => {
    if (banner !== null && place.querySelector('img')?.getAttribute('src') === banner.at) return;
    place.hidden = banner === null;
    place.replaceChildren();
    if (banner === null) return;
    const image = new Image(banner.width, banner.height);
    image.alt = '';
    image.style.setProperty('--ratio', `${banner.width / banner.height}`);
    image.addEventListener('error', () => image.isConnected && (place.hidden = true));
    image.src = banner.at;
    place.append(image);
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

export const time = (seconds: number): string => new Date(seconds * 1000).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' });
