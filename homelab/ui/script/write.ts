import { MOST_PICTURES } from './form.ts';
import { entered, lined, marksAt, numbersIn, picturesIn, placed, shifted, stoodIn, strayed, takenOut, wrapped, writtenOut } from './marks.ts';
import type { Change, Kind, Stood } from './marks.ts';
import type { Made } from './picture.ts';
import { blocksOf, prose } from './prose.ts';
import type { Picture } from './prose.ts';
import { all, byId, copied, dropping, filled, only } from './say.ts';

const text = byId('write-up') as HTMLTextAreaElement;
const look = byId('look');
const buttons = [...all('#marks button')];
const MAIN = /Mac|iP(?:hone|ad)/.test(navigator.userAgent) ? 'metaKey' : 'ctrlKey';

// what stands for the pictures in the text; one that was taken out is kept, since undo brings its line back
let pictures = stoodIn('').pictures;
export type Bounds = { most: number; pictures: boolean; heading: 'h2' | 'h3' };
let bounds: Bounds = { most: 8000, pictures: true, heading: 'h2' };
const boxes = new Map<number, HTMLElement>();
let drawing = Promise.resolve();

const idOf = (n: number): string => `drawing-${n}`.padEnd(22, '-');
const isDrawn = (n: number): boolean => pictures.get(n)?.id !== idOf(n);

export const typedText = (): string => writtenOut(text.value, pictures);
export const putAt = (place: HTMLElement, to: Bounds): void => {
    const writing = byId('writing');
    if (writing.parentElement !== place) {
        place.append(writing);
        [text.value, pictures] = ['', new Map()];
        text.setAttribute('aria-invalid', 'false');
        text.scrollTop = 0;
    }
    bounds = to;
    byId('picture-choose').hidden = !to.pictures;
    look.classList.toggle('small', !to.pictures);
    only(byId('limits'), 'most', String(to.most));
    byId('limits-pictures').hidden = !to.pictures;
};
export const putText = (write_up: string): void => {
    if (write_up !== '' && typedText() === write_up) return;
    const stood = bounds.pictures ? stoodIn(write_up) : { text: write_up, pictures: new Map<number, Stood>() };
    pictures = stood.pictures;
    boxes.clear();
    byId('unread-picture').replaceChildren();
    if (text.value !== stood.text) text.value = stood.text;
};

// Types a change, so that the browser can undo it. A text out of sight takes no typing, so its tab is open meanwhile.
const change = (made: Change | null): void => {
    if (made === null) return;
    const { from, to, put, start, end } = made;
    const had = document.activeElement;
    const { value, scrollTop } = text;
    const [open, half] = [byId('editor').dataset['open'] ?? 'write', byId('half')];
    const { scrollTop: down } = half;
    byId('editor').dataset['open'] = 'write';
    text.focus({ preventScroll: true });
    text.setSelectionRange(from, to);
    if (from !== to || put !== '') document.execCommand(put === '' ? 'delete' : 'insertText', false, put);
    const want = value.slice(0, from) + put + value.slice(to);
    if (text.value !== want) {
        text.value = want;
        text.dispatchEvent(new Event('input', { bubbles: true }));
    }
    text.setSelectionRange(start, end);
    byId('editor').dataset['open'] = open;
    if (had === text) return;
    half.scrollTop = down;
    text.scrollTop = scrollTop;
    if (had instanceof HTMLElement && had.isConnected) had.focus({ preventScroll: true });
};
const press = (kind: Kind): void => change((kind === 'heading' || kind === 'list' || kind === 'steps' ? lined : wrapped)(text.value, text.selectionStart, text.selectionEnd, kind as 'list' & 'code'));

const turn = (to: string): void => {
    byId('editor').dataset['open'] = to;
    for (const one of ['write', 'read-it']) {
        const tab = byId(`tab-${one}`);
        tab.setAttribute('aria-selected', String(one === to));
        tab.tabIndex = one === to ? 0 : -1;
    }
};
export const turnedTo = (one: Element): void => {
    const part = one.closest('#write, #read-it');
    if (part !== null) turn(part.id);
};

const box = (n: number, shown: HTMLElement): HTMLElement => {
    const made = boxes.get(n) ?? copied('shown', { n: String(n) }).firstElementChild;
    if (!(made instanceof HTMLElement)) throw new Error('shown is empty');
    const says = made.querySelector('input');
    if (says === null) throw new Error('shown has no field');
    if (!boxes.has(n)) {
        boxes.set(n, made);
        says.id = `says-${n}`;
        made.querySelector('label')?.setAttribute('for', says.id);
        made.querySelector('.rule')?.setAttribute('id', `says-${n}-rule`);
        says.setAttribute('aria-describedby', `says-${n}-rule`);
        says.addEventListener('input', () => {
            const stood = pictures.get(n);
            if (stood !== undefined) stood.says = says.value;
        });
        for (const button of all('[data-shift]', made)) button.addEventListener('click', () => change(shifted(text.value, n, button.dataset['shift'] === '1' ? 1 : -1)));
        made.querySelector('.away')?.addEventListener('click', () => {
            change(takenOut(text.value, n));
            if (text.checkVisibility()) text.focus();
            else byId('tab-read-it').focus();
        });
    }
    const typed = pictures.get(n)?.says ?? '';
    if (says.value !== typed) says.value = typed;
    for (const button of all('[data-shift]', made)) {
        const ends = shifted(text.value, n, button.dataset['shift'] === '1' ? 1 : -1) === null;
        button.toggleAttribute('data-end', ends);
        button.setAttribute('aria-disabled', String(ends));
    }
    const image = shown.querySelector('img');
    only(made, 'is', image !== null ? 'there' : isDrawn(n) ? 'missing' : 'coming');
    const had = made.querySelector('img');
    if (image !== null && had?.getAttribute('src') === image.getAttribute('src')) had?.setAttribute('alt', image.alt);
    else {
        had?.parentElement?.remove();
        if (image !== null) made.prepend(shown);
    }
    return made;
};

export const preview = (known: Readonly<Record<string, Picture>>): void => {
    const typed = typedText();
    const more = [...typed].length - bounds.most;
    byId('too-long').hidden = more <= 0;
    filled(byId('too-long'), { more: String(more) });
    const stray = strayed(text.value, pictures);
    byId('strayed').hidden = stray === null;
    byId('limits').hidden = stray !== null && more <= 0;
    filled(byId('strayed'), { n: String(stray?.n) });
    if (more > 0 || stray !== null) text.setAttribute('aria-invalid', 'true');
    byId('unwritten').hidden = typed.trim() !== '';
    const had = [...look.children];
    const numbers = picturesIn(text.value, pictures);
    const boxed = new Set<number>();
    const want = prose(typed, bounds.pictures ? known : {}, bounds.heading).map((one): Element => {
        const n = one.matches('.picture, .note') ? (numbers.shift() ?? 0) : 0;
        // the same line twice is one picture with one field
        if (n > 0 && !boxed.has(n)) {
            boxed.add(n);
            return box(n, one);
        }
        const at = had.findIndex((other) => other.isEqualNode(one));
        return had.splice(at, at < 0 ? 0 : 1)[0] ?? one;
    });
    const focus = document.activeElement;
    for (const one of [...look.children]) if (!want.includes(one)) one.remove();
    want.forEach((one, i) => look.children[i] !== one && look.insertBefore(one, look.children[i] ?? null));
    if (focus instanceof HTMLElement && focus !== document.activeElement && focus.isConnected) focus.focus({ preventScroll: true });
};

const follow = (): void => {
    if (document.activeElement !== text) return;
    const { value, selectionStart, selectionEnd } = text;
    const on = marksAt(value, selectionStart, selectionEnd);
    for (const button of all('[data-mark]')) button.setAttribute('aria-pressed', String(on.some((kind) => kind === button.dataset['mark'])));
    const end = value.indexOf('\n', selectionStart);
    const blocks = blocksOf(writtenOut(end < 0 ? value : value.slice(0, end), pictures));
    const last = blocks.at(-1);
    const block = look.children[blocks.length - 1];
    const at = last?.kind === 'ul' || last?.kind === 'ol' ? (block?.children[last.items.length - 1] ?? block) : block;
    const pane = byId('read-it');
    if (at === undefined || pane.scrollHeight <= pane.clientHeight) return;
    const [one, all_] = [at.getBoundingClientRect(), pane.getBoundingClientRect()];
    if (one.top < all_.top) pane.scrollTop += one.top - all_.top - 16;
    else if (one.bottom > all_.bottom) pane.scrollTop += Math.min(one.top - all_.top, one.bottom - all_.bottom) + 16;
};

const warn = (id: string, name = ''): void => byId('unread-picture').append(byId('unread-picture').hasChildNodes() ? ' ' : '', copied(id, { name }));

export const settled = async (): Promise<boolean> => {
    const before = byId('unread-picture').lastChild;
    await drawing;
    if (byId('unread-picture').lastChild !== before) {
        byId('unread-picture').scrollIntoView({ block: 'nearest' });
        return false;
    }
    byId('unread-picture').replaceChildren();
    const stray = strayed(text.value, pictures);
    if (stray !== null) {
        (byId('more') as HTMLDetailsElement).open = true;
        turnedTo(text);
        text.setSelectionRange(stray.from, stray.to);
        text.focus();
        return false;
    }
    const n = picturesIn(text.value, pictures).find((one) => pictures.get(one)?.says.trim() === '');
    const says = n === undefined ? null : boxes.get(n)?.querySelector('input');
    if (!says) return true;
    (byId('more') as HTMLDetailsElement).open = true;
    turnedTo(says);
    says.setAttribute('aria-invalid', 'true');
    says.focus();
    says.closest('.shown')?.scrollIntoView({ block: 'nearest' });
    return false;
};

export const writing = (changed: () => void, drawn: (file: File) => Promise<Made | null | undefined>, named: () => readonly string[]): void => {
    const add = async (n: number, file: File, of: typeof pictures): Promise<void> => {
        const made = await drawn(file);
        const stood = of.get(n);
        // another write-up stands there now
        if (stood === undefined || of !== pictures || made === undefined) return;
        if (made !== null) {
            stood.id = made.id;
            changed();
            return follow();
        }
        [stood.id, stood.says] = [`unread-${n}`.padEnd(22, '-'), file.name];
        if (picturesIn(text.value, pictures).includes(n)) change(takenOut(text.value, n));
        warn('no-picture', file.name);
    };
    const take = (list: FileList | null | undefined): void => {
        const files = [...(list ?? [])];
        const found = files.filter(({ type }) => type.startsWith('image/'));
        const room = found.slice(0, Math.max(0, MOST_PICTURES - named().length));
        byId('unread-picture').replaceChildren();
        if (!bounds.pictures) return warn('no-pictures');
        for (const file of files) if (!found.includes(file)) warn('no-picture', file.name);
        if (room.length < found.length) warn('no-room');
        if (room.length === 0) return;
        let n = Math.max(0, ...pictures.keys(), ...numbersIn(text.value));
        const numbers = room.map((file) => {
            pictures.set(++n, { id: idOf(n), says: '' });
            const [mine, of] = [n, pictures];
            drawing = drawing.then(() => add(mine, file, of));
            return n;
        });
        change(placed(text.value, text.selectionEnd, numbers));
    };

    byId('marks').addEventListener('mousedown', (event) => event.preventDefault());
    byId('marks').addEventListener('click', ({ target, detail }) => {
        const button = target instanceof Element ? target.closest('button') : null;
        if (button === null) return;
        if (detail > 0 && document.activeElement !== text) text.focus({ preventScroll: true });
        if (button.id === 'picture-choose') byId('picture-file').click();
        else press(button.dataset['mark'] as Kind);
        follow();
    });
    byId('marks').addEventListener('keydown', (event) => {
        const at = buttons.findIndex((one) => one === event.target);
        const to = { ArrowRight: at + 1, ArrowLeft: at - 1, Home: 0, End: -1 }[event.key];
        if (at < 0 || to === undefined) return;
        event.preventDefault();
        const shown = buttons.filter((one) => !one.hidden);
        const next = shown.at(to % shown.length);
        for (const one of buttons) one.tabIndex = one === next ? 0 : -1;
        next?.focus();
    });
    for (const [one, other] of [['write', 'read-it'], ['read-it', 'write']] as const) {
        byId(`tab-${one}`).addEventListener('click', () => turn(one));
        byId(`tab-${one}`).addEventListener('keydown', ({ key }) => {
            if (key !== 'ArrowLeft' && key !== 'ArrowRight') return;
            turn(other);
            byId(`tab-${other}`).focus();
        });
    }
    text.addEventListener('keydown', (event) => {
        if (event.isComposing || event.altKey || event.shiftKey) return;
        const { value, selectionStart, selectionEnd } = text;
        if (event.key === 'Enter' && !event.ctrlKey && !event.metaKey) {
            const next = entered(value, selectionStart, selectionEnd);
            if (next === null) return;
            event.preventDefault();
            change(next);
        }
        const kind = event[MAIN] ? { b: 'strong' as const, k: 'link' as const }[event.key.toLowerCase()] : undefined;
        if (kind === undefined) return;
        event.preventDefault();
        press(kind);
        follow();
    });
    document.addEventListener('selectionchange', follow);
    byId('picture-file').addEventListener('change', () => {
        const input = byId('picture-file') as HTMLInputElement;
        take(input.files);
        // the same file can be chosen again
        input.value = '';
    });
    text.addEventListener('paste', (event) => {
        // copied text may bring a picture of itself
        if (event.clipboardData?.types.includes('text/plain') === true || !event.clipboardData?.files.length) return;
        event.preventDefault();
        take(event.clipboardData.files);
    });
    dropping(byId('editor'), (files, event) => {
        const at = document.caretPositionFromPoint(event.clientX, event.clientY);
        if (at?.offsetNode === text) text.setSelectionRange(at.offset, at.offset);
        take(files);
    });
};
