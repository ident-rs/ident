import { symbolOf, tracedOf } from './qr.ts';
import { all, byId, emptied, revealed } from './say.ts';

const drawn = (rows: readonly string[]): SVGSVGElement => {
    const { size, width, path } = tracedOf(rows);
    const [image, dark] = (['svg', 'path'] as const).map((name) => document.createElementNS('http://www.w3.org/2000/svg', name)) as [SVGSVGElement, SVGPathElement];
    image.setAttribute('viewBox', `0 0 ${size} ${size}`);
    image.setAttribute('width', String(width));
    dark.setAttribute('d', path);
    image.ariaHidden = 'true';
    image.append(dark);
    return image;
};

export const pictured = (id: string, text: string): void => {
    const symbol = text === '' ? null : symbolOf(text);
    byId(id).hidden = symbol === null;
    byId(id).replaceChildren(...(symbol === null ? [] : [drawn(symbol)]));
};

export const holding = ({ key = '', uri = '' }: Readonly<Record<string, string>>): void => {
    const open = byId('open') as HTMLAnchorElement;
    byId('key').textContent = key;
    if (uri === '') open.removeAttribute('href');
    else open.href = uri;
    pictured('qr', uri);
};

/** The browser may keep the page, but not the key, a password or a code in it. */
export const carrying = (show: (state: 'key-copied' | 'key-uncopied') => void): void => {
    const key = (): string => (byId('key').textContent ?? '').replaceAll(' ', '');
    byId('copy-key').addEventListener('click', () => void navigator.clipboard.writeText(key()).then(() => show('key-copied'), () => show('key-uncopied')));
    for (const button of all('[data-reveals]')) button.addEventListener('click', () => revealed(button.getAttribute('aria-pressed') !== 'true'));
    addEventListener('submit', () => revealed(false));
    addEventListener('pagehide', () => {
        holding({});
        emptied();
    });
};
