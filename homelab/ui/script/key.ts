import { symbolOf } from './qr.ts';
import { all, byId, emptied, revealed } from './say.ts';

// four light modules around it (ISO/IEC 18004, 6.3.8), and each module a whole number of pixels
const drawn = (rows: readonly string[]): SVGSVGElement => {
    const size = rows.length + 8;
    const [image, dark] = (['svg', 'path'] as const).map((name) => document.createElementNS('http://www.w3.org/2000/svg', name)) as [SVGSVGElement, SVGPathElement];
    image.setAttribute('viewBox', `0 0 ${size} ${size}`);
    image.setAttribute('width', String(size * Math.ceil(200 / size)));
    dark.setAttribute('d', rows.flatMap((row, y) => Array.from(row.matchAll(/1+/g), ({ 0: run, index }) => `M${index + 4} ${y + 4}h${run.length}v1h-${run.length}z`)).join(''));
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
