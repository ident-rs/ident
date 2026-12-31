import { byId } from './say.ts';

export const enlarging = (within: HTMLElement): void => {
    const large = byId('large') as HTMLDialogElement;
    within.addEventListener('click', ({ target }) => {
        const copy = target instanceof Element ? target.closest('.picture')?.querySelector('img')?.cloneNode() : undefined;
        if (copy === undefined) return;
        large.querySelector('div')?.replaceChildren(copy);
        large.showModal();
        large.scrollTo(0, 0);
    });
    large.addEventListener('click', () => large.close());
    addEventListener('hashchange', () => large.close());
};
