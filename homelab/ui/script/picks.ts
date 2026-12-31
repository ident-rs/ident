import { isGroup } from './people.ts';
import { byId, copied } from './say.ts';

const field = (id: string): HTMLInputElement => byId(id) as HTMLInputElement;

export const picks = (box: HTMLElement, known: readonly string[], chosen: ReadonlySet<string>): void => {
    const names = [...new Set([...known, ...chosen])].sort();
    if (box.dataset['names'] !== names.join(' ')) {
        const at = document.activeElement instanceof HTMLInputElement && box.contains(document.activeElement) ? document.activeElement.value : null;
        box.dataset['names'] = names.join(' ');
        box.replaceChildren(
            ...names.map((name) => {
                const copy = copied('pick', {});
                copy.querySelector('label')?.append(name);
                return copy;
            }),
        );
        for (const [i, input] of box.querySelectorAll('input').entries()) {
            input.value = names[i] ?? '';
            if (input.value === at) input.focus();
        }
    }
    box.hidden = names.length === 0;
    for (const input of box.querySelectorAll('input')) input.checked = chosen.has(input.value);
};

export const added = (id: string, chosen: Set<string>): boolean => {
    const name = field(id).value.trim();
    const right = isGroup(name);
    field(id).setAttribute('aria-invalid', String(!right));
    if (right) {
        chosen.add(name);
        field(id).value = '';
    }
    field(id).focus();
    return right;
};

export const choosing = (box: string, name: string, chosen: () => Set<string>, then: () => void): void => {
    byId(box).addEventListener('change', ({ target }) => {
        if (!(target instanceof HTMLInputElement)) return;
        if (target.checked) chosen().add(target.value);
        else chosen().delete(target.value);
        then();
    });
    byId(`${name}-add`).addEventListener('click', () => added(name, chosen()) && then());
    byId(name).addEventListener('keydown', (event) => {
        if (event.key !== 'Enter') return;
        event.preventDefault();
        if (added(name, chosen())) then();
    });
};
