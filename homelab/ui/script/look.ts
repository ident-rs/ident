/** How a list is looked at: what it is searched for, those of a kind that alone it shows, and the head of the column that it is sorted by. That is none where somebody has arranged it and no header is pressed. */
export type Look = { find: string; show: string; by: string; down: boolean };

const wordOf = (head: string): string => head.toLowerCase().replaceAll(' ', '-');

/** The address of a place without how its list is looked at. */
export const placed = (hash: string): string => hash.split('&')[0] ?? '';
export const lookIn = (hash: string, heads: readonly string[], arranged = false, kinds: readonly string[] = []): Look => {
    const said = new URLSearchParams(hash.split('&').slice(1).join('&'));
    const [, down, word] = /^(-?)(.*)$/.exec(said.get('sort') ?? '') ?? [];
    const by = heads.find((head) => wordOf(head) === word);
    return { find: said.get('find') ?? '', show: kinds.find((kind) => kind === said.get('show')) ?? '', by: by ?? (arranged ? '' : (heads[0] ?? '')), down: by !== undefined && down === '-' };
};
/** A header that is pressed again turns its order round, and the third press gives back the one that somebody has arranged. */
export const turnedBy = ({ by, down }: Look, head: string, arranged: boolean): Pick<Look, 'by' | 'down'> => (arranged && by === head && down ? { by: '', down: false } : { by: head, down: by === head && !down });
/** With nothing of what is so by itself. */
export const looked = (place: string, { find, show, by, down }: Look, heads: readonly string[], arranged = false): string =>
    [placed(place), ...(find === '' ? [] : [`find=${encodeURIComponent(find)}`]), ...(show === '' ? [] : [`show=${show}`]), ...(by === (arranged ? '' : heads[0]) && !down ? [] : [`sort=${down ? '-' : ''}${wordOf(by)}`])].join('&');
/** The place that `to` leads to, with the look of the one before it, or with its own where it has one. An `&` alone takes the look away. */
export const carried = (from: string, to: string): string => (to.includes('&') ? to.replace(/&$/, '') : [to, ...from.split('&').slice(1)].join('&'));
