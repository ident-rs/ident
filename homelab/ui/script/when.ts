export const time = (seconds: number): string => new Date(seconds * 1000).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' });
export const date = (seconds: number): string => new Date(seconds * 1000).toLocaleDateString([], { day: 'numeric', month: 'long' });
/** What stands above recovery codes on paper: where they are typed, for whom they are and from when. */
export const sheetOf = (address: string, username: string): string[] => [new URL('/recover', address).href, username, new Date().toLocaleDateString([], { dateStyle: 'long' }), 'Each code works once.'];
/** What a field of a day says while it is half typed. */
export const HALF = '?';
