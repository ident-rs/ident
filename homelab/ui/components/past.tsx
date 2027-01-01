/** @jsxImportSource react */
import { historyOf } from '../script/log.ts';
import type { Filter } from '../script/log.ts';
import { Line } from './box.tsx';
import { Link } from './link.tsx';

/** The line of a box that leads to what the history of the deployment tells. */
export const Past = ({ of, small = 'Who changed it, when, and what it was before.' }: { of: Partial<Filter>; small?: string }) => <Line name="History" small={small}><Link button="plain" to={historyOf(of)}>Open the history</Link></Line>;
