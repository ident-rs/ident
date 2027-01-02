/** @jsxImportSource react */
import { useEffect } from 'react';
import type { ReactNode } from 'react';
import { found } from '../script/listed.ts';
import { logoAt, sectionsOf } from '../script/tiles.ts';
import type { Texts, Tile as One } from '../script/tiles.ts';
import { Find, Note } from './field.tsx';
import { Long } from './long.tsx';
import { Mark } from './mark.tsx';
import { Description } from './prose.tsx';

const OTHER = 'Other services';
// so few that nobody has to look for one
const MANY = 11;

/** The whole tile leads to the service, and a link on it to its guide. */
const Tile = ({ of }: { of: One }) => (
    <li>
        <Mark name={of.name} at={logoAt(of)} />
        <div><a className="name" href={of.address}>{of.name}</a><p><Description text={of.description} /></p></div>
        {of.guide && <a className="quiet" href={`#${of.id}`}>Guide<span className="unseen"> to {of.name}</span></a>}
    </li>
);

/** Services in their sections, each with its text, under that of the page. From eleven on they can be looked through, for what is `asked`. `aside` stands beside that. */
export const Tiles = ({ title, tiles, texts, asked, ask, aside }: { title: string; tiles: readonly One[]; texts: Texts; asked: string; ask: (to: string) => void; aside: ReactNode }) => {
    const many = tiles.length >= MANY;
    const left = found(tiles, ({ name, description, heading }) => `${name} ${description} ${heading}`, many ? asked : '');
    const sought = many && asked.trim() !== '';
    useEffect(() => { if (!many && asked !== '') ask(''); }, [many, asked]);
    return (
        <>
            <div className="lead-in"><Long key={texts.write_up} text={texts.write_up} name={title} heading="h2" /></div>
            {(many || aside !== null) && <div className="seeking">
                {many && <Find shown label="Find a service" value={asked} type={ask} />}
                <Note>{!sought ? '' : left.length === 0 ? 'No service matches.' : `${left.length} of ${tiles.length} services`}</Note>
                {aside}
            </div>}
            <div className={sought ? 'sections sought' : 'sections'}>{sectionsOf(tiles).map(([heading, own], n) => {
                const fits = own.filter((one) => left.includes(one));
                const text = texts.sections.find((one) => one.heading === heading)?.write_up ?? '';
                return (
                    <section key={heading} hidden={fits.length === 0}>
                        {(heading !== '' || n > 0) && <h2>{heading || OTHER}</h2>}
                        <Long key={text} text={text} name={heading || OTHER} heading={heading !== '' || n > 0 ? 'h3' : 'h2'} />
                        <ul className="tiles">{fits.map((one) => <Tile key={one.id} of={one} />)}</ul>
                    </section>
                );
            })}</div>
        </>
    );
};
