/** @jsxImportSource react */
import { useState } from 'react';
import { deviceOf, DEVICES, logoAt, logoOf, pictureAt } from '../script/tiles.ts';
import type { App, Device, Guide as One } from '../script/tiles.ts';
import { Fold } from './box.tsx';
import { Across, Mark } from './mark.tsx';
import { COMES } from './place.tsx';
import { blocks, Description } from './prose.tsx';

const NAMES: Record<Device, string> = { iphone: 'iPhone and iPad', android: 'Android', mac: 'Mac', windows: 'Windows', linux: 'Linux' };

const Apps = ({ of, all }: { of: One; all: readonly App[] }) => (
    <ul>{all.map((app, n) => (
        <li key={n}>
            <Mark name={of.name} at={logoOf(app, of)} />
            <div><strong>{app.name}</strong>{app.recommended && <span className="recommended">Recommended</span>}<small>For {DEVICES.filter((one) => app.devices.includes(one)).map((one) => NAMES[one]).join(', ')}</small></div>
            <a className="button plain" href={app.link}>Get<span className="unseen"> {app.name}</span></a>
        </li>
    ))}</ul>
);

/** How a service is used: its banner, its apps, those for this device first, and its text with pictures. */
export const Guide = ({ of }: { of: One }) => {
    const { id, name, address, description, write_up, apps, pictures } = of;
    const [device] = useState(() => deviceOf(navigator.userAgent, navigator.maxTouchPoints));
    const shown = Object.fromEntries(pictures.map((one) => [one.id, { ...one, at: pictureAt(id, one) }]));
    const banner = shown[of.banner ?? ''];
    const here = apps.filter(({ devices }) => devices.some((one) => one === device));
    const rest = apps.filter((one) => !here.includes(one));
    return (
        <article id="guide">
            <p><a className="back" href="#">All services</a></p>
            {banner !== undefined && <Across banner={banner} />}
            <header>
                <div className="who"><Mark name={name} at={logoAt(of)} /><div><h1 {...COMES}>{name}</h1>{description !== '' && <p className="lead"><Description text={description} /></p>}</div></div>
                <div className="acts"><a className="button" href={address}><span>Open {name}</span></a><span className="mono">{address}</span></div>
            </header>
            {apps.length > 0 && <section className="apps" aria-labelledby="apps">
                <h2 id="apps">Apps</h2>
                {here.length === 0 ? <p>None for this device. Use the browser.</p> : <Apps of={of} all={here} />}
                {rest.length > 0 && <Fold name="Apps for other devices"><Apps of={of} all={rest} /></Fold>}
            </section>}
            <div className="text write-up">{blocks(write_up, 'h2', shown)}</div>
        </article>
    );
};
