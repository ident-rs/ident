import type { Guide, Shown, State, Texts, Tile } from '../script/tiles.ts';

export const LOGO = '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';
const DRAWING = `<svg xmlns="http://www.w3.org/2000/svg" width="1600" height="800" font-family="sans-serif" font-size="30" text-anchor="middle"><rect width="1600" height="800" fill="#fff"/><g fill="#eef2fb" stroke="#1c4ed0" stroke-width="3"><rect x="80" y="290" width="340" height="220" rx="16"/><rect x="630" y="290" width="340" height="220" rx="16"/><rect x="1180" y="120" width="340" height="220" rx="16"/><rect x="1180" y="460" width="340" height="220" rx="16"/></g><path d="M420 400H620M970 370L1170 240M970 430L1170 560" stroke="#1b1a19" stroke-width="4" fill="none"/><g fill="#1b1a19"><text x="250" y="410">Your phone</text><text x="800" y="410">photos.example</text><text x="1350" y="240">Archive</text><text x="1350" y="580">Copy off site</text><text x="520" y="380" font-size="22">over Wi-Fi</text></g></svg>`;
const MARK = 'logologologologologolo';
const PLAN = 'planplanplanplanplanpl';
const WIDE = 'widewidewidewidewidewi';
const SMALL = 'smallsmallsmallsmallsm';
export const drawings: Record<string, string> = {
    [PLAN]: DRAWING,
    [WIDE]: '<svg xmlns="http://www.w3.org/2000/svg" width="1600" height="400"><rect width="1600" height="400" fill="#c9dbe8"/><circle cx="1240" cy="120" r="56" fill="#f6e3b0"/><path d="M0 400V260L260 110L520 290L800 150L1130 320L1340 230L1600 340V400Z" fill="#5d7f94"/><path d="M0 400V340L400 250L900 360L1300 300L1600 380V400Z" fill="#36566b"/></svg>',
    [SMALL]: '<svg xmlns="http://www.w3.org/2000/svg" width="300" height="200"><rect width="300" height="200" rx="30" fill="#1c4ed0"/><circle cx="150" cy="100" r="60" fill="#fff"/></svg>',
};

const tile = (at: number, name: string, heading: string, description: string, guide = true): Tile => ({ id: `${at}`.padStart(22, 'A'), name, heading, description, guide, address: `https://${name.toLowerCase().replaceAll(' ', '-')}.example` });

export const tiles: Tile[] = [
    { ...tile(1, 'Photos', 'Library', 'Photo library and phone backup'), logo: MARK },
    tile(2, 'Books', 'Library', 'Books and magazines to read and to borrow, with a shelf for each of us and a list of what is out'),
    tile(3, 'Media', 'Library', 'Films and series'),
    tile(4, 'Shared Files', 'Household', 'Folders for everybody'),
    tile(5, 'Calendar', 'Household', '', false),
    { ...tile(6, 'Recipes', 'Household', 'What we cook'), logo: MARK },
    tile(7, 'Router', '', 'Network status and settings', false),
];

const [PHOTOS] = tiles as [Tile];
export const guide: Guide = {
    ...PHOTOS,
    apps: [
        { name: 'Photos for phones', devices: ['iphone', 'android'], link: 'https://apps.example/phone', recommended: true },
        { name: 'Small Gallery', devices: ['android'], link: 'https://apps.example/gallery', recommended: false },
        { name: 'Photos Uploader', devices: ['mac', 'windows', 'linux'], link: 'https://apps.example/uploader', recommended: false },
    ],
    pictures: [{ id: PLAN, width: 1600, height: 800 }],
    write_up: `Photos backs up the pictures on your phone and makes them searchable by place, by date and by what is in them.

![How a picture gets from the phone to the archive](picture:${PLAN})

## Set up your phone
1. Install the app and open it.
2. Type the address \`photos.example\`.
3. Choose **Sign in** and use your passkey.

## Good to know
- Deleted pictures stay in the bin for 30 days.
- Everybody has a library of their own. Share an album to show it to others.

More is at https://photos.example/help.
<b>This stays</b> the text it is.`,
};

export const pictured: Guide = {
    ...guide,
    banner: WIDE,
    apps: guide.apps.map((app, i) => (i < 2 ? { ...app, logo: i === 0 ? SMALL : 'x'.repeat(22) } : app)),
    pictures: [...guide.pictures, { id: WIDE, width: 1600, height: 400 }, { id: SMALL, width: 300, height: 200 }],
};

export const texts: Texts = {
    write_up: 'What our house runs. Write to **Ada** when something does not work, or see https://help.example.',
    sections: [
        { heading: 'Library', write_up: 'What we watch, read and look at.' },
        { heading: 'Household', write_up: 'What we need every day.\n\n## Before you begin\n- Ask for a folder of your own.\n- Put what all of us need into `Shared`.\n- Leave the calendar of the school as it is.\n\nThe rules are at https://rules.example/house.' },
    ],
};

const none: Shown = { me: null, tiles: [], texts: { write_up: '', sections: [] }, guide: null, fields: {} };
const some: Shown = { ...none, me: { id: 'id-ada', name: 'Ada Lovelace', admin: true }, tiles, texts };

export const fixtures = {
    list: some,
    empty: { ...some, tiles: [], texts: { ...texts, sections: [] } },
    guide: { ...some, guide: pictured },
    loading: none,
    reading: some,
    'signed-out': none,
    missing: some,
    busy: none,
    limited: { ...none, fields: { seconds: '60' } },
    unreachable: none,
    failed: some,
} satisfies Record<State, Shown>;
