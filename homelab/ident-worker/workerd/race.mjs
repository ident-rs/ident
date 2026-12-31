import { deploy, drive, rows, same } from "./deployed.mjs";

const [out] = process.argv.slice(2);
const [ROUNDS, RACERS, NOW] = [6, 12, 1_800_000_000];
const { row, end } = rows();
const site = await deploy(out, "race");

const [wrong, kept, wanted] = [[], [], []];
for (const object of ["1", "passkeys", "directory", "provider"]) {
  for (let round = 1; round <= ROUNDS; round += 1) {
    const racers = await Promise.all(Array.from({ length: RACERS }, (_, i) => drive.frame(object, 1, NOW, "never", `${round}-${i}`)));
    const answers = await Promise.all([...racers, ...racers].map((racer) => drive.apply(object, racer)));
    const won = racers.findIndex((_, i) => answers[i].startsWith("applied"));
    const lost = `conflict ${round === 1 ? "Present" : "Changed"} ${racers[0].key}`;
    const due = racers.map((racer, i) => (i === won ? `applied ${racer.id}` : lost));
    if (won < 0 || !same(answers, [...due, ...due])) wrong.push([object, round, answers]);
    kept.push(await drive.row(object, 1, NOW));
    wanted.push(`${round} ${round}-${won}`);
  }
}
const taken = [];
for (const object of ["1", "passkeys", "directory", "provider"]) {
  for (const word of ["consume", "delete"]) {
    if (word === "delete") await drive.apply(object, await drive.frame(object, 1, NOW, "never", "again"));
    const racers = await Promise.all(Array.from({ length: RACERS }, () => drive.frame(object, 1, NOW, "never", word)));
    const answers = await Promise.all([...racers, ...racers].map((racer) => drive.apply(object, racer)));
    const won = racers.findIndex((_, i) => answers[i].startsWith("applied"));
    const due = racers.map((racer, i) => (i === won ? `applied ${racer.id}` : `conflict Missing ${racers[0].key}`));
    const left = await drive.row(object, 1, NOW);
    if (won < 0 || left !== "none" || !same(answers, [...due, ...due])) taken.push([object, word, left, answers]);
  }
}
row("one_effect_of_a_race_is_applied", wrong.length === 0, JSON.stringify(wrong));
row("one_consume_and_one_delete_of_a_race_is_applied", taken.length === 0, JSON.stringify(taken));
row("a_race_leaves_no_gap_in_the_versions", kept.length === 4 * ROUNDS && same(kept, wanted), JSON.stringify([kept, wanted]));

const torn = [];
for (let round = 0; round <= RACERS; round += 1) {
  const news = await Promise.all(Array.from({ length: RACERS / 2 }, (_, i) => drive.frame("9", 1, NOW, "never", `new-${round}-${i}`)));
  const seed = await drive.frame("9", 1, NOW, "never", "seed");
  await drive.apply("9", seed);
  const [first] = (await drive.row("9", 1, NOW)).split(" ");
  const changes = await Promise.all(Array.from({ length: RACERS / 2 }, (_, i) => drive.frame("9", 1, NOW, "never", `change-${round}-${i}`)));
  const racers = changes.flatMap((change, i) => [change, news[i]]);
  const sent = racers.map((racer) => () => drive.apply("9", racer));
  sent.splice(round, 0, () => drive.purge("9"));
  const answers = await Promise.all(sent.map((go, i) => new Promise((resolve) => setTimeout(resolve, i)).then(go)));
  const [said] = answers.splice(round, 1);
  const won = (all) => all.filter((one) => answers[racers.indexOf(one)] === `applied ${one.id}`);
  const [changed, made] = [won(changes), won(news)];
  const lost = answers.every((answer, i) => answer === `applied ${racers[i].id}` || [`conflict Missing ${seed.key}`, `conflict Changed ${seed.key}`, `conflict Present ${seed.key}`].includes(answer));
  const again = await drive.apply("9", seed);
  const left = await drive.row("9", 1, NOW);
  const due = made.length === 0 ? "none" : `${Number(first) + changed.length + 1} new-${round}-${news.indexOf(made[0])}`;
  if (said !== "purged" || changed.length > 1 || made.length > 1 || !lost || again !== `applied ${seed.id}` || left !== due) torn.push([round, said, answers, again, left, due]);
  await drive.purge("9");
}
row("a_purge_among_effects_leaves_only_what_was_made_after_it", torn.length === 0, JSON.stringify(torn));

const walked = [];
for (const object of ["1", "passkeys", "directory", "provider"]) {
  const made = [await drive.frame(object, 2, NOW, "never", "stays"), await drive.frame(object, 3, NOW, String(NOW + 60), "goes")];
  for (const one of made) await drive.apply(object, one);
  const version = Number((await drive.row(object, 2, NOW)).split(" ")[0]);
  const [stays, goes] = [`${made[0].key} ${version} None stays`, `${made[1].key} ${version + 1} Some(${NOW + 60}) goes`];
  const seen = [await drive.walk(object, NOW), await drive.walk(object, NOW + 60)];
  if (!same(seen, [`${stays}, ${goes}`, stays])) walked.push([object, seen]);
}
row("a_walk_reads_every_live_row_of_an_object_of_each_class", walked.length === 0 && (await drive.walk("8", NOW)) === "", JSON.stringify(walked));
await site.stop();
end();
