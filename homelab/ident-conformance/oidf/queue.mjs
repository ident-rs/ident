// The queue of the logout notices: the batch that the Worker sends to its binding `LOGOUTS` is delivered back to it at once, and once.
// A notice that is to be tried again is only said in the log: the suite waits for it in vain, its module does not finish and the run is red.
const deliver = async (oidf, bodies) => {
  const messages = bodies.map((body) => ({ id: crypto.randomUUID(), attempts: 1, timestamp: new Date(), body: body.buffer }));
  const { outcome, explicitAcks, retryMessages } = await oidf.queue("logout-notices", messages);
  console.log(`logout notices: ${messages.length}, outcome ${outcome}, done ${explicitAcks.length}, to try again ${retryMessages.length}`);
};

export default {
  async fetch(request, env, ctx) {
    const { messages } = await request.json();
    ctx.waitUntil(deliver(env.OIDF, messages.map(({ body }) => Uint8Array.fromBase64(body))));
    return Response.json({ metadata: { metrics: { backlogCount: 0, backlogBytes: 0, oldestMessageTimestamp: 0 } } });
  },
};
