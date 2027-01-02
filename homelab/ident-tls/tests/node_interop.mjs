import * as crypto from 'node:crypto';
import * as tls from 'node:tls';

const openssl = process.versions.openssl;
if (typeof openssl !== 'string' || !openssl.startsWith('3.')) {
  process.stderr.write(`expected OpenSSL 3.x, got ${String(openssl)}\n`);
  process.exit(1);
}

const TIMEOUT_MS = 5000;

function parseArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (!arg.startsWith('--')) {
      throw new Error(`unexpected argument: ${arg}`);
    }
    const key = arg.slice(2);
    if (key === 'request-cert' || key === 'reject-unauthorized') {
      out[key] = true;
      continue;
    }
    const value = argv[i + 1];
    if (value === undefined) {
      throw new Error(`missing value for --${key}`);
    }
    out[key] = value;
    i += 1;
  }
  return out;
}

async function readStdin() {
  const chunks = [];
  for await (const chunk of process.stdin) {
    chunks.push(typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk);
  }
  return Buffer.concat(chunks).toString('utf8');
}

function parseSections(input) {
  const sections = {};
  let current = null;
  const lines = input.split(/\r?\n/);
  for (const line of lines) {
    const match = /^===([A-Z_]+)===$/.exec(line);
    if (match) {
      current = match[1];
      sections[current] = [];
    } else if (current !== null) {
      sections[current].push(line);
    }
  }
  const result = {};
  for (const [key, value] of Object.entries(sections)) {
    const body = value.join('\n').trim();
    if (body.length > 0) {
      result[key] = `${body}\n`;
    }
  }
  return result;
}

function fail(message) {
  process.stderr.write(`${message}\n`);
  process.exit(1);
}

function runGenRsa() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
  });
  const spkiDer = publicKey.export({ type: 'spki', format: 'der' });
  const pkcs8Pem = privateKey.export({ type: 'pkcs8', format: 'pem' });
  process.stdout.write(`OPENSSL ${openssl}\n`);
  process.stdout.write(`SPKI ${spkiDer.toString('base64')}\n`);
  process.stdout.write(pkcs8Pem);
}

async function runClient(args) {
  const port = Number(args.port);
  if (!Number.isInteger(port) || port <= 0 || port > 65535) {
    fail(`invalid --port: ${String(args.port)}`);
  }
  if (!args.servername) {
    fail('missing --servername');
  }
  const sections = parseSections(await readStdin());
  if (!sections.CA) {
    fail('missing CA section on stdin');
  }

  const options = {
    host: '127.0.0.1',
    port,
    servername: args.servername,
    ca: sections.CA,
    rejectUnauthorized: true,
  };
  if (sections.CERT) options.cert = sections.CERT;
  if (sections.KEY) options.key = sections.KEY;
  if (args['min-version']) options.minVersion = args['min-version'];
  if (args['max-version']) options.maxVersion = args['max-version'];
  if (args.ciphers) options.ciphers = args.ciphers;
  if (args['ecdh-curve']) options.ecdhCurve = args['ecdh-curve'];

  let protocol = null;
  let cipher = null;
  let ended = false;
  let done = false;
  const received = [];

  const socket = tls.connect(options);
  const timer = setTimeout(() => {
    if (!done) {
      done = true;
      socket.destroy();
      fail('client timeout');
    }
  }, TIMEOUT_MS);

  socket.on('secureConnect', () => {
    if (!socket.authorized) {
      done = true;
      clearTimeout(timer);
      socket.destroy();
      fail(`unauthorized: ${String(socket.authorizationError)}`);
    }
    protocol = socket.getProtocol();
    const info = socket.getCipher();
    cipher = info ? info.name : '';
    socket.write('ping');
  });

  socket.on('data', (chunk) => {
    received.push(chunk);
  });

  socket.on('end', () => {
    ended = true;
    socket.end();
  });

  socket.on('error', (err) => {
    if (!done) {
      done = true;
      clearTimeout(timer);
      fail(`client tls error: ${err.code || err.message}`);
    }
  });

  socket.on('close', (hadError) => {
    if (done) {
      return;
    }
    done = true;
    clearTimeout(timer);
    if (hadError) {
      fail('client closed with error');
    }
    if (!ended) {
      fail('client closed without clean TLS EOF');
    }
    const payload = Buffer.concat(received).toString('utf8');
    if (payload !== 'pong') {
      fail(`unexpected payload: ${JSON.stringify(payload)}`);
    }
    if (!protocol || !cipher) {
      fail(`missing negotiated parameters: protocol=${String(protocol)} cipher=${String(cipher)}`);
    }
    process.stdout.write(`OK ${protocol} ${cipher}\n`);
    process.exit(0);
  });
}

async function runServer(args) {
  const sections = parseSections(await readStdin());
  if (!sections.CERT || !sections.KEY) {
    fail('missing CERT or KEY section on stdin');
  }

  const options = {
    cert: sections.CERT,
    key: sections.KEY,
  };
  if (sections.CA) options.ca = sections.CA;
  if (args['request-cert']) {
    options.requestCert = true;
    options.rejectUnauthorized = Boolean(args['reject-unauthorized']);
  }
  if (args['min-version']) options.minVersion = args['min-version'];
  if (args['max-version']) options.maxVersion = args['max-version'];
  if (args.ciphers) options.ciphers = args.ciphers;

  let done = false;
  let handshakeComplete = false;
  const server = tls.createServer(options);

  const finishError = (message) => {
    if (done) {
      return;
    }
    done = true;
    clearTimeout(timer);
    process.stderr.write(`${message}\n`);
    server.close(() => process.exit(1));
    setTimeout(() => process.exit(1), 200).unref();
  };

  const timer = setTimeout(() => {
    finishError('server timeout');
  }, TIMEOUT_MS);

  server.on('error', (err) => {
    finishError(`server error: ${err.code || err.message}`);
  });

  server.on('tlsClientError', (err, tlsSocket) => {
    const auth = tlsSocket && tlsSocket.authorizationError ? ` auth=${String(tlsSocket.authorizationError)}` : '';
    finishError(`tlsClientError: ${err.code || err.message} (${err.message})${auth}`);
  });

  server.on('connection', (rawSocket) => {
    rawSocket.on('close', () => {
      if (!handshakeComplete && !done) {
        setTimeout(() => {
          if (!handshakeComplete && !done) {
            finishError('peer closed before TLS handshake completed');
          }
        }, 50).unref();
      }
    });
  });

  server.on('secureConnection', (socket) => {
    handshakeComplete = true;
    const protocol = socket.getProtocol();
    const info = socket.getCipher();
    const cipher = info ? info.name : '';
    const chunks = [];
    let replied = false;

    socket.on('data', (chunk) => {
      chunks.push(chunk);
      const data = Buffer.concat(chunks);
      if (!replied && data.length >= 4) {
        if (data.subarray(0, 4).toString('utf8') !== 'ping') {
          socket.destroy();
          finishError(`unexpected client payload: ${JSON.stringify(data.toString('utf8'))}`);
          return;
        }
        replied = true;
        socket.write('pong');
        socket.end();
      }
    });

    socket.on('error', (err) => {
      finishError(`server socket error: ${err.code || err.message}`);
    });

    socket.on('close', (hadError) => {
      if (done) {
        return;
      }
      if (hadError || !replied) {
        finishError(`server socket closed before completing exchange (hadError=${String(hadError)}, replied=${String(replied)})`);
        return;
      }
      if (!protocol || !cipher) {
        finishError(`missing negotiated parameters: protocol=${String(protocol)} cipher=${String(cipher)}`);
        return;
      }
      done = true;
      clearTimeout(timer);
      process.stdout.write(`OK ${protocol} ${cipher}\n`);
      server.close(() => process.exit(0));
      setTimeout(() => process.exit(0), 200).unref();
    });
  });

  server.listen({ host: '127.0.0.1', port: 0 }, () => {
    const addr = server.address();
    if (!addr || typeof addr === 'string') {
      finishError('failed to get listening port');
      return;
    }
    process.stdout.write(`READY ${addr.port}\n`);
  });
}

const [mode, ...rest] = process.argv.slice(2);
try {
  const args = parseArgs(rest);
  if (mode === 'gen-rsa') {
    runGenRsa();
  } else if (mode === 'client') {
    await runClient(args);
  } else if (mode === 'server') {
    await runServer(args);
  } else {
    fail(`unknown mode: ${String(mode)}`);
  }
} catch (err) {
  fail(err instanceof Error ? err.message : String(err));
}
