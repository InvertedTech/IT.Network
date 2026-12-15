'use strict'

// Test-only JS Protomux oracle for IT.Network.Multiplexing interoperability tests (docs/05-harness.md). It is never
// shipped or used in production. It speaks one JSON object per stdout line.
//
//   node protomux-oracle.js <package-dir> fixtures          print wire fixtures captured between two JS Protomux instances
//   node protomux-oracle.js <package-dir> peer <port>       connect to 127.0.0.1:<port> and run the live peer script
//
// <package-dir> is tests/interop/protomux-<version> (installed with `npm ci --ignore-scripts`). Over TCP each Protomux
// message is framed with a uint24 little-endian length, as IT.Network.Multiplexing frames messages over a secure session.
//
// Live peer script:
//   - pairs 'itnet/echo': channel messages of type 0 are echoed back as type 1; type 2 closes the channel;
//   - opens 'itnet/js' (id 'abcd', handshake 'from-js'), and once open sends a corked batch of three type-0 messages
//     ('one', 'two', 'three') and one 60000-byte deterministic type-1 message;
//   - rejects every other protocol (Protomux default for unpaired opens);
//   - emits events: ready, open, message, close, error; exits when stdin closes or the socket ends.

const path = require('path')
const net = require('net')
const { createRequire } = require('module')

const [packageDir, mode, ...args] = process.argv.slice(2)
const load = createRequire(path.join(path.resolve(packageDir), 'package.json'))
const Protomux = load('protomux')
const c = load('compact-encoding')
const { Duplex } = load('streamx')
const b4a = load('b4a')
const version = load('protomux/package.json').version

const emit = (obj) => process.stdout.write(JSON.stringify(obj) + '\n')
const hex = (buf) => b4a.toString(buf, 'hex')

function payload (length) {
  const out = b4a.alloc(length)
  for (let i = 0; i < length; i++) out[i] = (i * 31 + 7) & 0xff
  return out
}

// A message-preserving in-memory pipe: every write of one side becomes one 'data' event on the other.
function capturePair (log) {
  const sides = {}
  for (const name of ['a', 'b']) {
    sides[name] = new Duplex({
      write (data, cb) {
        log.push({ from: name, hex: hex(data) })
        sides[name === 'a' ? 'b' : 'a'].push(data)
        cb(null)
      }
    })
  }
  return sides
}

const tick = () => new Promise((resolve) => setImmediate(resolve))

async function settle () {
  for (let i = 0; i < 20; i++) await tick()
}

async function fixtures () {
  const frames = []
  const { a, b } = capturePair(frames)
  const ma = new Protomux(a)
  const mb = new Protomux(b)
  const scenarios = []

  async function scenario (name, fn) {
    const start = frames.length
    await fn()
    await settle()
    scenarios.push({ name, frames: frames.slice(start) })
  }

  const received = []
  const messages = (who) => [
    { encoding: c.raw, onmessage: (m) => received.push({ who, type: 0, hex: hex(m) }) },
    { encoding: c.raw, onmessage: (m) => received.push({ who, type: 1, hex: hex(m) }) }
  ]

  let ca, cb
  await scenario('open-with-id-and-handshake', async () => {
    mb.pair({ protocol: 'itnet/fixture', id: b4a.from('abcd') }, () => {
      cb = mb.createChannel({ protocol: 'itnet/fixture', id: b4a.from('abcd'), handshake: c.raw, messages: messages('b') })
      cb.open(b4a.from('world'))
    })
    ca = ma.createChannel({ protocol: 'itnet/fixture', id: b4a.from('abcd'), handshake: c.raw, messages: messages('a') })
    ca.open(b4a.from('hello'))
  })

  await scenario('messages', async () => {
    ca.messages[0].send(b4a.from('ping'))
    ca.messages[1].send(payload(300))
    cb.messages[0].send(b4a.alloc(0))
  })

  await scenario('corked-batch', async () => {
    ca.cork()
    ca.messages[0].send(b4a.from('one'))
    ca.messages[1].send(b4a.from('two'))
    ca.messages[0].send(b4a.from('three'))
    ca.uncork()
  })

  let cn
  await scenario('open-without-id-or-handshake', async () => {
    mb.pair({ protocol: 'itnet/plain' }, () => {
      mb.createChannel({ protocol: 'itnet/plain' }).open()
    })
    cn = ma.createChannel({ protocol: 'itnet/plain' })
    cn.open()
  })

  await scenario('reject', async () => {
    ma.createChannel({ protocol: 'itnet/unknown', onclose: () => {} }).open()
  })

  await scenario('close', async () => {
    ca.close()
  })

  await scenario('close-second', async () => {
    cn.close()
  })

  const uints = [0, 1, 0xfc, 0xfd, 0xffff, 0x10000, 0xffffffff, 0x100000000, Number.MAX_SAFE_INTEGER]
  const strings = ['', 'itnet/fixture', 'ünïcødé ✓']

  emit({
    event: 'fixtures',
    protomux: version,
    compactEncoding: require(path.join(path.resolve(packageDir), 'node_modules', 'compact-encoding', 'package.json')).version,
    scenarios,
    received,
    uints: uints.map((v) => ({ value: String(v), hex: hex(c.encode(c.uint, v)) })),
    strings: strings.map((v) => ({ value: v, hex: hex(c.encode(c.string, v)) }))
  })
}

// Frames each Protomux message with a uint24 little-endian length over a TCP socket.
function framedSocket (socket) {
  let pending = b4a.alloc(0)
  const stream = new Duplex({
    write (data, cb) {
      if (data.byteLength > 0xffffff) return cb(new Error('frame too large'))
      const header = b4a.alloc(3)
      header[0] = data.byteLength & 0xff
      header[1] = (data.byteLength >>> 8) & 0xff
      header[2] = (data.byteLength >>> 16) & 0xff
      socket.write(b4a.concat([header, data]))
      cb(null)
    },
    final (cb) {
      socket.end()
      cb(null)
    }
  })
  socket.on('data', (chunk) => {
    pending = b4a.concat([pending, chunk])
    while (pending.byteLength >= 3) {
      const length = pending[0] | (pending[1] << 8) | (pending[2] << 16)
      if (pending.byteLength < 3 + length) break
      const frame = pending.subarray(3, 3 + length)
      pending = pending.subarray(3 + length)
      if (length > 0) stream.push(b4a.from(frame))
    }
  })
  socket.on('end', () => stream.push(null))
  socket.on('error', (err) => stream.destroy(err))
  socket.on('close', () => stream.destroy())
  return stream
}

async function peer (port) {
  const socket = net.connect(Number(port), '127.0.0.1')
  await new Promise((resolve, reject) => {
    socket.once('connect', resolve)
    socket.once('error', reject)
  })
  const stream = framedSocket(socket)
  const mux = new Protomux(stream)
  stream.on('close', () => {
    emit({ event: 'closed' })
    process.exit(0)
  })

  const echo = (protocol, id) => {
    const channel = mux.createChannel({
      protocol,
      id,
      unique: false,
      handshake: c.raw,
      messages: [
        { encoding: c.raw, onmessage: (m) => { emit({ event: 'message', protocol, type: 0, length: m.byteLength, hex: m.byteLength <= 64 ? hex(m) : null }); channel.messages[1].send(m) } },
        { encoding: c.raw, onmessage: (m) => emit({ event: 'message', protocol, type: 1, length: m.byteLength }) },
        { encoding: c.raw, onmessage: () => channel.close() }
      ],
      onopen: (handshake) => emit({ event: 'open', protocol, id: id ? hex(id) : null, handshake: hex(handshake || b4a.alloc(0)) }),
      onclose: (isRemote) => emit({ event: 'close', protocol, remote: isRemote })
    })
    return channel
  }

  mux.pair({ protocol: 'itnet/echo' }, (id) => {
    echo('itnet/echo', id).open(b4a.from('echo-ready'))
  })

  const js = mux.createChannel({
    protocol: 'itnet/js',
    id: b4a.from('abcd'),
    handshake: c.raw,
    messages: [{ encoding: c.raw }, { encoding: c.raw }],
    onopen: (handshake) => {
      emit({ event: 'open', protocol: 'itnet/js', id: 'abcd', handshake: hex(handshake || b4a.alloc(0)) })
      js.cork()
      js.messages[0].send(b4a.from('one'))
      js.messages[0].send(b4a.from('two'))
      js.messages[0].send(b4a.from('three'))
      js.uncork()
      js.messages[1].send(payload(60000))
    },
    onclose: (isRemote) => emit({ event: 'close', protocol: 'itnet/js', remote: isRemote })
  })
  js.open(b4a.from('from-js'))

  process.stdin.on('end', () => {
    stream.end()
    setTimeout(() => process.exit(0), 200)
  })
  process.stdin.resume()
  emit({ event: 'ready', protomux: version })
}

async function main () {
  if (mode === 'fixtures') return fixtures()
  if (mode === 'peer') return peer(args[0])
  throw new Error('unknown mode ' + mode)
}

main().catch((err) => {
  emit({ event: 'error', message: String(err && err.stack ? err.stack : err) })
  process.exit(1)
})
