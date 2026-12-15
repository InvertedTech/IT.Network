'use strict'

// Test-only JS oracle for IT.HyperDHT interoperability tests (docs/05-harness.md). It is never shipped or used in
// production. It joins a loopback testnet and speaks one JSON object per stdout line.
//
//   node oracle.js <package-dir> <bootstrap-port> <command> [args...]
//
// <package-dir> is one of the pinned hyperdht-<version> directories (installed with `npm ci --ignore-scripts`).
// ITNET_ORACLE_HOST (bind address) and ITNET_ORACLE_BOOTSTRAP_HOST default to 127.0.0.1 and ITNET_ORACLE_FIREWALLED to
// true; the container bootstrap test (native/docker-bootstrap-test.sh) overrides them. ITNET_ORACLE_RELAY_THROUGH (relay public key, hex)
// makes the server and client pair through that blind relay: the server disables holepunching and the client disables the
// fast-open and LAN paths, as in native/docker-relay-test.sh.
// Commands:
//   server <seed-hex>                      echo every connection; runs until stdin closes
//   client <public-key-hex> <bytes>        connect, send <bytes> deterministic bytes, verify the echo, then end
//   immutable-get <hash-hex>
//   mutable-put <seed-hex> <value-hex> <seq>
//   announce <topic-hex> <seed-hex>
//   lookup <topic-hex>

const path = require('path')
const crypto = require('crypto')
const { createRequire } = require('module')

const [packageDir, bootstrapPort, command, ...args] = process.argv.slice(2)
const load = createRequire(path.join(path.resolve(packageDir), 'package.json'))
const DHT = load('hyperdht')
const version = load('hyperdht/package.json').version

const emit = (obj) => process.stdout.write(JSON.stringify(obj) + '\n')
const hex = (buf) => (buf ? Buffer.from(buf).toString('hex') : null)
const fromHex = (s) => Buffer.from(s, 'hex')

function relayKey () {
  const key = process.env.ITNET_ORACLE_RELAY_THROUGH
  return key ? fromHex(key) : null
}

function payload (length) {
  const out = Buffer.alloc(length)
  for (let i = 0; i < length; i++) out[i] = (i * 31 + 7) & 0xff
  return out
}

async function main () {
  const host = process.env.ITNET_ORACLE_HOST || '127.0.0.1'
  const bootstrapHost = process.env.ITNET_ORACLE_BOOTSTRAP_HOST || '127.0.0.1'
  const firewalled = process.env.ITNET_ORACLE_FIREWALLED !== 'false'
  const dht = new DHT({ host, firewalled, bootstrap: [{ host: bootstrapHost, port: Number(bootstrapPort) }] })
  await dht.ready()
  emit({ event: 'ready', version, publicKey: hex(dht.defaultKeyPair.publicKey) })

  try {
    switch (command) {
      case 'server': await server(dht, fromHex(args[0])); break
      case 'client': await client(dht, fromHex(args[0]), Number(args[1])); break
      case 'immutable-get': {
        const res = await dht.immutableGet(fromHex(args[0]))
        emit({ event: 'result', value: res ? hex(res.value) : null })
        break
      }
      case 'mutable-put': {
        const keyPair = DHT.keyPair(fromHex(args[0]))
        await dht.mutablePut(keyPair, fromHex(args[1]), { seq: Number(args[2]) })
        emit({ event: 'result', publicKey: hex(keyPair.publicKey) })
        break
      }
      case 'announce': {
        const keyPair = DHT.keyPair(fromHex(args[1]))
        await dht.announce(fromHex(args[0]), keyPair).finished()
        emit({ event: 'result', publicKey: hex(keyPair.publicKey) })
        break
      }
      case 'lookup': {
        const peers = new Set()
        for await (const reply of dht.lookup(fromHex(args[0]))) {
          for (const peer of reply.peers) peers.add(hex(peer.publicKey))
        }
        emit({ event: 'result', peers: [...peers] })
        break
      }
      default: throw new Error('unknown command ' + command)
    }
  } finally {
    await dht.destroy({ force: true })
  }
}

async function server (dht, seed) {
  const keyPair = DHT.keyPair(seed)
  const relayThrough = relayKey()
  const srv = dht.createServer(relayThrough ? { holepunch: false, relayThrough } : {}, (socket) => {
    const hash = crypto.createHash('sha256')
    let length = 0
    socket.on('data', (data) => {
      hash.update(data)
      length += data.length
      socket.write(data)
    })
    socket.on('end', () => {
      emit({ event: 'connection-ended', remotePublicKey: hex(socket.remotePublicKey), handshakeHash: hex(socket.handshakeHash), length, sha256: hash.digest('hex') })
      socket.end()
    })
    socket.on('error', (err) => emit({ event: 'connection-error', message: err.message }))
  })
  await srv.listen(keyPair)
  emit({ event: 'listening', publicKey: hex(keyPair.publicKey) })
  await new Promise((resolve) => {
    process.stdin.on('end', resolve)
    process.stdin.on('close', resolve)
    process.stdin.resume()
  })
  await srv.close()
}

async function client (dht, publicKey, length) {
  const relayThrough = relayKey()
  const socket = dht.connect(publicKey, relayThrough ? { relayThrough, fastOpen: false, localConnection: false } : {})
  const data = payload(length)
  const received = []
  let receivedLength = 0
  await new Promise((resolve, reject) => {
    socket.on('error', reject)
    socket.on('open', () => {
      emit({ event: 'connected', remotePublicKey: hex(socket.remotePublicKey), handshakeHash: hex(socket.handshakeHash) })
      socket.write(data)
    })
    socket.on('data', (chunk) => {
      received.push(chunk)
      receivedLength += chunk.length
      if (receivedLength >= length) socket.end()
    })
    socket.on('close', resolve)
  })
  const echo = Buffer.concat(received)
  emit({ event: 'result', length: echo.length, echoed: echo.equals(data), sha256: crypto.createHash('sha256').update(data).digest('hex') })
}

main().catch((err) => {
  emit({ event: 'error', message: String(err && err.stack ? err.stack : err) })
  process.exit(1)
})
