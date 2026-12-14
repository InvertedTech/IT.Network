'use strict'

// Test-only JS Hyperswarm oracle for IT.Network discovery interoperability tests (docs/05-harness.md). It is never
// shipped or used in production. It plays a legacy Hyperswarm app (classical Noise only, no PQC session) on a loopback
// testnet and speaks one JSON object per stdout line.
//
//   node swarm-oracle.js <package-dir> <bootstrap-port> join <topic-hex> <seed-hex> <server|client|both>
//
// <package-dir> is a pinned hyperswarm-<version> directory (installed with `npm ci --ignore-scripts`). Every connection
// gets a short non-PQC greeting, as a legacy app would send application data; incoming data is counted, not parsed.
// Runs until stdin closes.

const path = require('path')
const { createRequire } = require('module')

const [packageDir, bootstrapPort, command, ...args] = process.argv.slice(2)
const load = createRequire(path.join(path.resolve(packageDir), 'package.json'))
const Hyperswarm = load('hyperswarm')
const DHT = load('hyperdht')
const version = load('hyperswarm/package.json').version

const emit = (obj) => process.stdout.write(JSON.stringify(obj) + '\n')
const hex = (buf) => (buf ? Buffer.from(buf).toString('hex') : null)
const fromHex = (s) => Buffer.from(s, 'hex')

async function main () {
  if (command !== 'join') throw new Error('unknown command ' + command)
  const [topicHex, seedHex, mode] = args
  const dht = new DHT({ host: '127.0.0.1', firewalled: true, bootstrap: [{ host: '127.0.0.1', port: Number(bootstrapPort) }] })
  await dht.ready()
  const swarm = new Hyperswarm({ dht, keyPair: DHT.keyPair(fromHex(seedHex)) })
  emit({ event: 'ready', version, publicKey: hex(swarm.keyPair.publicKey) })

  swarm.on('connection', (socket, info) => {
    const remotePublicKey = hex(socket.remotePublicKey)
    let received = 0
    emit({ event: 'connection', remotePublicKey, initiator: socket.isInitiator })
    socket.on('data', (data) => { received += data.length })
    socket.on('error', () => {})
    socket.on('close', () => emit({ event: 'connection-closed', remotePublicKey, received }))
    socket.write(Buffer.from('legacy hyperswarm hello\n'))
  })

  const discovery = swarm.join(fromHex(topicHex), { server: mode !== 'client', client: mode !== 'server' })
  await discovery.flushed()
  emit({ event: 'joined' })

  await new Promise((resolve) => {
    process.stdin.on('end', resolve)
    process.stdin.on('close', resolve)
    process.stdin.resume()
  })
  await swarm.destroy()
  await dht.destroy({ force: true })
}

main().catch((err) => {
  emit({ event: 'error', message: String(err && err.stack ? err.stack : err) })
  process.exit(1)
})
