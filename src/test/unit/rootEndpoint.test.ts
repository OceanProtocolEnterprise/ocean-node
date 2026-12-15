import { expect } from 'chai'
import sinon from 'sinon'
import { Readable, Writable } from 'stream'
import { rootEndpointRoutes } from '../../components/httpRoutes/rootEndpoint.js'
import { StatusHandler } from '../../components/core/handler/statusHandler.js'
import { PROTOCOL_COMMANDS } from '../../utils/constants.js'

// Pull the GET / handler straight out of the express router stack, so we exercise the real
// route logic without starting a server.
function rootHandler(): (req: any, res: any) => Promise<void> {
  const layer = (rootEndpointRoutes as any).stack.find(
    (l: any) => l.route?.path === '/' && l.route.methods.get
  )
  if (!layer) throw new Error('route GET / not found')
  return layer.route.stack[0].handle
}

// a writable response that records what the route sets and what it pipes or sends
function fakeResponse() {
  const chunks: Buffer[] = []
  const res: any = new Writable({
    write(chunk, _encoding, callback) {
      chunks.push(Buffer.from(chunk))
      callback()
    }
  })
  res.statusCode = undefined
  res.contentType = undefined
  res.sent = undefined
  res.status = (code: number) => {
    res.statusCode = code
    return res
  }
  res.type = (type: string) => {
    res.contentType = type
    return res
  }
  res.send = (body: unknown) => {
    res.sent = body
    return res
  }
  res.body = () => Buffer.concat(chunks).toString('utf8')
  res.finished = new Promise((resolve) => res.on('finish', resolve))
  return res
}

function makeRequest(query: Record<string, string> = {}) {
  return {
    query,
    caller: '127.0.0.1',
    oceanNode: {
      getKeyManager: () => ({
        getPeerId: () => ({ toString: () => '16Uiu2HAmTestPeerId' })
      })
    }
  }
}

describe('GET / (root endpoint)', () => {
  let handle: sinon.SinonStub

  beforeEach(() => {
    handle = sinon.stub(StatusHandler.prototype, 'handle')
  })

  afterEach(() => {
    sinon.restore()
  })

  it('serves the basic status of this node as JSON', async () => {
    const status = { id: '16Uiu2HAmTestPeerId', publicKey: '0201', version: '4.2.2' }
    handle.resolves({
      status: { httpStatus: 200 },
      stream: Readable.from([JSON.stringify(status)])
    })
    const res = fakeResponse()
    await rootHandler()(makeRequest(), res)
    await res.finished

    const command = handle.firstCall.args[0]
    expect(command.command).to.equal(PROTOCOL_COMMANDS.STATUS)
    expect(command.node).to.equal('16Uiu2HAmTestPeerId')
    expect(command.detailed).to.equal(false)
    expect(command.clientChallenge).to.equal(undefined)
    expect(command.caller).to.equal('127.0.0.1')
    expect(res.statusCode).to.equal(200)
    expect(res.contentType).to.equal('application/json')
    expect(JSON.parse(res.body())).to.deep.equal(status)
  })

  it('forwards detailed and clientChallenge from the query', async () => {
    handle.resolves({ status: { httpStatus: 200 }, stream: Readable.from(['{}']) })
    const res = fakeResponse()
    await rootHandler()(makeRequest({ detailed: 'TRUE', clientChallenge: 'abc' }), res)
    await res.finished

    const command = handle.firstCall.args[0]
    expect(command.detailed).to.equal(true)
    expect(command.clientChallenge).to.equal('abc')
  })

  it('keeps the status code of a streamed error response', async () => {
    handle.resolves({
      status: { httpStatus: 429 },
      stream: Readable.from(['Rate limit exceeded'])
    })
    const res = fakeResponse()
    await rootHandler()(makeRequest({ clientChallenge: 'abc' }), res)
    await res.finished

    expect(res.statusCode).to.equal(429)
    expect(res.contentType).to.equal(undefined)
    expect(res.body()).to.equal('Rate limit exceeded')
  })

  it('sends the error when the handler returns no stream', async () => {
    handle.resolves({ status: { httpStatus: 400, error: 'Invalid clientChallenge' } })
    const res = fakeResponse()
    await rootHandler()(makeRequest({ clientChallenge: 'x' }), res)

    expect(res.statusCode).to.equal(400)
    expect(res.sent).to.equal('Invalid clientChallenge')
  })
})
