import { expect } from 'chai'
import { rootEndpointRoutes } from '../../components/httpRoutes/rootEndpoint.js'
import { getPackageVersion } from '../../utils/version.js'

// Pull the GET / handler straight out of the express router stack, so we exercise the real
// route logic without starting a server.
function rootHandler(): (req: any, res: any) => any {
  const layer = (rootEndpointRoutes as any).stack.find(
    (l: any) => l.route?.path === '/' && l.route.methods.get
  )
  if (!layer) throw new Error('route GET / not found')
  return layer.route.stack[0].handle
}

function fakeResponse() {
  const res: any = { body: undefined }
  res.json = (body: unknown) => {
    res.body = body
    return res
  }
  return res
}

function makeRequest(supportedNetworks?: Record<string, unknown>) {
  return {
    oceanNode: {
      getConfig: () => ({ supportedNetworks }),
      getKeyManager: () => ({
        getPeerId: () => ({ toString: () => '16Uiu2HAmTestPeerId' }),
        getEthAddress: () => '0x0000000000000000000000000000000000000001',
        getPublicKey: () => new Uint8Array([2, 1])
      })
    }
  }
}

describe('GET / (root endpoint)', () => {
  it('reports the running package version', () => {
    const res = fakeResponse()
    rootHandler()(makeRequest({ '11155111': {} }), res)

    expect(res.body.software).to.equal('Ocean-Node')
    expect(res.body.version).to.equal(getPackageVersion())
    expect(res.body.version).to.not.equal('0.0.1')
  })

  it('returns node identity and supported chains', () => {
    const res = fakeResponse()
    rootHandler()(makeRequest({ '10': {}, '11155111': {} }), res)

    expect(res.body.nodeId).to.equal('16Uiu2HAmTestPeerId')
    expect(res.body.providerAddress).to.equal(
      '0x0000000000000000000000000000000000000001'
    )
    expect(res.body.chainIds).to.deep.equal(['10', '11155111'])
  })

  it('returns an empty chain list when no networks are configured', () => {
    const res = fakeResponse()
    rootHandler()(makeRequest(undefined), res)

    expect(res.body.chainIds).to.deep.equal([])
  })
})
