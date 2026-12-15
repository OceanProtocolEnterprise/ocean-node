import { expect } from 'chai'
import { deriveDid } from '@oceanprotocol/ddo-js'
import {
  DDO_SHORT_SCHEMA,
  ddoSchemaName
} from '../../../components/database/ddoSchemas.js'
import { buildShortDdoRecord } from '../../../components/Indexer/utils.js'
import { MetadataStates } from '../../../utils/constants.js'

// Only deprecated and revoked assets become short records. An asset that is end of life,
// temporarily disabled or unlisted keeps its full DDO, and the markets search its services.

const NFT_ADDRESS = '0xBB1081DbF3227bbB233Db68f7117114baBb43656'
const CHAIN_ID = 137
const DID_V4 = deriveDid(NFT_ADDRESS, CHAIN_ID, '4')
const DID_V5 = deriveDid(NFT_ADDRESS, CHAIN_ID, '5')
const service = { type: 'access', serviceEndpoint: 'https://node.example.com' }

const v5 = (state: number): Record<string, any> => ({
  '@context': ['https://www.w3.org/ns/credentials/v2'],
  id: DID_V5,
  version: '5.0.0',
  credentialSubject: {
    id: DID_V5,
    nftAddress: NFT_ADDRESS,
    chainId: CHAIN_ID,
    services: [service]
  },
  indexedMetadata: { nft: { state } }
})

const v4 = (state: number): Record<string, any> => ({
  '@context': ['https://w3id.org/did/v1'],
  id: DID_V4,
  version: '4.1.0',
  nftAddress: NFT_ADDRESS,
  chainId: CHAIN_ID,
  services: [service],
  indexedMetadata: { nft: { state } }
})

describe('ddoSchemaName', () => {
  const fullStates = [
    MetadataStates.ACTIVE,
    MetadataStates.END_OF_LIFE,
    MetadataStates.ORDERING_DISABLED,
    MetadataStates.UNLISTED
  ]

  for (const state of fullStates) {
    it(`keeps a full DDO in state ${state} in the index of its version`, () => {
      expect(ddoSchemaName(v5(state))).to.equal('op_ddo_v5.0.0')
      expect(ddoSchemaName(v4(state))).to.equal('op_ddo_v4.1.0')
    })
  }

  for (const state of [MetadataStates.DEPRECATED, MetadataStates.REVOKED]) {
    it(`puts a full DDO in state ${state} in the short index`, () => {
      expect(ddoSchemaName(v5(state))).to.equal(DDO_SHORT_SCHEMA)
    })
  }

  for (const state of Object.values(MetadataStates)) {
    it(`puts a short record in state ${state} in the short index`, () => {
      expect(ddoSchemaName(buildShortDdoRecord(v5(0), CHAIN_ID, state))).to.equal(
        DDO_SHORT_SCHEMA
      )
    })
  }

  it('keeps a DDO that is not indexed yet in the index of its version', () => {
    const notIndexed = v5(0)
    delete notIndexed.indexedMetadata
    expect(ddoSchemaName(notIndexed)).to.equal('op_ddo_v5.0.0')
  })
})
