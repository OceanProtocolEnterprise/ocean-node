import { DDOManager, ddoElasticMappings } from '@oceanprotocol/ddo-js'
import { MetadataStates } from '../../utils/constants.js'

// The groups of DDOs, one for each DDO version: an index on Elasticsearch. The node status
// lists them as its supported schemas.
// "op_ddo_short" is a node-side group for the short records of deprecated and revoked
// assets. An asset in another state keeps its full DDO in the group of its version, where
// the searches on its services, metadata and text find it.
export const DDO_SHORT_SCHEMA = 'op_ddo_short'
export const DDO_SCHEMA_NAMES: string[] = [
  ...ddoElasticMappings.map((mapping: { index: string }) => mapping.index),
  DDO_SHORT_SCHEMA
]

const SHORT_RECORD_VERSION = 'deprecated'
const SHORT_RECORD_STATES: number[] = [MetadataStates.DEPRECATED, MetadataStates.REVOKED]

// the group of a DDO; undefined for a DDO with no version
export function ddoSchemaName(ddo: Record<string, any>): string | undefined {
  const ddoData = DDOManager.getDDOClass(ddo).getDDOData()
  const state =
    'indexedMetadata' in ddoData ? ddoData?.indexedMetadata?.nft?.state : undefined
  if (ddo.version === SHORT_RECORD_VERSION || SHORT_RECORD_STATES.includes(state)) {
    return DDO_SHORT_SCHEMA
  }
  return ddo.version ? `op_ddo_v${ddo.version}` : undefined
}
