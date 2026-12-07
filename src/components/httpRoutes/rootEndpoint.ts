import express from 'express'
import { HTTP_LOGGER } from '../../utils/logging/common.js'
import { getPackageVersion } from '../../utils/version.js'
export const rootEndpointRoutes = express.Router()

rootEndpointRoutes.get('/', (req, res) => {
  const config = req.oceanNode.getConfig()
  if (!config.supportedNetworks) {
    HTTP_LOGGER.debug(`Supported networks not defined`)
  }
  const keyManager = req.oceanNode.getKeyManager()
  res.json({
    nodeId: keyManager.getPeerId().toString(),
    chainIds: config.supportedNetworks ? Object.keys(config.supportedNetworks) : [],
    providerAddress: keyManager.getEthAddress(),
    nodePublicKey: keyManager.getPublicKey(),
    software: 'Ocean-Node',
    version: getPackageVersion()
  })
})
