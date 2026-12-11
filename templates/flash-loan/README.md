# flash-loan template

Flash-loan receiver skeleton for fork PoCs. Adapt the callback to the target protocol's hot-potato receipt type.

Publish ONLY onto a ForkSUI fork: `forksui publish templates/flash-loan --as <seeded-addr>`. Never `sui client publish` against a fork (it can overwrite your real `Published.toml` [mainnet] entry). Minting/dealing in setup stamps YELLOW; inside the exploit stamps RED.
