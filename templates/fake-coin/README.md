# fake-coin template

Mintable fake coin (TreasuryCap to publisher) for hostile-token fork tests.

Publish ONLY onto a ForkSUI fork: `forksui publish templates/fake-coin --as <seeded-addr>`. Never `sui client publish` against a fork (it can overwrite your real `Published.toml` [mainnet] entry). Minting/dealing in setup stamps YELLOW; inside the exploit stamps RED.
