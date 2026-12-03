# Parameter Scripts

These scripts will run the parameter setup programs in the `examples` folder and move the resulting `.params`
and `.checksum` files to `mainnet*` folder under the `src` directory.

If the parameter size has changed, you will need to manually update these in each corresponding struct.

## Protocol controls

The program and Leo source are in `parameters/src/aleo_protocol_controls/`.
Rebuild the Aleo instructions with `parameters/src/aleo_protocol_controls/leo/build.sh`.
Use the Leo version pinned by that script.

Generate both networks' circuit keys with:

```bash
bash parameters/scripts/mainnet/aleo_protocol_controls.sh
bash parameters/scripts/testnet/aleo_protocol_controls.sh
```

Each script updates the network's `resources/aleo_protocol_controls/submit_votes.metadata`
and `submit_votes.verifier`. It also updates the program checksum and moves the versioned
proving key to `~/.aleo/resources/`. Upload each proving key to its network's parameter
bucket before releasing the change. Proving keys are not committed to Git.
