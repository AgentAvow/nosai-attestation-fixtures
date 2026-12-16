# AgentAvow cases for the NOSAI blind round (December 2026)

The inputs for six cases, `AV-01` to `AV-06`, that AgentAvow contributes to the blind round in
[NOSAI-Federation/community Discussion #14](https://github.com/NOSAI-Federation/community/discussions/14).
This folder is separate from the v1.0.0 fixtures at the root of this repository, which stay an
open regression set.

- `inputs/` holds the frozen case bytes: one folder per case and `inputs/INSTRUCTIONS.md`, which
  says what to record for each case. Start there.
- `manifest.json` lists the SHA-256, size and, for fetched files, the source of every file under
  `inputs/`. Check every file against it before you evaluate.

## Hashes

| What | SHA-256 |
|---|---|
| `manifest.json` | `372dce4ba987515c68f7d6929d1bad3deddde456314d5411fc39be50227ac785` |
| AgentAvow's commitment to its results for these cases | `0147cf2a8a46018d022cae07277e9a997b1e84915d015950fb18af2cac2fc82e` |

The commitment is a salted SHA-256 over AgentAvow's own results for these cases, which name this
manifest by its hash. AgentAvow's results, the salt, the commitment's full construction and the
offline verifier are not in this folder. They are published at reveal, after participants have
committed to their own results. Nothing here changes after publication; a correction would be a
new, separately committed version that names the one it replaces.

Keep every file byte for byte (this repository's `.gitattributes` turns off line-ending
conversion). Don't unpack or run anything in the tarballs; hash them.

## License

Same terms as the rest of this repository (see `LICENSE`). The files AgentAvow wrote or issued
(`README.md`, `manifest.json`, `inputs/INSTRUCTIONS.md`, each `case.json`, `policy.json` and
`rules/`, the attestations, keys, revocation lists, fetch logs and synthetic artifacts) are
CC BY 4.0, Copyright (c) 2026 AgentAvow. The npm tarballs
`inputs/AV-02/artifact/server-memory-2026.8.31.tgz` and
`inputs/AV-05/artifact/server-memory-2026.7.4.tgz` and the npm registry records
`inputs/AV-0{2,5}/registry/packument.json` are redistributed unmodified from
registry.npmjs.org under the terms of the modelcontextprotocol/servers project. Their
`package.json` says `"license": "SEE LICENSE IN LICENSE"` but these tarballs ship no LICENSE
file; the project's license text, as shipped in `@modelcontextprotocol/server-filesystem`, is in
`../third-party-licenses/`. AgentAvow claims no rights in them.
