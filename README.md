# ClawGuardian

ClawGuardian reviews JavaScript, TypeScript, skill instructions, MCP configuration,
and shell hooks for static security findings. It reads files as data without
installing or running the scanned skill.

## Run locally

```sh
npm ci
npm run build
node dist/cli/index.js scan ./my-skill
node dist/cli/index.js ci ./my-skill --format sarif --output findings.sarif
```

CI mode exits 1 when findings block the scan. Add `--fail-on-review` to fail on
findings requiring manual review. JSON and SARIF can go to standard output or a
file with `--output`.

**Passed Static Scan** means the scan did not reach a configured review or
block threshold. Review findings before installing a skill. The analysis uses
syntax and text rules and may miss indirect data flows or flag legitimate code.

## GitHub Actions

After checkout, call the composite action using a reviewed commit SHA. To put
results in GitHub's Security tab, enable code scanning and give the upload job
`security-events: write`. Fork PR credentials may have limited upload access.

```yaml
- uses: up2itnow0822/clawpowers-guardian@REVIEWED_COMMIT_SHA
  id: guardian
  with:
    path: skills/example
    fail-on-review: "true"
- uses: github/codeql-action/upload-sarif@v4
  if: ${{ always() && steps.guardian.outputs.sarif != '' }}
  with:
    sarif_file: ${{ steps.guardian.outputs.sarif }}
```

The model scores represent static findings only. Paths in SARIF resolve
relative to the checkout when the CLI runs from its root.

## Development

```sh
npm ci
npm run build
npm test -- --runInBand
```

[MIT License](LICENSE)

The Action fails on review by default and enforces a 60-second scan deadline.
Only complete SARIF is exposed. Reports identify the checked-out commit,
scanner version and compiled source-rule digest. External rule feeds are
disabled. Only bundled rules run.
