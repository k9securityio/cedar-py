# Release Process

Releasing a new `cedarpy` version is a tag-driven process. Pushing a `v*` tag triggers the `release` job in
`.github/workflows/CI.yml`, which builds wheels on every platform, generates SLSA build-provenance attestations, and
publishes to PyPI via [Trusted Publishing](https://docs.pypi.org/trusted-publishers/) (OIDC — no long-lived tokens).

## Prerequisites (one-time)

- PyPI trusted publisher configured for `cedarpy` at https://pypi.org/manage/project/cedarpy/settings/publishing/ with:
    - Owner `k9securityio`, repository `cedar-py`, workflow `CI.yml`, environment `pypi-release`
- GitHub environment `pypi-release` configured in repo Settings → Environments with:
    - Deployment tags restricted to pattern `v*`
    - Required reviewer (maintainer) — provides a manual approval gate on every release
    - Prevent self-review: off (single-maintainer setup)

## Release steps

### 1. Open a release PR

```bash
git checkout main && git pull
git checkout -b release/X.Y.Z
```

Update four files:

- `Cargo.toml` — bump the `version` field (line 5)
- `README.md` — update the `cedarpy release` cell in the compatibility table
- `Cargo.lock` — regenerate by running `cargo build`
- `CHANGELOG.md` — promote the `[Unreleased]` section to a new `[X.Y.Z] - YYYY-MM-DD` heading. Add a fresh empty `[Unreleased]` block above it, and add the new comparison link in the footer references (and update the `[Unreleased]` link to `vX.Y.Z...HEAD`)

If `CHANGELOG.md`'s `[Unreleased]` section is thin or missing entries that should be there, fill them in from `git log v<previous>..main` before promoting it. Contributors are expected to update `[Unreleased]` in their PRs, but this is the maintainer's last chance to catch gaps.

Review every crate change since the last release. Build scripts and proc macros run while the wheels are built, so a bad crate version can alter a published wheel:

```bash
git fetch --tags
git diff v<previous> -- Cargo.lock
make cargo-deny
```

For each crate that was added or changed version, check that:

- A commit or PR since the last release explains it. Investigate any change you can't trace to one.
- The version was published at least 7 days ago (14 for a semver-major), unless it is a security fix. See "Version-selection policy" in `CLAUDE.md`.
- The published code matches what its release notes say. `https://diff.rs/<crate>/<old>/<new>` compares the files published to crates.io, which can differ from the GitHub repository. Look first at `build.rs`, proc macros, and new code that uses the network, files, environment variables or processes.
- A crate that is new to the lockfile is one its parent should need. `cargo tree --locked --target all -i <crate>` shows what pulls it in.

`make cargo-deny` needs [cargo-deny](https://github.com/EmbarkStudios/cargo-deny) installed. It fails on yanked versions and crates from outside crates.io, and only warns about advisories. For each warning, decide whether cedarpy can reach the affected code. If it can, take the fix before releasing. If it can't, say why in the PR.

Update a crate that fails one of these checks, or hold the release. Record what you reviewed in the release PR's description. Repeat the review if `Cargo.lock` changes after it.

Commit with a message whose body is the draft release notes:

```bash
git commit -am "release: bump version to X.Y.Z

<summary of changes since last release>"
```

Run the corpus suites locally on the release branch, against a release-mode build:

```bash
maturin develop --release
make corpus-tests
```

CI does not run them: they cover Cedar's whole fuzzer corpus and take several minutes, so they are opt-in. The release is the last point to catch a regression they would find. Do not open the PR until they pass. A corpus-size guard (such as the `.cedar` file count in `test_corpus_policies_convert_to_pst`) can fail because upstream shipped a smaller corpus with an engine bump. Lower that guard deliberately, in its own commit, after checking that the smaller count comes from the corpus and not from cedarpy.

Open the PR, wait for CI green across all platforms, and merge.

After the merge, leave the `release/X.Y.Z` branch in place — both the local branch and the remote branch. Do not delete them as part of release cleanup.

### 2. Tag and push

From updated `main`:

```bash
git checkout main && git pull
git tag -a vX.Y.Z -m "cedarpy vX.Y.Z"
git push origin vX.Y.Z
```

The tag push triggers a full CI run plus the `release` job.

### 3. Approve the deployment

The `release` job pauses at the `pypi-release` environment waiting for reviewer approval.

1. Open the CI run on the tag in the Actions tab
2. Click **Review deployments** → select `pypi-release` → **Approve and deploy**

The job then:

1. Downloads all wheel + sdist artifacts from the build-matrix jobs
2. Generates SLSA provenance attestations via `actions/attest-build-provenance`
3. Runs `maturin upload --skip-existing` — authenticates via OIDC and publishes to PyPI

`--skip-existing` makes the job idempotent, so a re-run against an already-published version is a no-op.

### 4. Verify

Confirm at https://pypi.org/project/cedarpy/X.Y.Z/ that:

- All expected wheels (linux x86_64/aarch64, macos x86_64/aarch64, windows x64) and the sdist are present

Provenance attestations live on **GitHub**, not on PyPI: the release job generates them with `actions/attest-build-provenance`, and `maturin upload` does not push PEP 740 attestations to PyPI (the PyPI `/integrity/.../provenance` endpoint returns 404 for our distributions). Verify the SLSA provenance by checking a downloaded distribution against GitHub:

```bash
curl -sLO <files.pythonhosted.org URL of any wheel or the sdist>
gh attestation verify <downloaded-file> --repo k9securityio/cedar-py
```

Because `attest-build-provenance@v4` emits a single combined attestation covering every wheel and the sdist, verifying one file confirms the whole set was built by the release workflow at the expected `vX.Y.Z` tag.

### 5. Publish the GitHub Release

The release notes are the version's section from `CHANGELOG.md`. Extract that section, then publish:

```bash
gh release create vX.Y.Z --title "cedarpy vX.Y.Z" --notes-file <path-to-notes>
```

If editorial polish is needed for the GitHub-rendered version (e.g. an opening paragraph, contributor thanks, a `Full Changelog: <previous-tag>...vX.Y.Z` link at the bottom), make those edits in the release notes only — do not re-edit `CHANGELOG.md`. The two are intentionally similar but the changelog is the durable, in-repo record while the release notes are the GitHub-rendered presentation.

`CHANGELOG.md` should already cover:

- Security fixes (with CVE / advisory IDs)
- Cedar Policy engine version change, if any
- Build / supply-chain changes
- Behavior changes called out under `Changed`

## Patch releases from a maintenance branch

Use a maintenance branch to release a fix for an older line after `main` has moved to a newer Cedar engine. `release/X.Y.x` holds the line. Each patch is prepared on its own `release/X.Y.Z` branch, then merged and tagged on `release/X.Y.x`.

If the line has no maintenance branch yet, create it from the line's last release tag and push it:

```bash
git fetch --tags
git checkout -b release/X.Y.x v<last X.Y release>
git push -u origin release/X.Y.x
```

Then follow the release steps above, with these differences:

1. **Branch from the maintenance branch.** Start `release/X.Y.Z` from an updated `release/X.Y.x`, not from `main`.
2. **Bring over only what the patch needs.** If `main` has the same problem, fix it there in a separate PR. Do not merge `main` into the maintenance branch, because that brings in the newer engine.
3. **Check the workflow.** CI runs the `CI.yml` on the release branch, and the tag runs the copy in the tagged commit. If that copy is older than `main`'s, update it first, in its own commit.
4. **Open the PR against `release/X.Y.x`.** The `release-branches` ruleset covers `main` and every `release/4.Y.x` branch. It requires a PR and the same passing checks on each. An older line whose `CI.yml` does not report those checks by name cannot merge until step 3 is done.
5. **Tag the merge commit on `release/X.Y.x`:**

    ```bash
    git checkout release/X.Y.x && git pull
    git tag -a vX.Y.Z -m "cedarpy vX.Y.Z"
    git push origin vX.Y.Z
    ```

6. **Do not mark an old line as the latest release.** If a newer line is already released, add `--latest=false` to `gh release create`.
7. **Record the release on `main`.** Open a PR that copies the `[X.Y.Z]` section and its comparison link into `CHANGELOG.md`, and updates the line's `cedarpy release` cell in the README compatibility table. Do not merge the maintenance branch into `main`.

## Rollback

If a release is discovered to be broken after PyPI publish:

1. PyPI files cannot be replaced — cut a new patch version with the fix
2. Optionally yank the broken version on PyPI (`pip install cedarpy==X.Y.Z` still works for anyone who pinned it, but
   new installs won't pick it)
3. Delete the GitHub Release if it was published; the tag can remain

There is no way to un-publish a wheel from PyPI.
