# Releasing

A release is a tag. Pushing `vX.Y.Z` runs `.github/workflows/release.yml`, which tests the
tagged commit, builds and checks the image, publishes it, writes the GitHub release, and
publishes the package to PyPI as `tenish-bab` by Trusted Publishing (its `pypi` job, which only downloads the wheel and sdist the release job built and checked, and publishes them).
Nothing else builds a release image, and nobody uploads anything by hand.

## Cut a release

1. Open a pull request titled `release: bab X.Y.Z` that
   - sets `version` in `pyproject.toml` (and runs `uv lock` so the lock agrees),
   - renames `## [Unreleased]` in `CHANGELOG.md` to `## [X.Y.Z] - YYYY-MM-DD` and adds a new
     empty `## [Unreleased]` above it.
2. Merge it once `ci` is green.
3. Tag the merge commit and push the tag (maintainers only):

   ```
   git checkout main && git pull
   git tag -a vX.Y.Z -m "bab X.Y.Z"
   git push origin vX.Y.Z
   ```

4. Watch the `release` workflow. When it is green the release exists.

Versions follow [Semantic Versioning](https://semver.org/). A tag is never moved or deleted;
a bad release is followed by a new one.

## What a release contains

| Thing | Where |
| --- | --- |
| Image, linux/amd64 and linux/arm64 | `ghcr.io/tenishai/bab:vX.Y.Z` and `:<short sha>`; the digest is in the release text |
| SBOM and build provenance | attached to the image, and the SBOM as `bab-X.Y.Z.spdx.json` on the release |
| Wheel and sdist | files on the release |
| `SHA256SUMS` | checksums of every file on the release |
| Notes | this version's section of `CHANGELOG.md` |
| Package on PyPI | `tenish-bab` on pypi.org: the same wheel and sdist as the release |

Pull by digest when you deploy: a tag names a release, a digest names the bytes.

## What stops a release

Each of these fails the workflow before anything is published:

- any job in `ci.yml` on the tagged commit;
- the tag and `pyproject.toml` disagree on the version;
- the image does not start;
- a Python package in the image has a licence we cannot ship, or none in its metadata
  (`scripts/check_licences.py`);
- the image has a high or critical vulnerability **that has a fix**. Findings without a fix
  do not block. `.grype.yaml` lists what the scan leaves out, with the reason.

When the scan stops a release, fix it in a pull request (bump the package in `uv.lock`, the
base image digest or the tool version in the `Dockerfile`), release that as the next patch
version, and leave the failed tag as it is.

The PyPI upload comes last, after the image and the GitHub release, so a failure there
leaves both in place. It needs a trusted publisher on pypi.org, set up once by a PyPI owner of
`tenish-bab`: owner `tenishai`, repository `bab`, workflow `release.yml`, environment `pypi`.
No token is stored in the repository. Once it is fixed, build the tag again (below); the
re-run skips files PyPI already has.

## Build a tag again

```
gh workflow run release.yml --ref vX.Y.Z
```

This rebuilds and republishes that tag's image and files. Use it when a run failed for a
reason outside the code (a registry outage), not to change what a version contains.
