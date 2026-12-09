# Release process

Releases are published to PyPI by `.github/workflows/release.yml` when a
version tag is pushed. Do not publish a release from an unreviewed working
tree.

## One-time repository setup

- Configure a PyPI trusted publisher for owner `andrewblastbeats`, repository
  `microsoft_detection_graph`, workflow `release.yml`, and GitHub environment
  `pypi`.
- Create the GitHub Actions environment named `pypi`.
- Enable private vulnerability reporting under **Settings → Security → Code
  security and analysis**.

## Publishing

1. Update the version in both `pyproject.toml` and
   `src/detection_graph/__init__.py`.
2. Run `make install`, `make lint`, `make test`, and `make build`. The release
   workflow repeats the tests, lint, package build, and wheel smoke test on
   Python 3.12 and 3.13, then builds and smoke-tests the Docker image.
3. Merge the reviewed release commit into `main`.
4. Create and push a tag exactly matching the package version, for example
   `v0.1.7`. The workflow rejects tags that do not match `pyproject.toml`.
5. Confirm the release workflow and its `publish` job succeeded, then verify
   the version on PyPI and install it in a clean environment.

PyPI releases are immutable. If a release attempt fails, diagnose the failed
workflow and publish a new patch version rather than retargeting a tag or
trying to overwrite an uploaded version.
