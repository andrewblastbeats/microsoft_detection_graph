# Contributing

Thanks for helping improve Microsoft Detection Graph.

## Set up the project

Use Python 3.12 or newer. From the repository root:

```bash
make install
```

`make install` creates `.venv`; the test, lint, build, and example targets use
that environment directly.

## Before opening a pull request

Run the same checks used by CI:

```bash
make lint
make test
make build
```

Include tests for behavior changes. Do not include real tenant data, secrets,
access tokens, or customer detection content in issues, tests, or pull
requests. For security reports, follow [SECURITY.md](./SECURITY.md).

Pull requests should describe the user-facing change, any compatibility
impact, and the checks run. Keep changes focused and update the README when
CLI behavior or supported inputs change.
