# Releasing to PyPI

The package is on PyPI since 0.1.1 (15 December 2026): https://pypi.org/project/agent-assurance-gates/. The workflow `.github/workflows/publish.yml` is ready. It uses PyPI trusted publishing, so no password and no token is stored anywhere. The one-time set-up below is done; it is kept here as a record.

## One-time set-up

1. On PyPI, sign in and open "Publishing". Add a pending trusted publisher with these values:
   - PyPI project name: `agent-assurance-gates`
   - Owner: `homayoun-safarpour`
   - Repository name: `agent-assurance-gates`
   - Workflow name: `publish.yml`
   - Environment name: `pypi`
2. On GitHub, open the repository settings, then Environments, and create an environment called `pypi`. Add yourself as a required reviewer, so no release is published without your click.

## Each release

1. Change `version` in `pyproject.toml` and merge the change to `main`. Make sure the tests pass.
2. On GitHub, make a release for that version (Releases, then "Draft a new release").
3. The workflow builds the package and waits for your approval of the `pypi` environment. After you approve, it publishes to PyPI.

You can also start the workflow by hand from the Actions tab (`workflow_dispatch`). It still waits for your approval.
