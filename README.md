# actions-audit

Audit GitHub Actions workflows for mistakes that let outsiders run code or steal secrets.

**Why:** One wrong line in a workflow lets a pull request read your secrets.

## Install

```sh
pip install git+https://github.com/Arax7X/actions-audit
```

## Use

```sh
actions-audit .            # checks .github/workflows
actions-audit examples/risky.yml
```

## What it does

Finds script injection from titles and comments, `pull_request_target` running outside code, self-hosted runners open to pull requests, unpinned actions, wide token permissions and piped downloads. Composite actions in the repository are checked too.

## Licence

MIT
