# Changelog

## Unreleased

- The GitHub Action takes a `baseline` input.
- A workflow nested too deeply is reported, and the other files are still checked.
- Catches `workflow_run` workflows that check out or paste in what a pull request controls.
- `--baseline` reports only findings that are new since an earlier run.
- Checks composite actions, including inputs pasted into their scripts.
- A workflow whose `on:` is not a name or a list no longer crashes the audit.
- Redirected output on Windows no longer crashes on names with letters outside its codepage.
- Cutting the output short, as with `| head`, no longer ends in an error.
- GitHub Action and `--github` annotations.
## 0.1.0

- First version.
