# kraai gate

Scans your cloud accounts with [kraai](https://kraai.dev) after a deployment, and fails the build when there is a new privilege escalation path. Needs the Team plan.

## Set up

1. In kraai, add an agent with the Member role and create a token for it.
2. Save the token as a secret named `KRAAI_TOKEN`.
3. Add the step after your deployment:

```yaml
- uses: evatt-labs/kraai-action@v1
  with:
    organization-id: 00000000-0000-0000-0000-000000000000
    token: ${{ secrets.KRAAI_TOKEN }}
```

## What fails the build

| Exit | Meaning |
|---|---|
| 0 | No new path. |
| 1 | New paths. By default: paths that end able to grant access, and paths that let a stranger change something. `fail-on: any` counts every new path. |
| 2 | It could not be checked: a scan failed or is missing an account, kraai did not answer, or this was the first report. Never treated as a pass. |

Paths that someone exempted in kraai do not fail the build.

## What it does not do

- It runs after the deployment. It tells you, it does not stop the change.
- A path that was already there and only became more certain is not new.
- It counts paths found since `window-minutes` before its own scan, so a daily scan that ran right after your deployment cannot hide one. A change made by someone else in that time fails your build too.
