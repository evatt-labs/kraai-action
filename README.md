# kraai gate

Scans your cloud accounts with [kraai](https://kraai.dev) after a deployment, and fails the build when there is a new privilege escalation path. Needs the Team plan.

## Set up

Needs Python 3.11 or newer on the runner, which GitHub's own runners have.

1. Run a scan in kraai first. Then add an agent with the role Member, and create a token with the role limit Member. The gate fails once the token expires.
2. Save the token as a secret named `KRAAI_TOKEN`.
3. Your organization ID is in the address under the new token, after `/app/tenants/`. Note the time before you deploy, and add the gate after, in the same job:

```yaml
- run: echo "DEPLOY_STARTED=$(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$GITHUB_ENV"
# ... your deployment ...
- uses: evatt-labs/kraai-action@v1
  with:
    organization-id: 00000000-0000-0000-0000-000000000000
    token: ${{ secrets.KRAAI_TOKEN }}
    since: ${{ env.DEPLOY_STARTED }}
```

Use a time that your pipeline sets itself, never one from a commit: whoever writes a commit chooses its date. The action runs with your token, so pin it to a commit SHA if you would rather not follow the `v1` tag.

## What fails the build

A path counts when it is new, or when what it rests on changed, such as a removed review.

| Exit | Meaning |
|---|---|
| 0 | No such path. |
| 1 | By default: paths that end able to grant access, and paths that let a stranger change or destroy something. A stranger is anyone outside what was read: the public, an outside account, code from someone else. `fail-on: any` counts every path. |
| 2 | It could not be checked: a scan failed or is missing an account, something that could hide a path was not read (`allow-unread: true` to pass anyway), another scan ended meanwhile, kraai did not answer, or this was the first report. Never treated as a pass. |

Paths that someone exempted in kraai do not fail the build.

## What it does not do

- It runs after the deployment. It tells you, it does not stop the change.
- Without `since`, it counts scans that ended within `window-minutes` before its own. Running the job again later than that passes, although the path is still open. With `since` from the start of the deployment, it does not.
- Changes that someone else made in the same time fail your build too.
- Whoever may delete reports in kraai can remove the record of a change. The Member role cannot.
