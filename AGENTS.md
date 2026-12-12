# sth-git-gate

Short-lived, repo-scoped access to Gitea for every machine and agent, so no long-lived git credential sits on any computer.

Gitea (1.27) can't limit a token to one repo or make one expire, so the scope is enforced here, in front of Gitea.

## How it works

1. git runs the credential helper (`sth-git-gate credential get`) with `credential.useHttpPath=true`, so the helper learns the repo.
2. The helper takes this machine's OpenBao token (`sth-bao token`) and calls the gate's `IssueRepoToken` RPC (`/_gate/rpc`).
3. The gate asks OpenBao, with its own token, who the caller's token belongs to (`auth/token/lookup`, the role name is the machine) and what it may do with `git-gate/repos/<owner>/<repo>` (`sys/capabilities`). `read` grants fetch, `update` grants push. The gate never presents the caller's token as its own: machine tokens are bound to the machines' addresses, and OpenBao would refuse them from the gate's.
4. The gate signs a JWT (EdDSA) through OpenBao transit key `git-gate`: repo, access, machine, issued, expires (10 minutes by default). The gate never holds key material.
5. git sends the JWT as the Basic password. The gate verifies it against transit's public keys, checks the request is git smart-HTTP or `/api/v1/repos/<owner>/<repo>/...` for that repo and access, and forwards to Gitea with its own Gitea token (read from `kv/service/git-gate/gitea-token`, the only Gitea credential).

## Commands

- `bun run check`: format check, lint, typecheck, all tests.
- `bun run test`: unit tests plus the end-to-end suite, which starts real OpenBao and Gitea containers (Docker required). Wrap in `heavy` on STHDEV.
- `bun run serve`: the gate. Env: `GITEA_URL`, `BAO_ADDR`, `BAO_ROLE_ID`, `BAO_SECRET_ID`, optional `GATE_PORT` (8080), `GRANT_LIFETIME` (10 minutes), `BAO_TRANSIT_KEY`, `BAO_GITEA_TOKEN_PATH`, `BAO_REPO_POLICY_PREFIX`.
- `bun run credential <credential get|token owner/name>`: the client. `GIT_GATE_ORIGINS` lists the gate origins it answers for (default `https://git.sthloc.vip`).

## Layout

- `src/domain`: pure. `Repo` (which requests need which access), `Grant` (the token format), `Credential` (git's helper protocol).
- `src/openbao/OpenBao.ts`: every OpenBao call.
- `src/grants/Grants.ts`: issue and verify tokens.
- `src/gate/Gate.ts`: the proxy.
- `src/protocol/GateRpcs.ts`: the RPC contract. Only ever add to it.
- `src/server`, `src/cli`: entry points.

## What reviewers check

- No request reaches Gitea without a verified token whose repo and access match the route.
- The gate never logs or returns a token or the Gitea credential.
- New routes are added to `classify` with a test that it needs the right access, and a test that neighbouring paths stay unserved.
