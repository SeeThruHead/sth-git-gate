import {
  Array,
  Context,
  Duration,
  Effect,
  FileSystem,
  Layer,
  Option,
  Path,
  Random,
  Redacted,
  Schedule,
  Schema,
  String
} from "effect"
import { FetchHttpClient, HttpClient, HttpClientRequest, HttpClientResponse } from "effect/http"
import { ChildProcess, ChildProcessSpawner } from "effect/process"
import { gateServer } from "../src/server/Server.ts"

export const openbaoImage = "ghcr.io/openbao/openbao:2.7.2"
export const giteaImage = "docker.gitea.com/gitea:1.27.3"

const rootToken = "gate-test-root"
const giteaPassword = "gate-test-password-1"

export type Stack = {
  readonly gateOrigin: string
  readonly giteaOrigin: string
  readonly baoOrigin: string
  readonly giteaToken: Redacted.Redacted<string>
  readonly machineToken: Redacted.Redacted<string>
  readonly binDir: string
}

export class TestStack extends Context.Service<TestStack, Stack>()("test/TestStack") {}

const docker = (args: ReadonlyArray<string>) =>
  ChildProcessSpawner.ChildProcessSpawner.use((spawner) => spawner.string(ChildProcess.make("docker", args))).pipe(
    Effect.map(String.trim),
    Effect.orDie
  )

const container = Effect.fnUntraced(function* (args: ReadonlyArray<string>) {
  const id = yield* Effect.acquireRelease(docker(["run", "-d", "--rm", "-P", ...args]), (started) =>
    Effect.ignore(docker(["rm", "-f", started]))
  )

  return id
})

const publishedOrigin = Effect.fnUntraced(function* (id: string, port: string) {
  const mapping = yield* docker(["port", id, port])
  const hostPort = Option.getOrThrow(Array.head(mapping.split("\n")))

  return `http://127.0.0.1:${hostPort.slice(hostPort.lastIndexOf(":") + 1)}`
})

const healthy = (url: string) =>
  HttpClient.HttpClient.use((http) => http.get(url)).pipe(
    Effect.flatMap(HttpClientResponse.filterStatusOk),
    Effect.timeout(Duration.seconds(2)),
    Effect.retry({ schedule: Schedule.spaced(Duration.millis(500)), times: 120 }),
    Effect.orDie
  )

const baoCall = (baoOrigin: string, token: string) => (method: "GET" | "POST" | "PUT", path: string, body?: object) =>
  HttpClient.HttpClient.use((http) =>
    http.execute(
      HttpClientRequest.make(method)(`${baoOrigin}/v1/${path}`).pipe(
        HttpClientRequest.setHeader("x-vault-token", token),
        body === undefined ? (request) => request : HttpClientRequest.bodyJsonUnsafe(body)
      )
    )
  ).pipe(
    Effect.flatMap(HttpClientResponse.filterStatusOk),
    Effect.flatMap((response) => (response.status === 204 ? Effect.succeed({}) : response.json)),
    Effect.orDie
  )

const ClientToken = Schema.Struct({ auth: Schema.Struct({ client_token: Schema.String }) })
const RoleId = Schema.Struct({ data: Schema.Struct({ role_id: Schema.String }) })
const SecretId = Schema.Struct({ data: Schema.Struct({ secret_id: Schema.String }) })

const gatePolicy = `
path "transit/sign/git-gate" { capabilities = ["update"] }
path "transit/keys/git-gate" { capabilities = ["read"] }
path "kv/data/service/git-gate/gitea-token" { capabilities = ["read"] }
path "auth/token/lookup" { capabilities = ["update"] }
path "sys/capabilities" { capabilities = ["update"] }
`

const machinePolicy = `
path "git-gate/repos/sth/allowed" { capabilities = ["read", "update"] }
path "git-gate/repos/sth/readonly" { capabilities = ["read"] }
`

const approle = Effect.fnUntraced(function* (
  bao: ReturnType<typeof baoCall>,
  role: { readonly name: string; readonly tokenBoundCidrs?: ReadonlyArray<string> }
) {
  const name = role.name
  yield* bao("POST", `auth/approle/role/${name}`, {
    token_policies: [name],
    token_ttl: "15m",
    token_bound_cidrs: role.tokenBoundCidrs ?? []
  })
  const roleId = yield* Effect.flatMap(
    bao("GET", `auth/approle/role/${name}/role-id`),
    Schema.decodeUnknownEffect(RoleId)
  )
  const secretId = yield* Effect.flatMap(
    bao("POST", `auth/approle/role/${name}/secret-id`),
    Schema.decodeUnknownEffect(SecretId)
  )

  return { roleId: roleId.data.role_id, secretId: secretId.data.secret_id }
}, Effect.orDie)

const startOpenBao = Effect.gen(function* () {
  const id = yield* container([
    "-e",
    `BAO_DEV_ROOT_TOKEN_ID=${rootToken}`,
    openbaoImage,
    "server",
    "-dev",
    "-dev-listen-address=0.0.0.0:8200"
  ])
  const origin = yield* publishedOrigin(id, "8200/tcp")
  yield* healthy(`${origin}/v1/sys/health`)

  return origin
})

const startGitea = Effect.gen(function* () {
  const id = yield* container([
    "-e",
    "GITEA__security__INSTALL_LOCK=true",
    "-e",
    "GITEA__database__DB_TYPE=sqlite3",
    "-e",
    "GITEA__service__DISABLE_REGISTRATION=true",
    giteaImage
  ])
  const origin = yield* publishedOrigin(id, "3000/tcp")
  yield* healthy(`${origin}/api/healthz`)
  yield* docker([
    "exec",
    "-u",
    "git",
    id,
    "gitea",
    "admin",
    "user",
    "create",
    "--username",
    "sth",
    "--password",
    giteaPassword,
    "--email",
    "sth@example.test",
    "--admin",
    "--must-change-password=false"
  ])
  const token = yield* docker([
    "exec",
    "-u",
    "git",
    id,
    "gitea",
    "admin",
    "user",
    "generate-access-token",
    "--username",
    "sth",
    "--token-name",
    "git-gate",
    "--scopes",
    "write:repository,write:issue,read:user",
    "--raw"
  ])

  return { origin, token: Redacted.make(token) }
})

const createRepo = (gitea: { readonly origin: string }) => (name: string) =>
  HttpClient.HttpClient.use((http) =>
    http.execute(
      HttpClientRequest.post(`${gitea.origin}/api/v1/user/repos`).pipe(
        HttpClientRequest.basicAuth("sth", giteaPassword),
        HttpClientRequest.bodyJsonUnsafe({ name, auto_init: true, default_branch: "main" })
      )
    )
  ).pipe(Effect.flatMap(HttpClientResponse.filterStatusOk), Effect.orDie)

const configureOpenBao = Effect.fnUntraced(function* (baoOrigin: string, giteaToken: Redacted.Redacted<string>) {
  const bao = baoCall(baoOrigin, rootToken)
  yield* bao("POST", "sys/mounts/transit", { type: "transit" })
  yield* bao("POST", "transit/keys/git-gate", { type: "ed25519" })
  yield* bao("POST", "sys/mounts/kv", { type: "kv", options: { version: "2" } })
  yield* bao("POST", "kv/data/service/git-gate/gitea-token", {
    data: { value: Redacted.value(giteaToken) }
  })
  yield* bao("PUT", "sys/policies/acl/git-gate", { policy: gatePolicy })
  yield* bao("PUT", "sys/policies/acl/test-machine", { policy: machinePolicy })
  yield* bao("POST", "sys/auth/approle", { type: "approle" })
  const gate = yield* approle(bao, { name: "git-gate" })
  const machine = yield* approle(bao, { name: "test-machine", tokenBoundCidrs: ["10.255.255.0/24"] })
  const login = yield* Effect.flatMap(
    bao("POST", "auth/approle/login", { role_id: machine.roleId, secret_id: machine.secretId }),
    Schema.decodeUnknownEffect(ClientToken)
  ).pipe(Effect.orDie)

  return { gate, machineToken: Redacted.make(login.auth.client_token) }
})

const fakeSthBao = Effect.fnUntraced(function* (machineToken: Redacted.Redacted<string>) {
  const fs = yield* FileSystem.FileSystem
  const path = yield* Path.Path
  const binDir = yield* fs.makeTempDirectoryScoped({ prefix: "git-gate-bin-" })
  const script = path.join(binDir, "sth-bao")
  yield* fs.writeFileString(script, `#!/bin/sh\n[ "$1" = token ] && printf '%s\\n' '${Redacted.value(machineToken)}'\n`)
  yield* fs.chmod(script, 0o755)

  return binDir
}, Effect.orDie)

const freePort = Random.nextIntBetween(20000, 40000)

export const layer = (options: { readonly grantLifetime: Duration.Duration }) =>
  Layer.effect(
    TestStack,
    Effect.gen(function* () {
      const [baoOrigin, gitea] = yield* Effect.all([startOpenBao, startGitea], { concurrency: 2 })
      yield* Effect.forEach(["allowed", "readonly", "other"], createRepo(gitea), { discard: true })
      const bao = yield* configureOpenBao(baoOrigin, gitea.token)
      const port = yield* freePort
      yield* Layer.build(
        gateServer({
          host: "127.0.0.1",
          port,
          giteaUrl: gitea.origin,
          grantLifetime: options.grantLifetime,
          bao: {
            addr: baoOrigin,
            roleId: Redacted.make(bao.gate.roleId),
            secretId: Redacted.make(bao.gate.secretId),
            transitKey: "git-gate",
            giteaTokenPath: "service/git-gate/gitea-token",
            repoPolicyPrefix: "git-gate/repos"
          }
        })
      )
      const gateOrigin = `http://127.0.0.1:${port}`
      yield* healthy(`${gateOrigin}/_gate/healthz`)
      const binDir = yield* fakeSthBao(bao.machineToken)

      return TestStack.of({
        gateOrigin,
        giteaOrigin: gitea.origin,
        baoOrigin,
        giteaToken: gitea.token,
        machineToken: bao.machineToken,
        binDir
      })
    })
  ).pipe(Layer.provide(FetchHttpClient.layer))
