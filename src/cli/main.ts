import { BunRuntime, BunServices } from "@effect/platform-bun"
import { Array, Config, Console, Effect, Layer, Option, Redacted, Schema, Stdio, Stream, String } from "effect"
import { Argument, Command } from "effect/cli"
import { FetchHttpClient } from "effect/http"
import { ChildProcess, ChildProcessSpawner } from "effect/process"
import { RpcClient, RpcSerialization } from "effect/rpc"
import { credentialAnswer, parseRequest, servedRepo } from "../domain/Credential.ts"
import { RepoPath } from "../domain/Repo.ts"
import { GateRpcs, rpcPath } from "../protocol/GateRpcs.ts"

const gateOrigins = Config.String("GIT_GATE_ORIGINS").pipe(
  Config.withDefault("https://git.sthloc.vip"),
  Config.map((origins) => Array.map(origins.split(","), String.trim))
)

const machineToken = Effect.gen(function* () {
  const spawner = yield* ChildProcessSpawner.ChildProcessSpawner
  const token = yield* spawner.string(ChildProcess.make("sth-bao", ["token"]))

  return Redacted.make(token.trim())
}).pipe(Effect.withSpan("credential.machineToken"))

const gateProtocol = (origin: string) =>
  RpcClient.layerProtocolHttp({ url: `${origin}${rpcPath}` }).pipe(
    Layer.provide([FetchHttpClient.layer, RpcSerialization.layerNdjson])
  )

const issue = Effect.fn("credential.issue")(
  function* (request: { readonly origin: string; readonly repo: RepoPath }) {
    const baoToken = yield* machineToken
    const client = yield* RpcClient.make(GateRpcs)

    return yield* client.IssueRepoToken({ repo: request.repo, access: "write", baoToken })
  },
  (effect, request) => Effect.scoped(Effect.provide(effect, gateProtocol(request.origin)))
)

const readStdin = Stdio.Stdio.use((stdio) => stdio.stdin.pipe(Stream.decodeText(), Stream.mkString))

const writeStdout = (text: string) => Stdio.Stdio.use((stdio) => Stream.run(Stream.make(text), stdio.stdout()))

const answerGit = Effect.gen(function* () {
  const request = parseRequest(yield* readStdin)
  const served = servedRepo(request, yield* gateOrigins)
  if (Option.isNone(served)) return

  const issued = yield* issue(served.value)
  yield* writeStdout(credentialAnswer({ token: Redacted.value(issued.token), expiresAt: issued.expiresAt }))
})

const credential = Command.make(
  "credential",
  { operation: Argument.Literals("operation", ["get", "store", "erase"]) },
  ({ operation }) => (operation === "get" ? answerGit : Effect.void)
).pipe(
  Command.withDescription(
    "git credential helper: answers get with a short-lived token for the one repo git asked about"
  )
)

const token = Command.make(
  "token",
  {
    repo: Argument.String("repo").pipe(Argument.withSchema(RepoPath), Argument.withDescription("owner/name"))
  },
  Effect.fn(function* ({ repo }) {
    const origin = Array.head(yield* gateOrigins)
    if (Option.isNone(origin)) return yield* Effect.die("GIT_GATE_ORIGINS is empty")

    const issued = yield* issue({ origin: origin.value, repo })
    yield* Console.log(Redacted.value(issued.token))
  })
).pipe(
  Command.withDescription("Print a short-lived token for one repo, for Gitea API calls (Authorization: token ...)")
)

const messageOf = (error: unknown) =>
  Schema.decodeUnknownOption(Schema.Struct({ message: Schema.String }))(error).pipe(
    Option.map((parsed) => parsed.message),
    Option.getOrElse(() => `${error}`)
  )

Command.make("sth-git-gate").pipe(
  Command.withDescription("Short-lived, repo-scoped Gitea access through git-gate"),
  Command.withSubcommands([credential, token]),
  Command.run({ version: "0.1.0" }),
  Effect.tapError((error) => Console.error(`sth-git-gate: ${messageOf(error)}`)),
  Effect.provide(BunServices.layer),
  (program) => BunRuntime.runMain(program, { disableErrorReporting: true })
)
