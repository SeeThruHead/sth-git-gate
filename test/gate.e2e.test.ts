import { BunServices } from "@effect/platform-bun"
import { expect, layer } from "@effect/vitest"
import { Config, Duration, Effect, FileSystem, Layer, Option, Path, Redacted, Schema, Stream } from "effect"
import { compact, parse, signingInput } from "../src/domain/Grant.ts"
import { RepoPath } from "../src/domain/Repo.ts"
import { FetchHttpClient, HttpClient, HttpClientRequest } from "effect/http"
import { ChildProcess, ChildProcessSpawner } from "effect/process"
import { layer as stackLayer, type Stack, TestStack } from "./stack.ts"

const grantLifetime = Duration.seconds(6)

const testLayer = Layer.mergeAll(stackLayer({ grantLifetime }), FetchHttpClient.layer).pipe(
  Layer.provideMerge(BunServices.layer)
)

type Run = { readonly exitCode: number; readonly output: string }

const collect = (stream: Stream.Stream<Uint8Array, unknown>) => stream.pipe(Stream.decodeText(), Stream.mkString)

const run = Effect.fnUntraced(
  function* (command: ChildProcess.Command) {
    const spawner = yield* ChildProcessSpawner.ChildProcessSpawner
    const handle = yield* spawner.spawn(command)
    const output = yield* collect(handle.all)
    const exitCode = yield* handle.exitCode

    const result: Run = { exitCode, output }
    return result
  },
  Effect.scoped,
  Effect.orDie
)

const helperEnv = Effect.fnUntraced(function* (stack: Stack, home: string) {
  const path = yield* Config.String("PATH")

  return {
    PATH: `${stack.binDir}:${path}`,
    HOME: home,
    GIT_GATE_ORIGINS: stack.gateOrigin,
    GIT_TERMINAL_PROMPT: "0",
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_CONFIG_GLOBAL: "/dev/null"
  }
}, Effect.orDie)

const cli = Effect.fnUntraced(function* () {
  const path = yield* Path.Path
  return path.resolve("src/cli/main.ts")
})

const git = Effect.fnUntraced(function* (options: { readonly cwd: string; readonly args: ReadonlyArray<string> }) {
  const stack = yield* TestStack
  const env = yield* helperEnv(stack, options.cwd)
  const helper = `!bun ${yield* cli()} credential`

  return yield* run(
    ChildProcess.make(
      "git",
      [
        "-c",
        "credential.helper=",
        "-c",
        `credential.helper=${helper}`,
        "-c",
        "credential.useHttpPath=true",
        "-c",
        "user.name=git-gate test",
        "-c",
        "user.email=test@example.test",
        ...options.args
      ],
      { cwd: options.cwd, env, extendEnv: true }
    )
  )
})

const repoToken = Effect.fnUntraced(function* (repo: string) {
  const stack = yield* TestStack
  const fs = yield* FileSystem.FileSystem
  const home = yield* fs.makeTempDirectoryScoped({ prefix: "git-gate-home-" })
  const env = yield* helperEnv(stack, home)
  const result = yield* run(ChildProcess.make("bun", [yield* cli(), "token", repo], { env, extendEnv: true }))
  expect(result.exitCode).toBe(0)

  return result.output.trim()
}, Effect.orDie)

const throughGate = Effect.fnUntraced(function* (path: string, token: string) {
  const stack = yield* TestStack
  const http = yield* HttpClient.HttpClient
  const response = yield* http.execute(
    HttpClientRequest.get(`${stack.gateOrigin}${path}`).pipe(HttpClientRequest.basicAuth("git-gate", token))
  )

  return response.status
}, Effect.orDie)

const fileInGitea = Effect.fnUntraced(function* (repo: string, file: string) {
  const stack = yield* TestStack
  const http = yield* HttpClient.HttpClient
  const response = yield* http.execute(
    HttpClientRequest.get(`${stack.giteaOrigin}/api/v1/repos/${repo}/contents/${file}`).pipe(
      HttpClientRequest.setHeader("authorization", `token ${Redacted.value(stack.giteaToken)}`)
    )
  )

  return response.status === 200
}, Effect.orDie)

const workdir = Effect.fnUntraced(function* () {
  const fs = yield* FileSystem.FileSystem
  return yield* fs.makeTempDirectoryScoped({ prefix: "git-gate-work-" })
}, Effect.orDie)

const cloneUrl = (stack: Stack, repo: string) => `${stack.gateOrigin}/${repo}.git`

const commitFile = Effect.fnUntraced(function* (checkout: string, file: string) {
  const fs = yield* FileSystem.FileSystem
  const path = yield* Path.Path
  yield* fs.writeFileString(path.join(checkout, file), "written through git-gate\n")
  yield* git({ cwd: checkout, args: ["add", file] })
  yield* git({ cwd: checkout, args: ["commit", "-m", `add ${file}`] })
}, Effect.orDie)

const swapRepoClaim = (token: string, repo: RepoPath) => {
  const signed = Option.getOrThrow(parse(token))
  return compact(signingInput({ ...signed.grant, repo }, signed.keyVersion), signed.signature)
}

layer(testLayer, { timeout: Duration.minutes(3), excludeTestServices: true })("git-gate", (it) => {
  it.effect("clones and pushes a repo the machine may write", () =>
    Effect.gen(function* () {
      const stack = yield* TestStack
      const dir = yield* workdir()
      const clone = yield* git({
        cwd: dir,
        args: ["clone", cloneUrl(stack, "sth/allowed"), "allowed"]
      })
      expect(clone.exitCode).toBe(0)

      const checkout = `${dir}/allowed`
      yield* commitFile(checkout, "hello.txt")
      const push = yield* git({ cwd: checkout, args: ["push", "origin", "main"] })
      expect(push.exitCode).toBe(0)
      expect(yield* fileInGitea("sth/allowed", "hello.txt")).toBe(true)
    }).pipe(Effect.scoped)
  )

  it.effect("refuses a repo the machine has no grant for", () =>
    Effect.gen(function* () {
      const stack = yield* TestStack
      const dir = yield* workdir()
      const clone = yield* git({
        cwd: dir,
        args: ["clone", cloneUrl(stack, "sth/other"), "other"]
      })
      expect(clone.exitCode).not.toBe(0)
    }).pipe(Effect.scoped)
  )

  it.effect("lets a read-only grant fetch but not push", () =>
    Effect.gen(function* () {
      const stack = yield* TestStack
      const dir = yield* workdir()
      const clone = yield* git({
        cwd: dir,
        args: ["clone", cloneUrl(stack, "sth/readonly"), "readonly"]
      })
      expect(clone.exitCode).toBe(0)

      const checkout = `${dir}/readonly`
      yield* commitFile(checkout, "sneaky.txt")
      const push = yield* git({ cwd: checkout, args: ["push", "origin", "main"] })
      expect(push.exitCode).not.toBe(0)
      expect(yield* fileInGitea("sth/readonly", "sneaky.txt")).toBe(false)
    }).pipe(Effect.scoped)
  )

  it.effect("a token for one repo opens that repo's API and nothing else", () =>
    Effect.gen(function* () {
      const token = yield* repoToken("sth/allowed")
      expect(yield* throughGate("/api/v1/repos/sth/allowed", token)).toBe(200)
      expect(yield* throughGate("/api/v1/repos/sth/other", token)).toBe(401)
      expect(yield* throughGate("/api/v1/user", token)).toBe(404)
      expect(yield* throughGate("/sth/other.git/info/refs?service=git-upload-pack", token)).toBe(401)
    }).pipe(Effect.scoped)
  )

  it.effect("a token whose repo claim was edited is refused", () =>
    Effect.gen(function* () {
      const token = yield* repoToken("sth/allowed")
      expect(
        yield* throughGate("/api/v1/repos/sth/other", swapRepoClaim(token, Schema.decodeSync(RepoPath)("sth/other")))
      ).toBe(401)
    }).pipe(Effect.scoped)
  )

  it.effect("a token stops working once it expires", () =>
    Effect.gen(function* () {
      const token = yield* repoToken("sth/allowed")
      expect(yield* throughGate("/api/v1/repos/sth/allowed", token)).toBe(200)
      yield* Effect.sleep(Duration.sum(grantLifetime, Duration.seconds(1)))
      expect(yield* throughGate("/api/v1/repos/sth/allowed", token)).toBe(401)
    }).pipe(Effect.scoped)
  )
})
