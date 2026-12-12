import { Array, Clock, Context, Duration, Effect, Layer, Option, Order, type Redacted, Schema } from "effect"
import { compact, type Grant, isLive, type KeyVersion, parse, signingInput, type SignedToken } from "../domain/Grant.ts"
import { type Access, type GateRoute, narrower, permits, type RepoPath } from "../domain/Repo.ts"
import { type CallerRefused, OpenBao, OpenBaoUnavailable, type VerifyingKeys } from "../openbao/OpenBao.ts"

export class GrantRefused extends Schema.TaggedError<GrantRefused>()("GrantRefused", {
  message: Schema.String
}) {}

export class TokenRejected extends Schema.TaggedError<TokenRejected>()("TokenRejected", {
  message: Schema.String
}) {}

export class GrantLifetime extends Context.Service<GrantLifetime, Duration.Duration>()(
  "sth-git-gate/grants/GrantLifetime"
) {}

const verifySignature = (keys: VerifyingKeys, token: SignedToken) =>
  Option.match(Option.fromNullishOr(keys.get(token.keyVersion)), {
    onNone: () => Effect.succeed(false),
    onSome: (key) =>
      Effect.tryPromise({
        try: () =>
          globalThis.crypto.subtle.verify(
            { name: "Ed25519" },
            key,
            new Uint8Array(token.signature),
            new TextEncoder().encode(token.signingInput)
          ),
        catch: () => new TokenRejected({ message: "The token's signature could not be checked" })
      })
  })

const rejected = (message: string) => new TokenRejected({ message })

const nowSeconds = Effect.map(Clock.currentTimeMillis, (millis) => Math.floor(millis / 1000))

const newestVersion = (keys: VerifyingKeys): Option.Option<KeyVersion> => {
  const versions = Array.fromIterable(keys.keys())
  if (!Array.isReadonlyArrayNonEmpty(versions)) return Option.none()

  return Option.some(Array.max(versions, Order.Number))
}

export class Grants extends Context.Service<
  Grants,
  {
    readonly issue: (request: {
      readonly callerToken: Redacted.Redacted<string>
      readonly repo: RepoPath
      readonly access: Access
    }) => Effect.Effect<
      { readonly token: string; readonly access: Access; readonly expiresAt: number },
      GrantRefused | CallerRefused | OpenBaoUnavailable
    >
    readonly verify: (token: string, route: GateRoute) => Effect.Effect<Grant, TokenRejected>
  }
>()("sth-git-gate/grants/Grants") {
  static readonly layer = Layer.effect(
    Grants,
    Effect.gen(function* () {
      const bao = yield* OpenBao
      const lifetime = yield* GrantLifetime
      const verifyingKeys = yield* Effect.cachedWithTTL(bao.verifyingKeys, Duration.minutes(5))

      const issue = Effect.fn("Grants.issue")(function* (request: {
        readonly callerToken: Redacted.Redacted<string>
        readonly repo: RepoPath
        readonly access: Access
      }) {
        const machine = yield* bao.callerMachine(request.callerToken)
        const allowed = yield* bao.accessFor(request.callerToken, request.repo)
        if (Option.isNone(allowed))
          return yield* new GrantRefused({ message: `${machine} may not use ${request.repo}` })

        const access = narrower(request.access, allowed.value)
        yield* Effect.annotateCurrentSpan({
          "grant.machine": machine,
          "grant.repo": request.repo,
          "grant.access": access
        })

        const keyVersion = newestVersion(yield* verifyingKeys)
        if (Option.isNone(keyVersion)) {
          return yield* new OpenBaoUnavailable({
            message: "git-gate's signing key has no versions in OpenBao",
            cause: request.repo
          })
        }

        const now = yield* nowSeconds
        const grant = {
          repo: request.repo,
          access,
          machine,
          iat: now,
          exp: now + Duration.toSeconds(lifetime)
        }
        const input = signingInput(grant, keyVersion.value)
        const signature = yield* bao.sign({ input, keyVersion: keyVersion.value })

        return { token: compact(input, signature), access, expiresAt: grant.exp }
      })

      const verify = Effect.fn("Grants.verify")(function* (token: string, route: GateRoute) {
        const parsed = parse(token)
        if (Option.isNone(parsed))
          return yield* rejected("That isn't a git-gate token: run git again to get a fresh one")

        const keys = yield* Effect.mapError(verifyingKeys, () =>
          rejected("git-gate can't reach OpenBao to check tokens")
        )
        const genuine = yield* verifySignature(keys, parsed.value)
        if (!genuine) return yield* rejected("The token's signature is not git-gate's")

        const grant = parsed.value.grant
        const now = yield* nowSeconds
        if (!isLive(grant, now)) return yield* rejected("The token has expired: run git again to get a fresh one")
        if (grant.repo !== route.repo) return yield* rejected(`The token is for ${grant.repo}, not ${route.repo}`)
        if (!permits(grant.access)(route.needs)) return yield* rejected(`The token only reads ${grant.repo}`)

        yield* Effect.annotateCurrentSpan({
          "grant.machine": grant.machine,
          "grant.repo": grant.repo,
          "grant.needs": route.needs
        })
        return grant
      })

      return Grants.of({ issue, verify })
    })
  )
}
