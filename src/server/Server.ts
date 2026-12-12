import { BunHttpServer } from "@effect/platform-bun"
import { Effect, Layer, Redacted } from "effect"
import { FetchHttpClient, HttpRouter, HttpServerResponse } from "effect/http"
import { RpcSerialization, RpcServer } from "effect/rpc"
import { gate, GiteaUpstream } from "../gate/Gate.ts"
import { GrantLifetime, Grants } from "../grants/Grants.ts"
import { type BaoSettings, BaoSettingsTag, OpenBao } from "../openbao/OpenBao.ts"
import { GateRpcs, Refused, rpcPath, Unavailable } from "../protocol/GateRpcs.ts"
import type { Duration } from "effect"

export type GateSettings = {
  readonly host: string
  readonly port: number
  readonly giteaUrl: string
  readonly grantLifetime: Duration.Duration
  readonly bao: BaoSettings
}

const unavailable = (cause: { readonly message: string }) =>
  Effect.andThen(
    Effect.logWarning("OpenBao is unavailable", cause.message),
    new Unavailable({ message: "git-gate can't reach OpenBao right now" })
  )

const handlers = GateRpcs.toLayer(
  Effect.gen(function* () {
    const grants = yield* Grants

    return GateRpcs.of({
      IssueRepoToken: ({ repo, access, baoToken }) =>
        grants.issue({ callerToken: baoToken, repo, access }).pipe(
          Effect.map((issued) => ({ ...issued, token: Redacted.make(issued.token) })),
          Effect.catchTags({
            GrantRefused: ({ message }) => new Refused({ message }),
            CallerRefused: ({ message }) => new Refused({ message }),
            OpenBaoUnavailable: unavailable
          })
        )
    })
  })
)

const routes = Layer.mergeAll(
  HttpRouter.add("GET", "/_gate/healthz", HttpServerResponse.text("ok")),
  RpcServer.layerHttp({ group: GateRpcs, path: rpcPath, protocol: "http" }).pipe(Layer.provide(handlers)),
  Layer.unwrap(Effect.map(gate, (serve) => HttpRouter.add("*", "/*", serve)))
)

export const gateServer = (settings: GateSettings) =>
  HttpRouter.serve(routes, { disableLogger: true }).pipe(
    Layer.provide(
      BunHttpServer.layer({
        hostname: settings.host,
        port: settings.port,
        gracefulShutdownTimeout: "2 seconds"
      })
    ),
    Layer.provide(RpcSerialization.layerNdjson),
    Layer.provide(Grants.layer),
    Layer.provideMerge(OpenBao.layer),
    Layer.provide(
      Layer.mergeAll(
        Layer.succeed(BaoSettingsTag)(settings.bao),
        Layer.succeed(GiteaUpstream)({ url: settings.giteaUrl }),
        Layer.succeed(GrantLifetime)(settings.grantLifetime),
        FetchHttpClient.layer
      )
    )
  )
