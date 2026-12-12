import { BunRuntime } from "@effect/platform-bun"
import { Config, Duration, Effect, Layer } from "effect"
import { gateServer } from "./Server.ts"

const origin = (url: URL) => url.origin

const settings = Effect.gen(function* () {
  return {
    host: yield* Config.String("GATE_HOST").pipe(Config.withDefault("0.0.0.0")),
    port: yield* Config.Port("GATE_PORT").pipe(Config.withDefault(8080)),
    giteaUrl: yield* Config.URL("GITEA_URL").pipe(Config.map(origin)),
    grantLifetime: yield* Config.Duration("GRANT_LIFETIME").pipe(Config.withDefault(Duration.minutes(10))),
    bao: {
      addr: yield* Config.URL("BAO_ADDR").pipe(Config.map(origin)),
      roleId: yield* Config.Redacted("BAO_ROLE_ID"),
      secretId: yield* Config.Redacted("BAO_SECRET_ID"),
      transitKey: yield* Config.String("BAO_TRANSIT_KEY").pipe(Config.withDefault("git-gate")),
      giteaTokenPath: yield* Config.String("BAO_GITEA_TOKEN_PATH").pipe(
        Config.withDefault("service/git-gate/gitea-token")
      ),
      repoPolicyPrefix: yield* Config.String("BAO_REPO_POLICY_PREFIX").pipe(Config.withDefault("git-gate/repos"))
    }
  }
})

Layer.unwrap(Effect.map(settings, gateServer)).pipe(Layer.launch, BunRuntime.runMain)
