import { Array, Context, Duration, Effect, Layer, Option, Record, Redacted, Result, Schema } from "effect"
import { Base64 } from "effect/encoding"
import { HttpClient, HttpClientRequest, HttpClientResponse } from "effect/http"
import { KeyVersion, MachineName } from "../domain/Grant.ts"
import { type Access, type RepoPath } from "../domain/Repo.ts"

export type BaoSettings = {
  readonly addr: string
  readonly roleId: Redacted.Redacted<string>
  readonly secretId: Redacted.Redacted<string>
  readonly transitKey: string
  readonly giteaTokenPath: string
  readonly repoPolicyPrefix: string
}

export class BaoSettingsTag extends Context.Service<BaoSettingsTag, BaoSettings>()(
  "sth-git-gate/openbao/BaoSettings"
) {}

export class OpenBaoUnavailable extends Schema.TaggedError<OpenBaoUnavailable>()("OpenBaoUnavailable", {
  message: Schema.String,
  cause: Schema.Defect()
}) {}

export class CallerRefused extends Schema.TaggedError<CallerRefused>()("CallerRefused", {
  message: Schema.String
}) {}

export type VerifyingKeys = ReadonlyMap<KeyVersion, CryptoKey>

const Login = Schema.Struct({ auth: Schema.Struct({ client_token: Schema.String }) })

const LookupSelf = Schema.Struct({
  data: Schema.Struct({
    meta: Schema.NullOr(Schema.Record(Schema.String, Schema.String))
  })
})

const Capabilities = Schema.Struct({ capabilities: Schema.Array(Schema.String) })

const Signed = Schema.Struct({
  data: Schema.Struct({ signature: Schema.String, key_version: KeyVersion })
})

const TransitKey = Schema.Struct({
  data: Schema.Struct({
    keys: Schema.Record(Schema.String, Schema.Struct({ public_key: Schema.String }))
  })
})

const KvValue = Schema.Struct({
  data: Schema.Struct({ data: Schema.Struct({ value: Schema.String }) })
})

const machineOf = (meta: Readonly<Record<string, string>> | null) =>
  Option.fromNullishOr(meta).pipe(
    Option.flatMap((fields) => Option.orElse(Record.get(fields, "role_name"), () => Record.get(fields, "role"))),
    Option.flatMap(Schema.decodeUnknownOption(MachineName))
  )

const writeCapabilities = ["root", "sudo", "update", "create"]

const accessOf = (capabilities: ReadonlyArray<string>): Option.Option<Access> => {
  if (Array.some(capabilities, (capability) => writeCapabilities.includes(capability))) return Option.some("write")
  if (capabilities.includes("read")) return Option.some("read")
  return Option.none()
}

const signatureBytes = (signature: string) =>
  Option.flatMap(Option.fromNullishOr(/^vault:v\d+:(.+)$/.exec(signature)?.[1]), (encoded) =>
    Result.getSuccess(Base64.decode(encoded))
  )

const notEd25519 = (cause: unknown) =>
  new OpenBaoUnavailable({
    message: "OpenBao returned a transit public key that isn't Ed25519",
    cause
  })

const importVerifyingKey = Effect.fnUntraced(function* (publicKey: string) {
  const bytes = yield* Effect.mapError(Effect.fromResult(Base64.decode(publicKey)), notEd25519)

  return yield* Effect.tryPromise({
    try: () => globalThis.crypto.subtle.importKey("raw", new Uint8Array(bytes), { name: "Ed25519" }, false, ["verify"]),
    catch: notEd25519
  })
})

const decodeVersion = (version: string) =>
  Schema.decodeUnknownEffect(Schema.NumberFromString.pipe(Schema.decodeTo(KeyVersion)))(version).pipe(
    Effect.mapError(
      (cause) =>
        new OpenBaoUnavailable({
          message: "OpenBao listed a transit key version that isn't a number",
          cause
        })
    )
  )

const callTimeout = Duration.seconds(10)

const isRefusal = (status: number) => status === 400 || status === 403

const unavailable = (what: string) => (cause: unknown) =>
  new OpenBaoUnavailable({ message: `OpenBao did not answer ${what}`, cause })

export class OpenBao extends Context.Service<
  OpenBao,
  {
    readonly callerMachine: (
      callerToken: Redacted.Redacted<string>
    ) => Effect.Effect<MachineName, CallerRefused | OpenBaoUnavailable>
    readonly accessFor: (
      callerToken: Redacted.Redacted<string>,
      repo: RepoPath
    ) => Effect.Effect<Option.Option<Access>, CallerRefused | OpenBaoUnavailable>
    readonly sign: (request: {
      readonly input: string
      readonly keyVersion: KeyVersion
    }) => Effect.Effect<Uint8Array, OpenBaoUnavailable>
    readonly verifyingKeys: Effect.Effect<VerifyingKeys, OpenBaoUnavailable>
    readonly giteaToken: Effect.Effect<Redacted.Redacted<string>, OpenBaoUnavailable>
  }
>()("sth-git-gate/openbao/OpenBao") {
  static readonly layer = Layer.effect(
    OpenBao,
    Effect.gen(function* () {
      const settings = yield* BaoSettingsTag
      const http = (yield* HttpClient.HttpClient).pipe(
        HttpClient.mapRequest(HttpClientRequest.prependUrl(`${settings.addr}/v1`)),
        HttpClient.transformResponse(Effect.timeout(callTimeout))
      )

      type Call<A, I> = {
        readonly what: string
        readonly schema: Schema.Codec<A, I>
        readonly request: HttpClientRequest.HttpClientRequest
      }

      const anonymous = <A, I>(call: Call<A, I>) =>
        http
          .execute(call.request)
          .pipe(
            Effect.flatMap(HttpClientResponse.filterStatusOk),
            Effect.flatMap(HttpClientResponse.schemaBodyJson(call.schema)),
            Effect.mapError(unavailable(call.what))
          )

      const login = anonymous({
        what: "the git-gate login",
        schema: Login,
        request: HttpClientRequest.post("/auth/approle/login").pipe(
          HttpClientRequest.bodyJsonUnsafe({
            role_id: Redacted.value(settings.roleId),
            secret_id: Redacted.value(settings.secretId)
          })
        )
      })
      const serviceToken = yield* Effect.cachedWithTTL(
        Effect.map(login, (answer) => answer.auth.client_token),
        Duration.minutes(20)
      )

      const asService = <A, I>(call: Call<A, I>) =>
        Effect.flatMap(serviceToken, (token) =>
          anonymous({
            ...call,
            request: HttpClientRequest.setHeader(call.request, "x-vault-token", token)
          })
        )

      const aboutCaller = Effect.fnUntraced(function* <A, I>(call: Call<A, I>) {
        const token = yield* serviceToken
        const request = HttpClientRequest.setHeader(call.request, "x-vault-token", token)
        const response = yield* Effect.mapError(http.execute(request), unavailable(call.what))
        if (isRefusal(response.status)) {
          return yield* new CallerRefused({ message: "OpenBao doesn't accept this machine's token: log in again" })
        }

        return yield* HttpClientResponse.filterStatusOk(response).pipe(
          Effect.flatMap(HttpClientResponse.schemaBodyJson(call.schema)),
          Effect.mapError(unavailable(call.what))
        )
      })

      const callerMachine = Effect.fn("OpenBao.callerMachine")(function* (callerToken: Redacted.Redacted<string>) {
        const lookup = yield* aboutCaller({
          what: "a token lookup",
          schema: LookupSelf,
          request: HttpClientRequest.post("/auth/token/lookup").pipe(
            HttpClientRequest.bodyJsonUnsafe({ token: Redacted.value(callerToken) })
          )
        })
        const machine = machineOf(lookup.data.meta)
        if (Option.isNone(machine))
          return yield* new CallerRefused({ message: "This OpenBao token belongs to no machine" })

        return machine.value
      })

      const accessFor = Effect.fn("OpenBao.accessFor")(function* (
        callerToken: Redacted.Redacted<string>,
        repo: RepoPath
      ) {
        const answer = yield* aboutCaller({
          what: "a capability check",
          schema: Capabilities,
          request: HttpClientRequest.post("/sys/capabilities").pipe(
            HttpClientRequest.bodyJsonUnsafe({
              token: Redacted.value(callerToken),
              path: `${settings.repoPolicyPrefix}/${repo}`
            })
          )
        })

        return accessOf(answer.capabilities)
      })

      const sign = Effect.fn("OpenBao.sign")(function* (request: {
        readonly input: string
        readonly keyVersion: KeyVersion
      }) {
        const signed = yield* asService({
          what: "a signing request",
          schema: Signed,
          request: HttpClientRequest.post(`/transit/sign/${settings.transitKey}`).pipe(
            HttpClientRequest.bodyJsonUnsafe({
              input: Base64.encode(request.input),
              key_version: request.keyVersion
            })
          )
        })
        const signature = signatureBytes(signed.data.signature)
        if (Option.isNone(signature)) {
          return yield* new OpenBaoUnavailable({
            message: "OpenBao returned a signature git-gate can't read",
            cause: signed.data.signature
          })
        }

        return signature.value
      })

      const verifyingKeys = Effect.gen(function* () {
        const key = yield* asService({
          what: "a public key request",
          schema: TransitKey,
          request: HttpClientRequest.get(`/transit/keys/${settings.transitKey}`)
        })
        const entries = yield* Effect.forEach(Record.toEntries(key.data.keys), ([version, { public_key }]) =>
          Effect.all([decodeVersion(version), importVerifyingKey(public_key)])
        )

        return new Map(entries)
      }).pipe(Effect.withSpan("OpenBao.verifyingKeys"))

      const giteaToken = asService({
        what: "the Gitea token read",
        schema: KvValue,
        request: HttpClientRequest.get(`/kv/data/${settings.giteaTokenPath}`)
      }).pipe(
        Effect.map((secret) => Redacted.make(secret.data.data.value)),
        Effect.withSpan("OpenBao.giteaToken")
      )

      return OpenBao.of({ callerMachine, accessFor, sign, verifyingKeys, giteaToken })
    })
  )
}
