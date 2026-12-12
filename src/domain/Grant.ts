import { Option, Result, Schema } from "effect"
import { Base64Url } from "effect/encoding"
import { Access, RepoPath } from "./Repo.ts"

export const MachineName = Schema.String.pipe(
  Schema.check(Schema.isPattern(/^[a-z0-9][a-z0-9-]{0,62}$/, { message: "Expected a lowercase machine name" })),
  Schema.brand("MachineName")
)
export type MachineName = typeof MachineName.Type

export const KeyVersion = Schema.Int.pipe(Schema.check(Schema.isGreaterThan(0)), Schema.brand("KeyVersion"))
export type KeyVersion = typeof KeyVersion.Type

export const Grant = Schema.Struct({
  repo: RepoPath,
  access: Access,
  machine: MachineName,
  iat: Schema.Int,
  exp: Schema.Int
})
export type Grant = typeof Grant.Type

const Header = Schema.Struct({
  alg: Schema.Literal("EdDSA"),
  typ: Schema.Literal("JWT"),
  kid: Schema.NumberFromString.pipe(Schema.decodeTo(KeyVersion))
})

const GrantJson = Schema.fromJsonString(Grant)
const HeaderJson = Schema.fromJsonString(Header)

export type SignedToken = {
  readonly signingInput: string
  readonly keyVersion: KeyVersion
  readonly grant: Grant
  readonly signature: Uint8Array
}

const segment = (json: string) => Base64Url.encode(json)

export const signingInput = (grant: Grant, keyVersion: KeyVersion) =>
  [
    segment(Schema.encodeSync(HeaderJson)({ alg: "EdDSA", typ: "JWT", kid: keyVersion })),
    segment(Schema.encodeSync(GrantJson)(grant))
  ].join(".")

export const compact = (input: string, signature: Uint8Array) => `${input}.${Base64Url.encode(signature)}`

const decodeSegment =
  <A>(schema: Schema.Codec<A, string>) =>
  (part: string) =>
    Option.flatMap(Result.getSuccess(Base64Url.decodeString(part)), Schema.decodeUnknownOption(schema))

export const parse = (token: string): Option.Option<SignedToken> => {
  const [header, payload, signature, ...rest] = token.split(".")
  if (header === undefined || payload === undefined || signature === undefined) return Option.none()
  if (rest.length > 0) return Option.none()

  return Option.all({
    header: decodeSegment(HeaderJson)(header),
    grant: decodeSegment(GrantJson)(payload),
    signature: Result.getSuccess(Base64Url.decode(signature))
  }).pipe(
    Option.map((parts) => ({
      signingInput: `${header}.${payload}`,
      keyVersion: parts.header.kid,
      grant: parts.grant,
      signature: parts.signature
    }))
  )
}

export const isLive = (grant: Grant, nowSeconds: number) => grant.iat <= nowSeconds + 30 && nowSeconds < grant.exp
