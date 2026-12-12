import { Schema } from "effect"
import { Rpc, RpcGroup } from "effect/rpc"
import { Access, RepoPath } from "../domain/Repo.ts"

export const rpcPath = "/_gate/rpc"

export class Refused extends Schema.TaggedError<Refused>()("Refused", {
  message: Schema.String
}) {}

export class Unavailable extends Schema.TaggedError<Unavailable>()("Unavailable", {
  message: Schema.String
}) {}

export const IssueRepoToken = Rpc.make("IssueRepoToken", {
  payload: Schema.Struct({
    repo: RepoPath,
    access: Access,
    baoToken: Schema.Redacted(Schema.String)
  }),
  success: Schema.Struct({
    token: Schema.Redacted(Schema.String),
    access: Access,
    expiresAt: Schema.Int
  }),
  error: Schema.Union([Refused, Unavailable])
})

export class GateRpcs extends RpcGroup.make(IssueRepoToken) {}
