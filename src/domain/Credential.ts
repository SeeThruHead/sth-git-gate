import { Array, Option, Schema } from "effect"
import { RepoPath } from "./Repo.ts"

export type CredentialRequest = {
  readonly protocol: Option.Option<string>
  readonly host: Option.Option<string>
  readonly path: Option.Option<string>
}

const field = (lines: ReadonlyArray<string>, name: string) =>
  Array.findFirst(lines, (line) => line.startsWith(`${name}=`)).pipe(Option.map((line) => line.slice(name.length + 1)))

export const parseRequest = (input: string): CredentialRequest => {
  const lines = input.split("\n")

  return {
    protocol: field(lines, "protocol"),
    host: field(lines, "host"),
    path: field(lines, "path")
  }
}

export const repoOf = (path: string) =>
  Schema.decodeUnknownOption(RepoPath)(path.replace(/^\/+/, "").replace(/\.git$/, ""))

export const servedRepo = (request: CredentialRequest, gateOrigins: ReadonlyArray<string>) =>
  Option.all({ protocol: request.protocol, host: request.host, path: request.path }).pipe(
    Option.map((parts) => ({ origin: `${parts.protocol}://${parts.host}`, path: parts.path })),
    Option.filter((parts) => gateOrigins.includes(parts.origin)),
    Option.flatMap((parts) => Option.map(repoOf(parts.path), (repo) => ({ origin: parts.origin, repo })))
  )

export const credentialAnswer = (answer: { readonly token: string; readonly expiresAt: number }) =>
  ["username=git-gate", `password=${answer.token}`, `password_expiry_utc=${answer.expiresAt}`, ""].join("\n")
