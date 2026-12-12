import { Option, Schema } from "effect"

export const RepoPath = Schema.String.pipe(
  Schema.check(
    Schema.isPattern(/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/, {
      message: "Expected a repo as owner/name"
    })
  ),
  Schema.brand("RepoPath")
)
export type RepoPath = typeof RepoPath.Type

export const Access = Schema.Literals(["read", "write"])
export type Access = typeof Access.Type

export const permits = (granted: Access) => (needed: Access) => granted === "write" || needed === "read"

export const narrower = (wanted: Access, allowed: Access): Access => {
  if (wanted === "read") return "read"
  return allowed
}

export type GateRoute = {
  readonly repo: RepoPath
  readonly needs: Access
}

const apiRepo = /^\/api\/v1\/repos\/([^/]+)\/([^/]+)(?:\/.*)?$/
const gitRefs = /^\/([^/]+)\/([^/]+?)(?:\.git)?\/info\/refs$/
const gitService = /^\/([^/]+)\/([^/]+?)(?:\.git)?\/(git-upload-pack|git-receive-pack)$/

const isReadMethod = (method: string) => method === "GET" || method === "HEAD"

const serviceAccess = (service: string | null): Option.Option<Access> => {
  if (service === "git-upload-pack") return Option.some("read")
  if (service === "git-receive-pack") return Option.some("write")
  return Option.none()
}

const repoOf = (owner: string | undefined, name: string | undefined) =>
  Schema.decodeUnknownOption(RepoPath)(`${owner}/${name}`)

const route = (repo: Option.Option<RepoPath>, needs: Option.Option<Access>): Option.Option<GateRoute> =>
  Option.all({ repo, needs })

const apiRoute = (method: string, path: string) =>
  Option.flatMap(Option.fromNullishOr(apiRepo.exec(path)), ([, owner, name]) =>
    route(repoOf(owner, name), Option.some(isReadMethod(method) ? "read" : "write"))
  )

const refsRoute = (method: string, path: string, service: string | null) =>
  Option.flatMap(Option.fromNullishOr(gitRefs.exec(path)), ([, owner, name]) =>
    isReadMethod(method) ? route(repoOf(owner, name), serviceAccess(service)) : Option.none()
  )

const serviceRoute = (method: string, path: string) =>
  Option.flatMap(Option.fromNullishOr(gitService.exec(path)), ([, owner, name, service]) =>
    method === "POST" ? route(repoOf(owner, name), serviceAccess(service ?? null)) : Option.none()
  )

export const classify = (request: { readonly method: string; readonly url: URL }): Option.Option<GateRoute> => {
  const path = request.url.pathname
  const service = request.url.searchParams.get("service")

  return apiRoute(request.method, path).pipe(
    Option.orElse(() => refsRoute(request.method, path, service)),
    Option.orElse(() => serviceRoute(request.method, path))
  )
}
