import { Array, Context, Duration, Effect, Option, Redacted, Result } from "effect"
import { Base64 } from "effect/encoding"
import { Headers, HttpClient, HttpClientRequest, HttpMethod, HttpServerRequest, HttpServerResponse } from "effect/http"
import { classify, type GateRoute } from "../domain/Repo.ts"
import { Grants } from "../grants/Grants.ts"
import { OpenBao } from "../openbao/OpenBao.ts"

export class GiteaUpstream extends Context.Service<GiteaUpstream, { readonly url: string }>()(
  "sth-git-gate/gate/GiteaUpstream"
) {}

const notThisHop = new Set([
  "authorization",
  "proxy-authorization",
  "host",
  "connection",
  "keep-alive",
  "transfer-encoding",
  "te",
  "upgrade",
  "content-length",
  "accept-encoding"
])

const forwardable = (headers: Headers.Headers) =>
  Array.reduce(Object.keys(headers), headers, (kept, name) =>
    notThisHop.has(name) ? Headers.remove(kept, name) : kept
  )

const basicPassword = (headers: Headers.Headers) =>
  Headers.get(headers, "authorization").pipe(
    Option.filter((value) => value.startsWith("Basic ")),
    Option.flatMap((value) => Result.getSuccess(Base64.decodeString(value.slice("Basic ".length).trim()))),
    Option.flatMap((pair) => Option.fromNullishOr(/^[^:]*:(.+)$/.exec(pair)?.[1]))
  )

const askForToken = (message: string) =>
  HttpServerResponse.text(`${message}\n`, {
    status: 401,
    headers: { "www-authenticate": 'Basic realm="git-gate"' }
  })

const notServed = HttpServerResponse.text("git-gate serves git and the API of one repo per token, nothing else\n", {
  status: 404
})

const upstreamUnavailable = HttpServerResponse.text("git-gate can't reach Gitea or OpenBao right now\n", {
  status: 502
})

type Incoming = {
  readonly request: HttpServerRequest.HttpServerRequest
  readonly url: URL
}

const hasBody = (method: HttpMethod.HttpMethod) => method !== "GET" && method !== "HEAD"

export const gate = Effect.gen(function* () {
  const grants = yield* Grants
  const bao = yield* OpenBao
  const gitea = yield* GiteaUpstream
  const client = yield* HttpClient.HttpClient
  const giteaToken = yield* Effect.cachedWithTTL(bao.giteaToken, Duration.minutes(5))

  const forward = Effect.fnUntraced(function* ({
    request,
    method,
    url
  }: Incoming & { readonly method: HttpMethod.HttpMethod }) {
    const token = yield* giteaToken
    const outgoing = HttpClientRequest.make(method)(`${gitea.url}${url.pathname}${url.search}`).pipe(
      HttpClientRequest.setHeaders(forwardable(request.headers)),
      HttpClientRequest.setHeader("accept-encoding", "identity"),
      HttpClientRequest.basicAuth(Redacted.value(token), "x-oauth-basic")
    )
    const withBody = hasBody(method)
      ? HttpClientRequest.bodyStream(outgoing, request.stream, {
          contentType: Option.getOrUndefined(Headers.get(request.headers, "content-type"))
        })
      : outgoing
    const response = yield* client.execute(withBody)

    return HttpServerResponse.stream(response.stream, {
      status: response.status,
      headers: forwardable(response.headers)
    })
  })

  const serve = Effect.fnUntraced(function* ({ request, url, route }: Incoming & { readonly route: GateRoute }) {
    const method = request.method
    if (!HttpMethod.isHttpMethod(method)) return notServed

    const password = basicPassword(request.headers)
    if (Option.isNone(password))
      return askForToken("git-gate needs a repo token: set up the sth-git-gate credential helper")

    const verdict = yield* Effect.result(grants.verify(password.value, route))
    if (Result.isFailure(verdict)) return askForToken(verdict.failure.message)

    return yield* forward({ request, method, url }).pipe(
      Effect.catch((cause) => Effect.as(Effect.logWarning("forwarding to Gitea failed", cause), upstreamUnavailable))
    )
  })

  return Effect.gen(function* () {
    const request = yield* HttpServerRequest.HttpServerRequest
    const url = HttpServerRequest.toURL(request)
    const route = Option.flatMap(url, (parsed) => classify({ method: request.method, url: parsed }))
    if (Option.isNone(url) || Option.isNone(route)) return notServed

    return yield* serve({ request, url: url.value, route: route.value })
  }).pipe(Effect.withSpan("Gate.serve"))
})
