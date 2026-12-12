import { describe, expect, it } from "@effect/vitest"
import { Option, Schema } from "effect"
import { credentialAnswer, parseRequest, servedRepo } from "../src/domain/Credential.ts"
import { compact, Grant, isLive, KeyVersion, parse, signingInput } from "../src/domain/Grant.ts"
import { classify, narrower, permits, RepoPath } from "../src/domain/Repo.ts"

const repo = Schema.decodeSync(RepoPath)
const routeOf = (method: string, path: string) => classify({ method, url: new URL(`https://git.sthloc.vip${path}`) })

describe("classify", () => {
  it.each([
    ["GET", "/sth/app.git/info/refs?service=git-upload-pack", "sth/app", "read"],
    ["GET", "/sth/app/info/refs?service=git-receive-pack", "sth/app", "write"],
    ["POST", "/sth/app.git/git-upload-pack", "sth/app", "read"],
    ["POST", "/sth/app.git/git-receive-pack", "sth/app", "write"],
    ["GET", "/api/v1/repos/sth/app/pulls", "sth/app", "read"],
    ["POST", "/api/v1/repos/sth/app/pulls", "sth/app", "write"],
    ["DELETE", "/api/v1/repos/sth/app", "sth/app", "write"]
  ] as const)("%s %s needs %s %s", (method, path, expectedRepo, needs) => {
    expect(routeOf(method, path)).toEqual(Option.some({ repo: repo(expectedRepo), needs }))
  })

  it.each([
    ["GET", "/api/v1/user"],
    ["GET", "/api/v1/admin/users"],
    ["GET", "/sth/app.git/info/refs"],
    ["POST", "/sth/app.git/info/refs?service=git-upload-pack"],
    ["GET", "/sth/app.git/git-receive-pack"],
    ["GET", "/explore/repos"],
    ["GET", "/sth/app/info/lfs/objects/batch"]
  ])("does not serve %s %s", (method, path) => {
    expect(routeOf(method, path)).toEqual(Option.none())
  })
})

describe("access", () => {
  it("write covers read, read never covers write", () => {
    expect(permits("write")("read")).toBe(true)
    expect(permits("write")("write")).toBe(true)
    expect(permits("read")("read")).toBe(true)
    expect(permits("read")("write")).toBe(false)
  })

  it("grants the narrower of what was asked and what is allowed", () => {
    expect(narrower("write", "read")).toBe("read")
    expect(narrower("read", "write")).toBe("read")
    expect(narrower("write", "write")).toBe("write")
  })
})

describe("tokens", () => {
  it.prop("parse reads back exactly what was signed", [Grant, KeyVersion], ([grant, keyVersion]) => {
    const signature = new Uint8Array([1, 2, 3, 250])
    const input = signingInput(grant, keyVersion)
    const parsed = parse(compact(input, signature))

    const reread = Option.getOrThrow(parsed)
    expect(reread.signingInput).toBe(input)
    expect(signingInput(reread.grant, reread.keyVersion)).toBe(input)
    expect(reread.signature).toEqual(signature)
  })

  it.each(["", "a.b", "a.b.c.d", "not.base64!.x"])("rejects %j", (token) => {
    expect(parse(token)).toEqual(Option.none())
  })

  it("is live from issue until expiry, allowing 30 seconds of clock skew", () => {
    const grant = Schema.decodeSync(Grant)({ repo: "sth/app", access: "read", machine: "sthdev", iat: 1000, exp: 1600 })
    expect(isLive(grant, 970)).toBe(true)
    expect(isLive(grant, 969)).toBe(false)
    expect(isLive(grant, 1599)).toBe(true)
    expect(isLive(grant, 1600)).toBe(false)
  })
})

describe("credential helper input", () => {
  const origins = ["https://git.sthloc.vip"]

  it("answers for a repo on a gate origin", () => {
    const request = parseRequest("protocol=https\nhost=git.sthloc.vip\npath=sth/app.git\n\n")
    expect(servedRepo(request, origins)).toEqual(
      Option.some({ origin: "https://git.sthloc.vip", repo: repo("sth/app") })
    )
  })

  it("stays silent for other hosts, plain http, or a request without a path", () => {
    expect(servedRepo(parseRequest("protocol=https\nhost=github.com\npath=sth/app.git\n"), origins)).toEqual(
      Option.none()
    )
    expect(servedRepo(parseRequest("protocol=http\nhost=git.sthloc.vip\npath=sth/app.git\n"), origins)).toEqual(
      Option.none()
    )
    expect(servedRepo(parseRequest("protocol=https\nhost=git.sthloc.vip\n"), origins)).toEqual(Option.none())
  })

  it("tells git when the password expires", () => {
    expect(credentialAnswer({ token: "t", expiresAt: 1234 })).toBe(
      "username=git-gate\npassword=t\npassword_expiry_utc=1234\n"
    )
  })
})
