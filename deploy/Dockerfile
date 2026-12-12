FROM oven/bun:1.4.5 AS build
ARG NPM_CONFIG_REGISTRY=https://registry.npmjs.org/
WORKDIR /repo
COPY package.json bun.lock ./
RUN bun install --frozen-lockfile
COPY . .
RUN bun run check:image
RUN bun build src/server/main.ts --compile --outfile /out/git-gate

FROM gcr.io/distroless/cc-debian12:nonroot
ARG REVISION=dev
COPY --from=build /out/git-gate /git-gate
ENV REVISION=$REVISION GATE_PORT=8080
EXPOSE 8080
USER 65532:65532
ENTRYPOINT ["/git-gate"]
