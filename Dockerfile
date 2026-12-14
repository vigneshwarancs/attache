# syntax=docker/dockerfile:1

# ---- build ------------------------------------------------------------------
FROM golang:1.23-alpine AS build
WORKDIR /src

# Dependencies first so edits to source do not invalidate the module layer.
COPY go.mod go.sum ./
RUN go mod download

COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.Version=${VERSION}" \
    -o /out/attache ./cmd/attache

# ---- test -------------------------------------------------------------------
# `make docker-test` builds this stage. CGO is needed for -race.
FROM golang:1.23-alpine AS test
WORKDIR /src
RUN apk add --no-cache gcc musl-dev tzdata
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN go vet ./... && go test -race -count=1 ./...

# ---- runtime ----------------------------------------------------------------
# A static binary and nothing else worth attacking. Mount the policy and a
# state directory; pass the passphrase as a file (a Docker secret), never as
# an environment variable baked into the image.
FROM alpine:3.20
RUN apk add --no-cache tzdata \
 && adduser -D -u 10001 attache \
 && mkdir -p /home/attache/.attache \
 && chown -R attache:attache /home/attache

COPY --from=build /out/attache /usr/local/bin/attache

USER attache
WORKDIR /home/attache
ENTRYPOINT ["attache"]
CMD ["help"]
