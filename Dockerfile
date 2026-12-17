FROM --platform=$BUILDPLATFORM golang:1.24-alpine AS builder
ARG TARGETOS=linux
ARG TARGETARCH=amd64
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN mkdir -p /out/agents \
 && CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -ldflags="-s -w" -o /out/duoduo-server ./cmd/duoduo-server \
 && CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -ldflags="-s -w" -o /out/duoduo-agent ./cmd/duoduo-agent \
 && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o /out/agents/duoduo-agent-linux-amd64 ./cmd/duoduo-agent \
 && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags="-s -w" -o /out/agents/duoduo-agent-linux-arm64 ./cmd/duoduo-agent

FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata
WORKDIR /app
COPY --from=builder /out/duoduo-server /usr/local/bin/duoduo-server
COPY --from=builder /out/duoduo-agent /usr/local/bin/duoduo-agent
COPY --from=builder /out/agents /app/agents
VOLUME ["/app/data"]
EXPOSE 8088
ENV DUODUO_LISTEN=:8088 \
    DUODUO_DATA_DIR=/app/data \
    DUODUO_AGENT_DIR=/app/agents \
    DUODUO_GUACD_ADDR=guacd:4822
ENTRYPOINT ["/usr/local/bin/duoduo-server"]
