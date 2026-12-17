FROM golang:1.24-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o /out/duoduo-server ./cmd/duoduo-server \
 && CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o /out/duoduo-agent ./cmd/duoduo-agent

FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata
WORKDIR /app
COPY --from=builder /out/duoduo-server /usr/local/bin/duoduo-server
COPY --from=builder /out/duoduo-agent /usr/local/bin/duoduo-agent
VOLUME ["/app/data"]
EXPOSE 8088
ENV DUODUO_LISTEN=:8088 \
    DUODUO_DATA_DIR=/app/data \
    DUODUO_GUACD_ADDR=guacd:4822
ENTRYPOINT ["/usr/local/bin/duoduo-server"]
