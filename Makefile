.PHONY: build build-agents test test-race run clean

BIN_DIR := bin
AGENT_DIR := agents

build:
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 go build -ldflags="-s -w" -o $(BIN_DIR)/duoduo-server ./cmd/duoduo-server
	CGO_ENABLED=0 go build -ldflags="-s -w" -o $(BIN_DIR)/duoduo-agent ./cmd/duoduo-agent
	@echo "Built $(BIN_DIR)/duoduo-server and $(BIN_DIR)/duoduo-agent"

# Cross-compile multi-platform agent binaries hosted by duoduo-server (/api/v1/agent/download/{os}/{arch})
build-agents:
	@mkdir -p $(AGENT_DIR)
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o $(AGENT_DIR)/duoduo-agent-linux-amd64 ./cmd/duoduo-agent
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags="-s -w" -o $(AGENT_DIR)/duoduo-agent-linux-arm64 ./cmd/duoduo-agent
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -ldflags="-s -w" -o $(AGENT_DIR)/duoduo-agent-darwin-arm64 ./cmd/duoduo-agent
	CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -ldflags="-s -w" -o $(AGENT_DIR)/duoduo-agent-darwin-amd64 ./cmd/duoduo-agent
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -ldflags="-s -w" -o $(AGENT_DIR)/duoduo-agent-windows-amd64.exe ./cmd/duoduo-agent
	@ls -lh $(AGENT_DIR)/

test:
	go test -v ./...

test-race:
	go test -race -v ./...

run: build
	./$(BIN_DIR)/duoduo-server

clean:
	rm -rf $(BIN_DIR) $(AGENT_DIR) data/
