.PHONY: build test test-race run clean

BIN_DIR := bin

build:
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 go build -ldflags="-s -w" -o $(BIN_DIR)/duoduo-server ./cmd/duoduo-server
	CGO_ENABLED=0 go build -ldflags="-s -w" -o $(BIN_DIR)/duoduo-agent ./cmd/duoduo-agent
	@echo "Built $(BIN_DIR)/duoduo-server and $(BIN_DIR)/duoduo-agent"

test:
	go test -v ./...

test-race:
	go test -race -v ./...

run: build
	./$(BIN_DIR)/duoduo-server

clean:
	rm -rf $(BIN_DIR) data/
