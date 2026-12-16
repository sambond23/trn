.PHONY: all gen-proto build build-linux test clean

all: gen-proto build

gen-proto:
	protoc --proto_path=proto/directory --go_out=proto/directory --go_opt=paths=source_relative --go-grpc_out=proto/directory --go-grpc_opt=paths=source_relative directory.proto

build:
	go build -o bin/trn.exe ./cmd/node

# Кросс-компиляция под Linux (со своей Windows/macOS машины)
build-linux:
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o bin/trn-linux-amd64 ./cmd/node
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o bin/trn-linux-arm64 ./cmd/node

test:
	go test ./...

clean:
	rm -rf bin/