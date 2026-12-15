.PHONY: all gen-proto build-node build-client build test clean

all: gen-proto build

gen-proto:
	protoc --proto_path=proto/directory --go_out=proto/directory --go_opt=paths=source_relative --go-grpc_out=proto/directory --go-grpc_opt=paths=source_relative directory.proto

build-node:
	go build -o bin/trn-node.exe ./cmd/node

build-client:
	go build -o bin/trn-client.exe ./cmd/client

build: build-node build-client

test:
	go test ./...

clean:
	rm -rf bin/ cert.pem key.pem
