.PHONY: all gen-proto build test clean

all: gen-proto build

gen-proto:
	protoc --proto_path=proto/directory --go_out=proto/directory --go_opt=paths=source_relative --go-grpc_out=proto/directory --go-grpc_opt=paths=source_relative directory.proto

build:
	go build -o bin/trn.exe ./cmd/node

test:
	go test ./...

clean:
	rm -rf bin/