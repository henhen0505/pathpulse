.PHONY: generate test test-race vet build build-collector build-bench build-dial-helper check integration acceptance install install-collector

generate:
	go generate ./internal/bpf

test:
	go test ./...

test-race:
	go test -race ./...

vet:
	go vet ./...

build: build-collector
	mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -o bin/pathpulse ./cmd/pathpulse

build-collector:
	mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -o bin/pathpulse-collector ./cmd/pathpulse-collector

# Test/benchmark tooling, not a release artifact: deliberately not a
# dependency of `build` or `check`.
build-bench:
	mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -o bin/pathpulse-bench ./cmd/pathpulse-bench

check: test test-race vet build

# Fixture exec'd by TestRetransmitAttribution. The integration binary looks
# for it next to itself; building it here keeps the Go tool out of the
# root-run test.
build-dial-helper:
	mkdir -p bin
	go build -buildvcs=false -o bin/pathpulse-dial-helper ./test/integration/cmd/dial-helper

# Build unprivileged, then run only the test binary as root
# (docs/DEVELOPMENT.md). Do not run `sudo make integration`.
integration: build build-dial-helper
	go test -c -tags=integration -o bin/pathpulse-integration ./test/integration
	sudo ./bin/pathpulse-integration -test.v

acceptance: build build-dial-helper
	go test -c -tags='integration,acceptance' -o bin/pathpulse-acceptance ./test/integration
	sudo ./bin/pathpulse-acceptance -test.v

install: build
	sudo deploy/install.sh

install-collector: build-collector
	sudo deploy/install-collector.sh

