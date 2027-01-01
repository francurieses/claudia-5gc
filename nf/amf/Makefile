.PHONY: build test test-functional lint docker run clean
NF      := amf
BIN     := bin/$(NF)
ROOT    := ../..

build:
	@mkdir -p bin
	cd $(ROOT) && go build -o nf/$(NF)/$(BIN) ./nf/$(NF)/cmd/$(NF)

test:
	cd $(ROOT) && go test -race ./nf/$(NF)/...

test-functional:
	@if [ -d tests/features ]; then \
		cd $(ROOT) && go test -tags=functional ./nf/$(NF)/tests/features/... && \
		go test -tags=functional ./nf/$(NF)/cmd/amf/ -run 'TestFeatureNegotiationConsumer|TestNSSAAE2E|TestSMContextReleaseFeatures|TestSMContextStatus(Create|Callback)Features|TestSDMNotifyGetFeatures|TestUEPolicyDeliveryFeatures' ; \
	else \
		echo "no features dir"; \
	fi

lint:
	cd $(ROOT) && golangci-lint run ./nf/$(NF)/...

docker:
	cd $(ROOT) && docker build -f nf/$(NF)/Dockerfile -t 5gc/$(NF):dev .

run: build
	CONFIG_PATH=$(PWD)/config/dev.yaml ./$(BIN)

clean:
	rm -rf bin
