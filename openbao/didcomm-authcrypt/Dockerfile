# syntax=docker/dockerfile:1.7
FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd AS go-toolchain
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
ADD --checksum=sha256:9849f4e04ee35303714e34fbc3ac8ab44ea3e448a95aa182f91e3b9b79c710ec https://go.dev/dl/go1.26.11.linux-amd64.tar.gz /tmp/go.tar.gz
RUN tar -xzf /tmp/go.tar.gz -C /usr/local && rm /tmp/go.tar.gz
ENV GOPATH=/go GOTOOLCHAIN=local
ENV PATH="/usr/local/go/bin:$PATH"

FROM go-toolchain AS build
WORKDIR /src/openbao/didcomm-authcrypt
COPY openbao/didcomm-authcrypt/go.mod openbao/didcomm-authcrypt/go.sum ./
RUN go mod download
COPY openbao/didcomm-authcrypt/ ./
RUN CGO_ENABLED=0 go test ./... && CGO_ENABLED=0 go vet ./...
RUN CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags='-s -w' -o /out/openbao-didcomm-authcrypt ./cmd/openbao-didcomm-authcrypt
RUN CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags='-s -w' -o /out/selfhost-tls-init ./cmd/selfhost-tls-init
RUN CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags='-s -w' -o /out/selfhost-unseal ./cmd/selfhost-unseal
RUN CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags='-s -w' -o /out/selfhost-tls-recover ./cmd/selfhost-tls-recover
RUN CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags='-s -w' -o /out/selfhost-tls-inspect ./cmd/selfhost-tls-inspect
RUN CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags='-s -w' -o /out/selfhost-root-retire ./cmd/selfhost-root-retire
RUN CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags='-s -w' -o /out/selfhost-control-enroll ./cmd/selfhost-control-enroll
RUN CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags='-s -w' -o /out/selfhost-static-init ./cmd/selfhost-static-init
RUN CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags='-s -w' -o /out/selfhost-openbao-ready ./cmd/selfhost-openbao-ready

FROM quay.io/openbao/openbao:2.5.5@sha256:6150c4a6b62067db6141c8da7a6a6b5763f4f47c315343d0c848b40fecdfd452
COPY --from=build --chmod=0555 /out/openbao-didcomm-authcrypt /plugins/openbao-didcomm-authcrypt
COPY --from=build --chmod=0555 /out/selfhost-tls-init /usr/local/bin/selfhost-tls-init
COPY --from=build --chmod=0555 /out/selfhost-unseal /usr/local/bin/selfhost-unseal
COPY --from=build --chmod=0555 /out/selfhost-tls-recover /usr/local/bin/selfhost-tls-recover
COPY --from=build --chmod=0555 /out/selfhost-tls-inspect /usr/local/bin/selfhost-tls-inspect
COPY --from=build --chmod=0555 /out/selfhost-root-retire /usr/local/bin/selfhost-root-retire
COPY --from=build --chmod=0555 /out/selfhost-control-enroll /usr/local/bin/selfhost-control-enroll
COPY --from=build --chmod=0555 /out/selfhost-static-init /usr/local/bin/selfhost-static-init
COPY --from=build --chmod=0555 /out/selfhost-openbao-ready /usr/local/bin/selfhost-openbao-ready
