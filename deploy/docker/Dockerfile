# syntax=docker/dockerfile:1

FROM golang:1.26-alpine AS builder
RUN apk add --no-cache ca-certificates
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/siemboxd ./cmd/siemboxd \
 && CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/siembox ./cmd/siembox

FROM scratch
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder /out/siemboxd /usr/local/bin/siemboxd
COPY --from=builder /out/siembox /usr/local/bin/siembox

EXPOSE 8080 4317
VOLUME ["/data"]

ENTRYPOINT ["/usr/local/bin/siemboxd"]
CMD ["--data-dir", "/data", "--listen-addr", ":8080", "--grpc-addr", ":4317"]
