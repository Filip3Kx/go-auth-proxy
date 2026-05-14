FROM golang:1.25-alpine AS builder

WORKDIR /app

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN CGO_ENABLED=0 go build -o /auth-proxy main.go

FROM alpine:3.19

RUN apk --no-cache add ca-certificates

COPY --from=builder /auth-proxy /auth-proxy

EXPOSE 8080

ENTRYPOINT ["/auth-proxy"]
CMD ["-config", "/etc/auth-proxy/config.yaml"]