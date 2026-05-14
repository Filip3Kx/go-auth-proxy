# Build stage
FROM golang:1.25-alpine AS builder

WORKDIR /app

COPY go.mod ./
# If you add dependencies later:
# COPY go.sum ./
# RUN go mod download

COPY . .

RUN CGO_ENABLED=0 GOOS=linux go build -o /api-server main.go

# Runtime stage
FROM alpine:3.19

RUN apk --no-cache add ca-certificates

WORKDIR /

COPY --from=builder /api-server /api-server

EXPOSE 8080

USER nobody:nobody

ENTRYPOINT ["/api-server"]