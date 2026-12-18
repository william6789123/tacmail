FROM golang:1.27.5-alpine

WORKDIR /workspace

COPY go.mod go.sum ./
RUN go mod download

COPY . .

ENV CGO_ENABLED=0

CMD ["go", "test", "-v", "-count=1", "-timeout=40m", "./tests/resilience"]
