FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY cmd/egressgw ./cmd/egressgw
RUN CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o /egressgw ./cmd/egressgw

FROM alpine:3.20
COPY --from=build /egressgw /usr/local/bin/egressgw
EXPOSE 18080
ENTRYPOINT ["/usr/local/bin/egressgw"]
