FROM golang:alpine AS build
RUN apk add --no-cache git gcc musl-dev libpcap-dev \
    && CGO_ENABLED=1 go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest

FROM alpine:3.21
RUN apk add --no-cache ca-certificates libpcap
COPY --from=build /go/bin/naabu /usr/local/bin/naabu
ENTRYPOINT ["naabu"]
