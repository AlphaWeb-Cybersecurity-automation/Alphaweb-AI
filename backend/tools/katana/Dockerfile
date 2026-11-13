FROM golang:alpine AS build
RUN apk add --no-cache git     && go install -v github.com/projectdiscovery/katana/cmd/katana@latest

FROM alpine:3.21
RUN apk add --no-cache ca-certificates
COPY --from=build /go/bin/katana /usr/local/bin/katana
ENTRYPOINT ["katana"]
