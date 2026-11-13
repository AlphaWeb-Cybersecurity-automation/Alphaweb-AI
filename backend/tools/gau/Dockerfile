FROM golang:alpine AS build
RUN apk add --no-cache git     && go install -v github.com/lc/gau/v2/cmd/gau@latest

FROM alpine:3.21
RUN apk add --no-cache ca-certificates
COPY --from=build /go/bin/gau /usr/local/bin/gau
ENTRYPOINT ["gau"]
