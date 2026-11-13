FROM golang:alpine AS build
RUN apk add --no-cache git     && go install -v github.com/google/osv-scanner/v2/cmd/osv-scanner@latest

FROM alpine:3.21
RUN apk add --no-cache ca-certificates
COPY --from=build /go/bin/osv-scanner /usr/local/bin/osv-scanner
ENTRYPOINT ["osv-scanner"]
