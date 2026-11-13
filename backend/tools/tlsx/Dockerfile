FROM golang:alpine AS build
RUN apk add --no-cache git     && go install -v github.com/projectdiscovery/tlsx/cmd/tlsx@latest

FROM alpine:3.21
RUN apk add --no-cache ca-certificates
COPY --from=build /go/bin/tlsx /usr/local/bin/tlsx
ENTRYPOINT ["tlsx"]
