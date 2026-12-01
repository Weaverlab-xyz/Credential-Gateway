# Test double for a BeyondTrust Safe (Kubernetes e2e tests only). Build from the repository root:
#   docker build -f tools/mocksafe/Dockerfile -t ccgw-mocksafe:e2e .
FROM golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /mocksafe ./tools/mocksafe

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /mocksafe /mocksafe
USER nonroot:nonroot
EXPOSE 8080
ENTRYPOINT ["/mocksafe"]
