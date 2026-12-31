# bab's image. Every input is pinned: the base image by digest, Python packages by
# the lock (uv export --frozen writes requirements with hashes, pip verifies them),
# the fga CLI by version. A bump is a line in a PR with the reason next to it.
# The base is the one tenish services share (tenishai/tenish-base): Python 3.14, curl and
# current Debian patches, rebuilt weekly. It carries the patches, so this file upgrades
# nothing; Dependabot bumps the digest in both FROM lines every month. If the release scan
# finds a fixed OS vulnerability before then, bump it by hand.
# Multi-arch: the builder sets TARGETARCH (amd64 | arm64) to the platform it builds for.
FROM --platform=$BUILDPLATFORM ghcr.io/tenishai/tenish-base:py314@sha256:45ba85da880ef4a0ebe541878f39f47b8c62f7f9b9aaa41480eea2fdb6ad1738 AS deps
ARG UV_VERSION=0.11.21
WORKDIR /lock
COPY pyproject.toml uv.lock ./
RUN pip install --no-cache-dir "uv==${UV_VERSION}" \
 && uv export --frozen --no-dev --no-emit-project --extra service --extra postgres --extra aws -o requirements.txt

FROM ghcr.io/tenishai/tenish-base:py314@sha256:45ba85da880ef4a0ebe541878f39f47b8c62f7f9b9aaa41480eea2fdb6ad1738
ARG FGA_VERSION=0.7.20
# No default here: a default overrides the value the builder sets, and the arm64 image
# then carries amd64 binaries (it did, up to 0.4.29).
ARG TARGETARCH
RUN useradd -m -u 1000 bab \
 && curl -sL "https://github.com/openfga/cli/releases/download/v${FGA_VERSION}/fga_${FGA_VERSION}_linux_${TARGETARCH}.tar.gz" \
    | tar xz -C /usr/local/bin fga
WORKDIR /app
COPY --from=deps /lock/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir --require-hashes -r requirements.txt
COPY pyproject.toml README.md LICENSE ./
COPY bab ./bab
COPY catalogues ./catalogues
RUN pip install --no-cache-dir --no-deps .
USER bab
ENV BAB_PORT=8080 BAB_FGA_CLI=/usr/local/bin/fga
EXPOSE 8080
ENTRYPOINT ["bab"]
CMD ["serve"]
