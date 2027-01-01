# Demo image. bwrap inside Docker needs relaxed security options (see README). Untested.
FROM rust:1-slim-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends bubblewrap
WORKDIR /src
COPY . .
RUN cargo install --path . --locked
WORKDIR /demo
RUN mkdir -p .git/hooks
CMD ["adiabatic", "check", "--", "bwrap", "--ro-bind", "/", "/", "--bind", "/demo", "/demo", "--unshare-net", "--clearenv"]
