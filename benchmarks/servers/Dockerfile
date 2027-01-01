# Every server in the comparison, pinned, one image each:
#   docker build --target wiremcp -t pcap-bench/wiremcp benchmarks/servers
# The network is used only while building. compare.py runs the images without it.
FROM debian:13-slim AS base
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      tshark python3 python3-venv nodejs npm git ca-certificates curl procps \
 && rm -rf /var/lib/apt/lists/*
COPY --from=ghcr.io/astral-sh/uv:0.9.18 /uv /usr/local/bin/uv
ENV UV_LINK_MODE=copy PYTHONDONTWRITEBYTECODE=1
RUN useradd -m -u 1000 bench && uv venv --python /usr/bin/python3 /venv
ENV PATH=/venv/bin:/usr/local/bin:/usr/bin:/bin VIRTUAL_ENV=/venv
RUN printf '#!/bin/sh\nset -e\ngit init -q /opt/server\ncd /opt/server\ngit remote add origin "https://github.com/$1"\ngit fetch -q --depth 1 origin "$2"\ngit checkout -q FETCH_HEAD\n' > /usr/local/bin/get-source \
 && chmod +x /usr/local/bin/get-source

FROM rust:1-slim-trixie AS rust
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates libpcap-dev && rm -rf /var/lib/apt/lists/*
COPY --from=base /usr/local/bin/get-source /usr/local/bin/get-source
ENV CARGO_BUILD_JOBS=3

# ---- published packages, installed the way their README says
FROM base AS pcapiq
RUN uv pip install pcapiq==0.3.0
USER bench
CMD ["pcapiq"]

FROM base AS wireshark-mcp
RUN uv pip install "wireshark-mcp[all]==4.1.0"
USER bench
CMD ["wireshark-mcp"]

FROM base AS awslabs-pcap-analyzer
# 1.0.2 accepts any newer MCP library but does not start with 2.x, so it gets 1.x.
RUN uv pip install awslabs.pcap-analyzer-mcp-server==1.0.2 "mcp<2"
USER bench
CMD ["awslabs.pcap-analyzer-mcp-server"]

FROM base AS tshark-mcp
RUN uv pip install tshark-mcp-server==0.4.0
USER bench
CMD ["tshark-mcp-server"]

FROM base AS mcp-wireshark
RUN uv pip install mcp-wireshark==0.5.1
USER bench
CMD ["mcp-wireshark"]

FROM base AS mcpcap
RUN uv pip install mcpcap==0.10.0
USER bench
CMD ["mcpcap"]

FROM base AS pcapport
RUN npm install -g --ignore-scripts @reneturcios/pcapport@0.1.0
USER bench
CMD ["pcapport", "mcp"]

FROM base AS pcapwhy
RUN cd /tmp && u=https://github.com/mikamika06/pcapwhy/releases/download/v0.1.1 \
 && curl -sSfLO $u/pcapwhy-linux-x86_64.tar.gz && curl -sSfLO $u/SHA256SUMS \
 && grep pcapwhy-linux-x86_64.tar.gz SHA256SUMS | sha256sum -c - \
 && tar xzf pcapwhy-linux-x86_64.tar.gz \
 && install "$(find . -type f -name pcapwhy | head -1)" /usr/local/bin/pcapwhy
USER bench
CMD ["pcapwhy", "mcp"]

# ---- installed from source, at a fixed commit
FROM base AS wiremcp
RUN get-source 0xKoda/WireMCP 7f45f8b2b4adeb76be8c6227eefb38533fdd6b1e && cd /opt/server && npm install --ignore-scripts
USER bench
CMD ["node", "/opt/server/index.js"]

# Also accepts any newer MCP library but does not start with 2.x.
FROM base AS sharkmcp
RUN get-source weirdmachine64/SharkMCP 9db83ae681e2a646d1b741414d22ca9018769576 && uv pip install /opt/server "mcp<2"
USER bench
CMD ["sharkmcp"]

FROM base AS sharkmcp-ts
RUN get-source tuliperis/SharkMCP 5ad5ebaa9db961cfb584fa2d051ea7a2ec7a7257 \
 && npm install -g --ignore-scripts pnpm@9 && cd /opt/server \
 && pnpm install --frozen-lockfile --ignore-scripts && timeout 240 pnpm run build
USER bench
CMD ["node", "/opt/server/dist/index.js"]

FROM base AS jayimu-wireshark
RUN get-source jayimu/Wireshark_mcp 8dfad01b7d20887948299a6e54bf8e054784d8ea \
 && uv pip install -r /opt/server/requirements.txt "mcp<2"
# It only speaks MCP over HTTP (SSE); the bridge passes messages to stdin and stdout.
COPY sse_bridge.py /opt/sse_bridge.py
USER bench
CMD ["python", "/opt/sse_bridge.py", "http://127.0.0.1:3000/sse", "python", "/opt/server/wireshark_mcp.py"]

FROM base AS sarthak-wireshark
RUN get-source sarthaksiddha/Wireshark-mcp b40275ff3a22a8ac0b1244a1a2ecfc7f49f05eee \
 && uv pip install -r /opt/server/requirements.txt
USER bench
CMD ["python", "/opt/server/mcp_server.py", "--stdio"]

FROM base AS agupta-wireshark
RUN get-source A-G-U-P-T-A/wireshark-mcp baa8f779ba8d71eb51d583c10fd659254b6bb6f2 && uv pip install /opt/server
USER bench
CMD ["wireshark-mcp"]

FROM base AS mixelpixx-wireshark
RUN get-source mixelpixx/Wireshark-MCP 99b4498b1db86315d1cff1d2478ef226ae66cba3 && uv pip install /opt/server
USER bench
CMD ["wireshark-mcp-server"]

FROM base AS magbum-wireshark
RUN get-source magbum/wireshark-mcp 5c82a0f059b4467ea7ac5e7478cdb4990163545c && uv pip install /opt/server
USER bench
CMD ["wireshark-mcp"]

FROM base AS jiadewoer-pcap
RUN get-source jiadewoer/pcap-mcp 9b95fb4b0d914c4c54aca029ddd59464f953354f && uv pip install /opt/server
USER bench
CMD ["pcap-mcp"]

FROM rust AS joas-build
RUN get-source JoasASantos/WiresharkMCP 17647f99d7fd8c9251a77ee62a641e9d9986e08d && cd /opt/server && cargo build --release
FROM base AS joas-wireshark
COPY --from=joas-build /opt/server/target/release/wireshark-mcp /usr/local/bin/joas-wireshark
USER bench
CMD ["joas-wireshark"]

FROM rust AS sharkpipe-build
RUN get-source therain2020/sharkpipe 620b04da5b404f17f587864e8e798eb211964d52 && cd /opt/server && cargo build --release --locked -p sharkpipe-cli
FROM base AS sharkpipe
COPY --from=sharkpipe-build /opt/server/target/release/sharkpipe /usr/local/bin/sharkpipe
USER bench
CMD ["sharkpipe", "mcp"]
