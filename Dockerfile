FROM debian:trixie-slim AS build
RUN apt-get update && apt-get install -y --no-install-recommends \
    bash ca-certificates curl unzip && rm -rf /var/lib/apt/lists/*
WORKDIR /opt/opensuite
COPY . .
# Windows ZIP checkouts may lose executable bits or use CRLF line endings.
RUN find . -name '*.sh' -exec sed -i 's/\r$//' {} + \
    && find . -name '*.sh' -exec chmod +x {} + \
    && ./fetch-jdk.sh && ./fetch-zap.sh && ./build.sh

FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    bash ca-certificates curl fonts-dejavu-core libasound2t64 libgbm1 libgtk-3-0t64 \
    libxrender1 libxtst6 libxi6 novnc openbox procps tini websockify x11-utils \
    x11vnc xvfb chromium chromium-driver \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 1000 opensuite \
    && useradd --uid 1000 --gid 1000 --home-dir /data --no-create-home opensuite \
    && mkdir -p /data /opt/opensuite
WORKDIR /opt/opensuite
COPY --from=build /opt/opensuite/jdk ./jdk
COPY --from=build /opt/opensuite/dist/opensuite.jar ./dist/opensuite.jar
COPY --from=build /opt/opensuite/engine ./engine
COPY --from=build /opt/opensuite/run.sh ./run.sh
COPY --from=build /opt/opensuite/LICENSE /opt/opensuite/CREDITS.md ./
COPY --from=build /opt/opensuite/deploy/umbrel/entrypoint.sh ./entrypoint.sh
RUN chmod +x entrypoint.sh run.sh && chown 1000:1000 /data \
    && ln -s vnc.html /usr/share/novnc/index.html
ENV HOME=/data DISPLAY=:99 JAVA_HOME=/opt/opensuite/jdk \
    PATH=/opt/opensuite/jdk/bin:$PATH OPENSUITE_SCALE=1
USER 1000:1000
EXPOSE 6080
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 \
    CMD curl --fail --silent http://127.0.0.1:6080/vnc.html >/dev/null && xdpyinfo >/dev/null 2>&1 || exit 1
ENTRYPOINT ["/usr/bin/tini", "--", "/opt/opensuite/entrypoint.sh"]