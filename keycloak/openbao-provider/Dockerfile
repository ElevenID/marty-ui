# syntax=docker/dockerfile:1.7
ARG KEYCLOAK_FORK_REVISION=fd591d28facfb542ec808e858e1b9d71c24c5317
FROM quay.io/keycloak/keycloak@sha256:d4b6ba7b426d96b94d4b47d631d6eaa435c86a4857785491522aec92c51bc222 AS upstream

FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd AS build
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates git curl unzip && rm -rf /var/lib/apt/lists/*
ADD --checksum=sha256:810d3773df7e0d6c4394e4e244b264c8b30e0b05a0acf542d065fd78a6b65c2f https://github.com/adoptium/temurin21-binaries/releases/download/jdk-21.0.9%2B10/OpenJDK21U-jdk_x64_linux_hotspot_21.0.9_10.tar.gz /tmp/jdk.tar.gz
ADD --checksum=sha256:4b7195b6a4f5c81af4c0212677a32ee8143643401bc6e1e8412e6b06ea82beac https://repo.maven.apache.org/maven2/org/apache/maven/apache-maven/3.9.11/apache-maven-3.9.11-bin.tar.gz /tmp/maven.tar.gz
RUN mkdir -p /opt/java/openjdk /opt/maven \
    && tar -xzf /tmp/jdk.tar.gz -C /opt/java/openjdk --strip-components=1 \
    && tar -xzf /tmp/maven.tar.gz -C /opt/maven --strip-components=1 \
    && rm /tmp/jdk.tar.gz /tmp/maven.tar.gz
ENV JAVA_HOME=/opt/java/openjdk
ENV PATH="$JAVA_HOME/bin:/opt/maven/bin:$PATH"
# Build the two changed Keycloak modules from the exact downstream source commit.
# All other runtime artifacts remain from the matching, digest-pinned upstream image.
ARG KEYCLOAK_FORK_REVISION
WORKDIR /keycloak-src
COPY keycloak/openbao-provider/central-mirror.xml /work/central-mirror.xml
RUN printf '%s\n' "$KEYCLOAK_FORK_REVISION" | grep -Eq '^[0-9a-f]{40}$' \
    && git init -q \
    && git fetch --depth=1 https://github.com/ElevenID/keycloak.git "$KEYCLOAK_FORK_REVISION" \
    && git checkout --detach FETCH_HEAD \
    && test "$(git rev-parse HEAD)" = "$KEYCLOAK_FORK_REVISION"
RUN ./mvnw --settings /work/central-mirror.xml --batch-mode --strict-checksums --no-transfer-progress \
    -pl services -am -DskipTests -DskipTestsuite -DskipAdapters -DskipDocs install \
    && mkdir -p /out \
    && cp services/target/keycloak-services-26.8.3.jar /out/keycloak-services.jar \
    && cp server-spi-private/target/keycloak-server-spi-private-26.8.3.jar /out/keycloak-server-spi-private.jar
WORKDIR /work
COPY keycloak/openbao-provider/pom.xml ./
COPY keycloak/openbao-provider/src ./src
# Maven resolves the fork-built SPI and services artifacts from the preceding install.
RUN mvn --settings central-mirror.xml --batch-mode --strict-checksums --no-transfer-progress -q -DskipTests package

FROM upstream
ARG KEYCLOAK_FORK_REVISION
LABEL io.elevenid.keycloak.fork.repository="https://github.com/ElevenID/keycloak" \
      io.elevenid.keycloak.fork.revision="$KEYCLOAK_FORK_REVISION"
ENV KC_SPI_INTERNAL_TOKEN_ENCRYPTION__PROVIDER=openbao
# The configurator reads a scoped operator password file before contacting
# Keycloak. Qualify its bounded, no-follow GNU utility contract in the exact
# runtime image so a base-image change cannot defer failure until installation.
RUN set -eu; \
    probe_dir="$(mktemp -d /tmp/marty-credential-reader.XXXXXX)"; \
    trap 'rm -f "$probe_dir/input" "$probe_dir/snapshot" "$probe_dir/invalid"; rmdir "$probe_dir"' EXIT; \
    printf 'Aa1!credential-reader-check\n' > "$probe_dir/input"; \
    chmod 0400 "$probe_dir/input"; \
    test "$(readlink -f -- "$probe_dir/input")" = "$probe_dir/input"; \
    test "$(stat -c '%a %h' -- "$probe_dir/input")" = '400 1'; \
    dd if="$probe_dir/input" of="$probe_dir/snapshot" iflag=nofollow,nonblock,count_bytes count=4097 status=none; \
    test "$(wc -c < "$probe_dir/snapshot")" -eq "$(stat -c '%s' -- "$probe_dir/input")"; \
    LC_ALL=C tr -d '\12\40-\176' < "$probe_dir/snapshot" > "$probe_dir/invalid"; \
    test "$(wc -c < "$probe_dir/invalid")" -eq 0; \
    test "$(cat "$probe_dir/snapshot")" = 'Aa1!credential-reader-check'
COPY --from=build /out/keycloak-server-spi-private.jar /opt/keycloak/lib/lib/main/org.keycloak.keycloak-server-spi-private-26.8.3.jar
COPY --from=build /out/keycloak-services.jar /opt/keycloak/lib/lib/main/org.keycloak.keycloak-services-26.8.3.jar
COPY --from=build /work/target/keycloak-openbao-provider-0.0.0-probe.jar /opt/keycloak/providers/marty-openbao-provider.jar
