#!/bin/sh

set -eu
: "${MARTY_API_CORE_VERSION:?}" "${MARTY_API_CORE_URI:?}" "${MARTY_API_CORE_DIGEST:?}"
wget -q -O /tmp/marty-api-core.tgz "$MARTY_API_CORE_URI"
echo "${MARTY_API_CORE_DIGEST#sha256:}  /tmp/marty-api-core.tgz" | sha256sum -c -

case "$MARTY_PRODUCTION_PAGES" in
  public)
    cp profiles/application/package.json profiles/application/bun.lock ./
    bun -e '
      import { createHash } from "node:crypto";
      import { parseApplicationBunLock } from "./scripts/application-dependency-profile.mjs";

      const name = "@elevenid/marty-api-core";
      const manifest = await Bun.file("package.json").json();
      const uri = process.env.MARTY_API_CORE_URI;
      const lock = parseApplicationBunLock(Buffer.from(await Bun.file("bun.lock").arrayBuffer()));
      const digest = createHash("sha512").update(Buffer.from(await Bun.file("/tmp/marty-api-core.tgz").arrayBuffer())).digest("base64");

      if (manifest.dependencies[name] !== uri || lock.packages[name]?.at(-1) !== "sha512-" + digest) {
        throw new Error("Release SDK differs from the frozen application dependency");
      }
    '
    NODE_ENV=development bun install --frozen-lockfile --linker=hoisted --no-env-file
    bun -e '
      const sdk = await Bun.file("node_modules/@elevenid/marty-api-core/package.json").json();
      if (sdk.version !== process.env.MARTY_API_CORE_VERSION) throw new Error("Release SDK version differs");
    '
    ;;
  full)
    : "${MARTY_BLOG_VERSION:?}" "${MARTY_BLOG_URI:?}" "${MARTY_BLOG_DIGEST:?}"
    wget -q -O /tmp/marty-blog.tgz "$MARTY_BLOG_URI"
    echo "${MARTY_BLOG_DIGEST#sha256:}  /tmp/marty-blog.tgz" | sha256sum -c -
    bun pm pkg set "dependencies.@elevenid/marty-api-core=file:/tmp/marty-api-core.tgz"
    bun pm pkg set "dependencies.@elevenid/marty-blog=file:/tmp/marty-blog.tgz"
    bun install
    ;;
  *)
    echo "Unknown application image audience" >&2
    exit 1
    ;;
esac

ln -sfn /workspace/marty-ui/ui/node_modules /workspace/node_modules
