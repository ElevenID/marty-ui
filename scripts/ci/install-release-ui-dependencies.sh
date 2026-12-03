#!/bin/sh

set -eu

case "$MARTY_PRODUCTION_PAGES" in
  public|full) ;;
  *)
    echo "Unknown application image audience" >&2
    exit 1
    ;;
esac

: "${MARTY_API_CORE_VERSION:?}" "${MARTY_API_CORE_URI:?}" "${MARTY_API_CORE_DIGEST:?}"
sdk_archive=$(mktemp)
trap 'rm -f -- "$sdk_archive"' EXIT
wget -q -O "$sdk_archive" "$MARTY_API_CORE_URI"
echo "${MARTY_API_CORE_DIGEST#sha256:}  $sdk_archive" | sha256sum -c -

cp profiles/application/package.json profiles/application/bun.lock ./
MARTY_RELEASE_SDK_ARCHIVE="$sdk_archive" bun -e '
  import { createHash } from "node:crypto";
  import { parseApplicationBunLock } from "./scripts/application-dependency-profile.mjs";

  const name = "@elevenid/marty-api-core";
  const manifest = await Bun.file("package.json").json();
  const uri = process.env.MARTY_API_CORE_URI;
  const lock = parseApplicationBunLock(Buffer.from(await Bun.file("bun.lock").arrayBuffer()));
  const digest = createHash("sha512").update(Buffer.from(await Bun.file(process.env.MARTY_RELEASE_SDK_ARCHIVE).arrayBuffer())).digest("base64");

  if (manifest.dependencies[name] !== uri || lock.packages[name]?.at(-1) !== "sha512-" + digest) {
    throw new Error("Release SDK differs from the frozen application dependency");
  }
'
NODE_ENV=development bun install --frozen-lockfile --linker=hoisted --no-env-file
bun -e '
  const sdk = await Bun.file("node_modules/@elevenid/marty-api-core/package.json").json();
  if (sdk.version !== process.env.MARTY_API_CORE_VERSION) throw new Error("Release SDK version differs");
'

ln -sfn /workspace/marty-ui/ui/node_modules /workspace/node_modules
