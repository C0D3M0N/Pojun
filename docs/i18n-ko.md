# Korean localization branch (v0.4.133)

This branch is based on upstream `v0.4.133` and starts moving Korean
localization from the runtime DOM patch into the source.

## Done

- `web/src/lib/datetime.ts` centralizes display time in `Asia/Seoul` (UTC+9).
  All web date formatters that used `toLocaleString("zh-CN")` now call
  `formatDateTime` / `formatDate` / `formatShortDate` / `formatShortDateTime` /
  `formatLogTimestamp`. Database values stay UTC.
- `Dockerfile` sets `TZ=Asia/Seoul`; `docker-compose.yml` passes the same to the
  container.
- `agent/prompt_seed_ko.go` contains Korean seed bodies for the built-in
  agents (`goals`, `planner`, `mainagent`, `worker`, `auto`, `pentest`,
  `reporter`, `retester`, `DefaultAssistantPrompt`).
  `BuiltinPromptSeeds()` and `DefaultPromptFor()` prefer these seeds, and
  server-side custom-agent seeds use `KoreanPrompt()`.
  Existing databases are not modified; `agent_prompts` v3 remains the source
  of truth for the running instance.

## Still Chinese in source

- Code-owned prompt tails (coverage matrix, scanner guidance, verification
  guidance, wrap-up templates, etc.) are still Chinese constants in
  `agent/*.go`. They are appended to the Korean seed body at runtime.
- UI strings in `web/src/**/*.tsx` are still Chinese. The runtime
  `/i18n/runtime.js` + `/i18n/dynamic.js` layer remains as a compatibility
  fallback until a full message-catalog refactor is done.
- Backend log text is still Chinese in Go sources.

## Build

```bash
cd web
npm ci --ignore-scripts
npm run build:static
cd ..
mkdir -p server/webui/dist dist/amd64
rsync -a --delete web/out/ server/webui/dist/
CGO_ENABLED=0 go build -tags embedui -trimpath -ldflags="-s -w" \
  -o dist/amd64/pojun ./cmd/pojun

docker build -f /tmp/Dockerfile.ko -t pojun-runtime:ko-0.4.133 .
```

`/tmp/Dockerfile.ko`:

```dockerfile
FROM pojun-runtime:v0.4.132
COPY dist/amd64/pojun /app/pojun
RUN chmod +x /app/pojun
```

## Switch after testing

Set in `/home/pojun/.env` or compose:

```dotenv
POJUN_IMAGE=pojun-runtime
POJUN_TAG=ko-0.4.133
```

The current runtime translation layer can stay enabled; it is a no-op for
strings already translated in source and covers legacy data/UI text.

## Rollback

Use the previous image tag (`v0.4.132`) and restore
`agent_prompts.current_prompt_id` to the v2 rows if needed. Database prompt
rollback does not depend on the image.
