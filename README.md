# fynncloud-aio

All-in-One supervisor for self-hosting FynnCloud on Docker.

`fynncloud-aio` owns `/var/run/docker.sock`, exposes no TCP ports, and serves a narrow Unix-socket API (`/run/fynncloud-aio/aio.sock`) authenticated with HMAC-SHA256 (`X-AIO-Timestamp`, `X-AIO-Nonce`, `X-AIO-Signature`). Destructive actions (`restore`, `backups/config`, `updates/apply`, `supervisor/update`, `recovery-kit`) also require a single-use `X-AIO-StepUp-Token`.

## Usage

### Built-in HTTPS (Caddy)

```bash
docker run -it --rm \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v fynncloud_aio_data:/data \
  -v fynncloud_aio_sock:/run/fynncloud-aio \
  ghcr.io/fynncloudproject/aio:stable setup
```

`setup` starts the core stack (`postgres`, `redis`, `server`, `web`, `proxy`), launches the persistent `fynncloud-aio` daemon container, and prints a 30-minute single-use setup URL.

### Behind an existing reverse proxy

```bash
docker run -it --rm \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v fynncloud_aio_data:/data \
  -v fynncloud_aio_sock:/run/fynncloud-aio \
  ghcr.io/fynncloudproject/aio:stable setup \
    --domain cloud.example.com \
    --behind-proxy \
    --http-port 11000
```

### Migrating from `FynnCloud-Infrastructure` Docker Compose

Run while your existing Compose containers are still present (run with `--dry-run` first to inspect the plan without stopping anything):

```bash
docker run -it --rm \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v fynncloud_aio_data:/data \
  -v fynncloud_aio_sock:/run/fynncloud-aio \
  ghcr.io/fynncloudproject/aio:stable migrate --dry-run
```

Drop `--dry-run` to perform the migration. `migrate` preserves your database password, encryption key (2FA/TOTP), JWT secrets, S3/SSO/AI/branding env overrides, and currently running image tags, cleanly stops the Compose containers, copies volumes into AIO (keeping the originals intact for rollback — or pass `--reuse-volumes` to mount them in-place with zero extra disk space), marks setup claimed, and starts the AIO stack. If you already ran `docker compose down`, mount your `.env` file with `-v /path/to/.env:/migrate/.env:ro --compose-project <project>`.

## CLI commands

| Command | Description |
| --- | --- |
| `serve` | Run the Unix-socket daemon and background reconciliation / backup loop |
| `setup` | Run pre-flight checks, bootstrap the stack, and issue a one-time setup token |
| `migrate` | Migrate an existing `FynnCloud-Infrastructure` Compose stack to AIO |
| `upgrade` | Pull and reconcile updated containers in-place |
| `recovery-kit` | Print the instance recovery kit (encryption key, backup password, DB password) locally |

## Environment variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `AIO_DATA_DIR` | `/data` | Persistent state (`stack.yaml`, `secrets/`, `audit.log`) |
| `AIO_SOCKET_PATH` | `/run/fynncloud-aio/aio.sock` | Unix domain socket path |
| `AIO_SOCKET_GID` | *(unset)* | Optional group ID to `chown` socket to `0660` |
| `AIO_RELEASE_FEED_URL` | `https://releases.fynncloud.ch/aio/v1` | Base URL for `stable.json` / `beta.json` |
| `AIO_RELEASE_PUBLIC_KEY_PEM` | *(embedded)* | Override/append P-256 public key(s) for manifest verification |
| `AIO_APPS_NETWORK_INTERNAL` | `true` | Keep per-app Docker networks internal (no outbound internet) |
| `AIO_ALLOW_SOCKET_RECOVERY_KIT` | `true` | Set to `false` to require host CLI (`fynncloud-aio recovery-kit`) |

## Publishing releases

Current image tags and bundle versions for `stable` and `beta` are defined in [`releases/channels.json`](releases/channels.json).

### One-time setup

1. Generate a P-256 signing keypair **outside the git repo** (and optionally a second offline backup keypair):
   ```bash
   openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:named_curve -out /tmp/release-key.pem
   openssl pkey -in /tmp/release-key.pem -pubout -out /tmp/release-pub.pem
   ```
   Save `/tmp/release-key.pem` to your password manager and GitHub Secrets, then delete `/tmp/release-key.pem`.
2. Paste the **public key(s)** into `ReleaseVerifier.defaultPublicKeyPEMs` in `Sources/FynnCloudAIOCore/Security/ReleaseVerifier.swift`.
3. In GitHub repo settings (`FynnCloudProject/aio`):
   - Create an environment named `release` (optionally with required reviewers) and add secret `AIO_RELEASE_PRIVATE_KEY_PEM` (the private key) and optional variable `AIO_RELEASE_KEY_ID`.
   - Under **Settings → Pages**, set **Source** to **GitHub Actions** and point your `releases.fynncloud.ch` DNS `CNAME` to `<org>.github.io`.

### Cutting a release

Edit [`releases/channels.json`](releases/channels.json) (bump `version` to today's date, e.g. `2026.12.01`, update any image tags and `releaseNotes`) and push to `main` — or trigger **Publish Signed Release Manifests** manually in GitHub Actions.

The workflow resolves every tag to its multi-arch `@sha256:` digest, signs `aio/v1/stable.json` and `aio/v1/beta.json`, and deploys them to `https://releases.fynncloud.ch/aio/v1/`.

To sign locally instead of in CI:

```bash
KEY_FILE=./release-key.pem ./scripts/build-release-manifest.sh stable _site/aio/v1/stable.json
```

## Development

```bash
swift test
```
