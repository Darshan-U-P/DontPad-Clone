# Vercel deployment preparation

This repository is a FastAPI + Jinja2 application. Vercel's Python runtime can serve the ASGI app exported as `app` from `app/main.py`; the templates and `app/static/` assets are required at runtime and must remain in the function bundle.

## Current deployment status

**Infrastructure configuration is prepared, but this application is not yet safe to deploy as a production vault on Vercel.**

The current storage implementation is `LocalEncryptedStorage`, which writes encrypted files under `vault_storage/`. Vercel Function filesystems are ephemeral, so files written there are not durable across invocations or deployments. The existing `S3ReadyStoragePlaceholder` is not an implementation and setting `STORAGE_BACKEND=blob` currently raises `NotImplementedError`.

Vercel Blob is selected as the intended object store, but it has not yet been integrated into the application's `StorageBackend`. Do not deploy with `STORAGE_BACKEND=local` and assume files will persist.

There is also an upload-size design issue: Vercel Function server uploads have a 4.5 MB request-body limit. The app currently accepts files up to 200 MB. Supporting larger uploads with Blob requires a direct-to-Blob client upload flow and a secure design that preserves the application's AES-256-GCM encryption-at-rest guarantee. The current upload route sends file bytes through FastAPI and encrypts them server-side, so simply adding the Blob SDK is not sufficient.

## Vercel project settings

After the Blob adapter and upload flow have been implemented and tested:

1. Import `Darshan-U-P/DontPad-Clone` in the Vercel dashboard.
2. Select the `master` branch (or the branch containing the completed storage integration).
3. Set the Root Directory to `./`.
4. Leave Framework Preset as Other / auto-detected Python. Do not set a Node.js build command or output directory.
5. Create a **Private** Vercel Blob store from the project's Storage tab and connect it to this Vercel project.
6. Add the environment variables below in Production, Preview, and Development as appropriate.
7. Deploy only after the storage integration has been merged and tested.

## Required environment variables

| Variable | Value |
| --- | --- |
| `MONGODB_URI` | MongoDB Atlas connection string |
| `MONGODB_DB_NAME` | `secret_vault` |
| `VAULT_SECRET_KEY` | A cryptographically random 64-character secret; keep it stable and backed up |
| `COOKIE_SECURE` | `true` |
| `SESSION_TIMEOUT_MINUTES` | `30` |
| `MAX_FILE_SIZE_MB` | Set to the tested limit supported by the final upload implementation |
| `MAX_LOGIN_ATTEMPTS` | `5` |
| `LOCKOUT_SECONDS` | `120` |
| `BLOB_READ_WRITE_TOKEN` | Automatically added when the Blob store is connected; the application does not consume it yet |

Do not commit secrets or put them in `.env.example`. Restrict the MongoDB Atlas network access to the provider-supported connection policy, use a dedicated database user, and never expose the Blob token to browser code.

## Custom domain

1. Open Vercel Project → Settings → Domains.
2. Add the domain or subdomain you own.
3. Copy the exact DNS records Vercel displays into your DNS provider. Do not guess the A/CNAME target; it can vary by project and domain configuration.
4. Wait for Vercel to verify the domain and issue TLS.
5. Keep `COOKIE_SECURE=true` for HTTPS production traffic.

## Pre-production validation checklist

- [ ] Blob adapter implements every `StorageBackend` method, including authenticated reads, byte-range reads, deletion, and existence checks.
- [ ] Encryption at rest remains AES-256-GCM; no plaintext object is made public.
- [ ] Direct uploads cannot bypass authentication, ownership checks, quota checks, filename validation, or maximum-size validation.
- [ ] Upload completion is verified before inserting the MongoDB metadata record; failed uploads clean up orphaned objects.
- [ ] Download and HTTP Range behavior works for large encrypted files.
- [ ] Backup, restore, trash, permanent delete, and preview paths work with Blob.
- [ ] MongoDB and Blob credentials are configured only as server-side environment variables.
- [ ] Recovery and session flows are tested on the deployed HTTPS domain.

## Local checks

Install dependencies and run the existing test suite:

```bash
python -m pip install -r requirements.txt
pytest tests/test_vault.py -v
```

The Vercel configuration in this branch prepares Python 3.13, the FastAPI function entry point, function duration, and exclusion of local development data. It does not claim to complete the Blob storage migration.
