# podcastfeed

A self-contained podcast feed reader and player: one Flask file and a SQLite database.

```bash
docker build -t podcast-player .
docker run -d -p 8090:8090 -v podcast-data:/data podcast-player
```

Run like that, the app has no sign-in and needs no settings.

## Sign-in

With `OIDC_ISSUER` set, every page and API call needs a session from an OpenID Connect provider. The deployed copy at `https://podcast.bushwickgeospatial.com` signs in through Authentik.

| Setting | Value |
|---|---|
| `OIDC_ISSUER` | The provider's issuer URL: `https://auth.bushwickgeospatial.com/application/o/podcastfeed/` |
| `OIDC_CLIENT_ID` | The client ID registered with the provider: `podcastfeed` |
| `OIDC_CLIENT_SECRET` | The client secret, from Authentik → Applications → Providers → podcastfeed |
| `SECRET_KEY` | A long random string that signs the session cookie (`openssl rand -hex 32`) |
| `PUBLIC_URL` | The URL people open, with no trailing slash: `https://podcast.bushwickgeospatial.com` |

- **Sessions last 30 days.** `/logout` ends the app's session and the provider's, then returns to the app, which shows the provider's sign-in form with the player as the destination. `<PUBLIC_URL>/` must be registered at the provider as a logout redirect URI.
- **Everyone who signs in sees the same feeds and progress.** The signed-in user's name and groups are in the session, but nothing is stored per user yet.
- **The Authentik side** (provider and application) is defined in `blueprints/podcastfeed.yaml` in the `bushwick-dns` repo.

## Settings come from Infisical

The deployed app holds none of the settings above. When it starts, it signs in to Infisical as a machine identity and copies every secret in its project into its environment. A variable that is already set wins, so any setting can still be given directly.

The only values on the server are the identity itself, in `/home/deploy/podcastfeed.env` (mode 0600):

```
INFISICAL_CLIENT_ID=...
INFISICAL_CLIENT_SECRET=...
INFISICAL_PROJECT_ID=...
```

`INFISICAL_ENV` (default `prod`) and `INFISICAL_URL` (default `https://infisical.bushwickgeospatial.com`) are optional.

- **To change a setting,** edit it in Infisical and restart the container: `docker restart podcastfeed`.
- **If Infisical is down,** a running container keeps working, but a restarted one will not start until Infisical answers.

## Checks

```bash
docker run --rm -v "$PWD":/src -w /src podcast-player python test_auth.py
```

## Deploy

A push to `master` deploys to the server over SSH (`.github/workflows/deploy.yml`), using the repository secrets `VPS_HOST`, `VPS_SSH_KEY` and `VPS_KNOWN_HOSTS`. GitHub holds none of the app's settings. The deploy stops, leaving the old container running, if `podcastfeed.env` is missing or the new container cannot read its settings from Infisical or reach Authentik.
