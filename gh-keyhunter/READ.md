# gh-keyhunter

Exposed-credential scanner. Go 1.22 stdlib only, single binary, serves its own UI.

## Run on Android (Termux)

```bash
pkg install golang git
git clone https://github.com/<you>/your-repo.git
cd your-repo/gh-keyhunter
GITHUB_TOKEN=ghp_… go run .
# open http://localhost:8080
```

`GITHUB_TOKEN` optional. Without it GitHub search is 10 req/min — a smoke test, not a sweep.

## Build artifact via GitHub Actions

Push to `main`. Actions → build → download `gh-keyhunter-linux-amd64`. Unzip to Termux, `chmod +x gh-keyhunter`, run with `GITHUB_TOKEN=… ./gh-keyhunter`.

## Detectors

aws_access_key_id · github_pat · google_api_key · slack_token · stripe_live · openai_key · private_key_pem

## Rotate what you find

Any real key in a hit is compromised the moment it is public. Rotate at the issuer first, then clean the repo.
