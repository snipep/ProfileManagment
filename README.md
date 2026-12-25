# Go User Profile Management

[![CI](https://github.com/snipep/ProfileManagment/actions/workflows/ci.yml/badge.svg)](https://github.com/snipep/ProfileManagment/actions/workflows/ci.yml)

A web app for user accounts built with Go, HTMX and MySQL: registration, login, profile editing and avatar upload.

- Passwords are hashed with bcrypt
- Login uses signed, HTTP-only session cookies
- Avatars are limited to JPG, PNG, GIF and WebP files

## Run

Requires Go 1.26 or newer and MySQL 8.

```bash
mysql -u root -p < schema.sql      # creates the "usermanagment" database
cp .env.example .env               # then edit it
set -a; source .env; set +a
go run .
```

Open <http://localhost:4000>.

| Variable | Required | Purpose |
| --- | --- | --- |
| `DB_DSN` | Yes | MySQL connection string. Keep `parseTime=true` |
| `SESSION_SECRET` | Yes | Signs login cookies, at least 32 characters |
| `COOKIE_SECURE` | No | Set to `true` when serving over HTTPS |

## Before putting it online

This is a learning project. It still needs login rate limiting, CSRF tokens and email verification, and it should run behind HTTPS.
