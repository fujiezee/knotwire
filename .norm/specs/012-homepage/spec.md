# 012: Project homepage

## Goal

The public domain opens with a homepage that shows what Knotwire does and how to start. Its structure
learns from tailscale.com; text, drawings and look are our own.

## In scope

- `website/`: static homepage in English and Chinese, light and dark, desktop and mobile.
- Content: headline, three uses to switch between, how connections are made, the admin page, features
  with their commands, installation, project status.
- `knotwire-server web --site <folder>` and `serve --web <domain> --site <folder>` serve such a folder
  at `/` and the admin page at `/admin/`. Without `--site`, the admin page stays at `/`.

## Out of scope

Blog, prices, sign-up, analytics, customer logos or quotes (there are none).

## Assumptions

- Self-hosted servers must not show our homepage, so it is not part of the program.
- Only features that work today are shown. The page says that the project is early and unreviewed.

## Acceptance

1. Both languages read well at 390 and 1440 pixels, with no sideways scrolling.
2. Commands on the page match the README.
3. The page loads nothing from other hosts and works under the existing content security policy.
4. Signing in at `/admin/` works; without `--site` nothing changes.
