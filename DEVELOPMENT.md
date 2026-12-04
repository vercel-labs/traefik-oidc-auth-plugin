# Development guide

## Unit tests

This project includes extensive unit tests, which you can run with:

```sh
go test -v -race ./...
```

### Testing with the Yaegi v2 CLI

To run the plugin test suite directly inside the [Yaegi v2](https://github.com/traefik/yaegi/tree/v2) interpreter with Traefik's plugin restrictions (`-restricted -aot`):

```sh
go install github.com/traefik/yaegi/v2/cmd/yaegi@v2.0.0
yaegi -restricted -aot -allow-stale-aot -src encoding/json/v2 ./test/yaegi
```

When `yaegi` is installed on your `PATH` (or `YAEGI_BIN` is set), `go test ./...` also executes this check automatically via `TestYaegiCLI`.

## Testing with Traefik

Testing with Traefik requires running the plugin in ["local mode"](https://github.com/traefik/plugindemo?tab=readme-ov-file#local-mode).

You can use these instructions as an example for setting up a local environment:

Requirements:

- [supervisord](https://supervisord.org/)
  - On Linux, this is available on most distributions' repositories
  - On macOS, it can be installed from Homebrew: `brew install supervisord`
  - Note: we use supervisord as a foreground process; do not start it as a system service

Set up guide:

1. Create a `scratch` folder:

   ```sh
   mkdir scratch
   ```

2. Download the latest releases of [traefik](https://github.com/traefik/traefik/releases) and [traefik/whoami](https://github.com/traefik/whoami/releases) and place the pre-compiled binaries in the `scratch` folder.
   - On macOS, you may need to run `xattr -rc` for the unsigned binaries to run.
3. Create the file `scratch/traefik.yaml` with Traefik's startup configuration (i.e. "static configuration"):

   ```yaml
   # scratch/traefik.yaml
   experimental:
     localPlugins:
       vercelAuth:
         moduleName: github.com/vercel-labs/traefik-oidc-auth-plugin
   providers:
     file:
       filename: "dynamic-conf.yaml"
   log:
     level: "DEBUG"
   accessLog: {}
   entryPoints:
     traefik:
       address: ":8081"
     http:
       address: ":80"
     https:
       address: ":443"
       http:
         tls: {}
   api:
     insecure: true
     dashboard: true
   ```

4. Create the file `scratch/dynamic-conf.yaml` with the routing configuration, populating the required configuration fields:

   ```yaml
   # scratch/dynamic-conf.yaml
   http:
     routers:
       whoami:
         rule: "host(`whoami.localhost`)"
         service: "whoami"
         entryPoints:
           - "http"
         middlewares:
           - "vercelAuth"

     services:
      whoami:
         loadBalancer:
           servers:
             - url: "http://127.0.0.1:4545"

     middlewares:
       vercelAuth:
         plugin:
           vercelAuth:
             # Set these
             issuer: "..."
             teamSlug: "..."
             projectName: ".."
             environment: "production"
   ```

5. Create the file `scratch/supervisord.conf` with the configuration for supervisord for running the binaries:

   ```conf
   [supervisord]
   directory = .
   nodaemon = true
   logfile = logs/supervisord.log
   logfile_maxbytes = 0
   identifier = supervisor

   [supervisorctl]
   serverurl = unix://supervisor.sock
   prompt = supervisor

   [unix_http_server]
   file = supervisor.sock

   [rpcinterface:supervisor]
   supervisor.rpcinterface_factory = supervisor.rpcinterface:make_main_rpcinterface

   [program:traefik]
   command = ./traefik --accesslog true --configFile config.yaml
   stdout_logfile = logs/traefik.log
   stdout_logfile_maxbytes = 0
   stderr_logfile = logs/traefik.log
   stderr_logfile_maxbytes = 0

   [program:whoami]
   command = ./whoami --port 4545
   stdout_logfile = logs/whoami.log
   stdout_logfile_maxbytes = 0
   stderr_logfile = logs/whoami.log
   stderr_logfile_maxbytes = 0
   ```

6. Create the `scratch/start.sh` script that starts the solution:

   ```sh
   #!/bin/bash
   set -e

   mkdir -p logs
   rm logs/*.log || true

   supervisord -n -c supervisord.conf
   ```

7. Finally, run these commands to complete the setup, inside the `scratch` folder:

   ```sh
   # In the scratch folder
   chmod +x start.sh
   (mkdir -p plugins-local/src/github.com/vercel-labs && cd plugins-local/src/github.com/vercel-labs && ln -s ../../../../../ traefik-oidc-auth-plugin)
   ```

You can then start Traefik and the "whoami" service with:

```sh
# In the scratch folder
./start.sh
```

Try invoking [`http://whoami.localhost`](http://whoami.localhost) to see the authorization middleware in effect.

Logs are saved in the `scratch/logs` folder.

## Automated E2E tests and CI

`test/e2e.sh` runs an automated end-to-end test suite against a local Traefik instance in `localPlugins` mode and a `traefik/whoami` backend.

To obtain a real Vercel OIDC token in GitHub Actions:

1. `test/token-app` is deployed to Vercel under `vercel-labs/traefik-oidc-auth-token-app` (`https://traefik-oidc-auth-token-app.labs.vercel.dev`). Its `GET /token` route calls `getVercelOidcToken` and returns the raw JWT.
2. Deployment Protection on `traefik-oidc-auth-token-app` is configured with GitHub Actions (`https://token.actions.githubusercontent.com`) as a Trusted Source scoped to `vercel-labs/traefik-oidc-auth-plugin` and audience `traefik-oidc-auth-token-app`.
3. In `.github/workflows/ci.yaml`, the `e2e` job mints a GitHub Actions OIDC token, passes it in the `x-vercel-trusted-oidc-idp-token` header to `GET /token` to retrieve a Vercel OIDC token, and runs `./test/e2e.sh` against the local Traefik process.

To run the E2E suite locally with a token:

```sh
VERCEL_OIDC_TOKEN="<your-vercel-oidc-token>" ./test/e2e.sh
```

