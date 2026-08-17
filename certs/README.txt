Place the CA certificate here before running build.bat:

    ca.crt        required -- lets the agent verify the collector's identity
    client.crt    optional -- mutual TLS
    client.key    optional -- mutual TLS

Generate them on the admin VM:

    cd server && ./gen_certs.sh <collector-ip-or-hostname>

The name you pass must match "server_host" in config\agent.json or hostname
verification fails.

NEVER place ca.key here. It stays on the admin VM, offline. Anything in this
folder gets baked into the .exe and shipped to every endpoint.

If ca.crt is absent the build still succeeds, but the agent will not verify
the collector -- acceptable for a closed lab, not for anything else.
