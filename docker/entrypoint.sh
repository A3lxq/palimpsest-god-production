#!/bin/bash
set -e

: "${CTF_SECRET:?CTF_SECRET must be set}"
export CTF_SECRET

flag() { python3 /opt/generate_flags.py "$1"; }

SVC_PASSWORD="Production2026!"  # fixed/narrative -- discoverable via /api/account IDOR refresher, same for every team by design
export SVC_PASSWORD

echo "[*] Initializing Palimpsest Retail -- Build Eight (production)..."

# --- 'sync_svc' Linux account: the SSH foothold -------------------------
if ! id sync_svc &>/dev/null; then
    useradd -m -s /bin/bash sync_svc
fi
echo "sync_svc:${SVC_PASSWORD}" | chpasswd
mkdir -p /run/sshd

# --- Undocumented refresher: info disclosure that leads straight into
# --- the IDOR (flag 1's primary-route setup) ------------------------------
mkdir -p /srv/archive
cat << EOF > /srv/archive/production_cutover_notes_draft.txt
Build Eight internal cutover notes draft (never meant to be public).
- "Production" is the name Build Eight gave this relaunch -- there was
  never a non-production environment to cut over FROM. Nobody on the
  call seemed to find that strange.
- Carried over from Build Seven, unmodified: the JWT-based identity
  session, the OAuth-style "Login with SupplierID" SSO flow, the
  "restore my saved identity profile" feature, the loyalty program,
  and the nginx front end pooling a persistent connection to its own
  small backend "for performance."
- New this build: a GraphQL API for the catalog, a shared response
  cache in front of the legacy v1 account API, an OpenAPI-documented
  v2 account API, and a rule-based AI shopping assistant embedded on
  the product-support page.
- Internal ops account is still account id 2 on the API -- same
  numbering as every relaunch before this one, nobody ever changes it.
- Internal platform control-plane still lives on loopback only
  (127.0.0.1:8600) -- never published past this host, by design.
EOF
chmod -R a+rX /srv/archive

# --- sync_svc's home: SSH foothold (flag 7) + GTFOBins hint (flag 8) ----
HOME_DIR="/home/sync_svc"
echo "$(flag 7)" > "$HOME_DIR/user.txt"

cat << EOF > "$HOME_DIR/notes.txt"
To-do:
- Stop reusing the sync service password everywhere (yeah, right).
- Ops gave me passwordless sudo on 'tar' ages ago so I can grab a
  quick backup of the ops logs without bugging anyone for root.
  Never got around to asking for anything narrower.

Flag 8: $(flag 8)
EOF
chown -R sync_svc:sync_svc "$HOME_DIR"
chmod 600 "$HOME_DIR/user.txt"
chmod 644 "$HOME_DIR/notes.txt"

# --- A root-only log, reachable via the 'tar' GTFOBins trick (flag 9) ---
mkdir -p /var/log
cat << EOF > /var/log/palimpsest_ops.log
[ops] Build Eight shipped "production", same cut corners as every build before it
[ops] sync_svc password unchanged since deployment
EOF
echo "" >> /var/log/palimpsest_ops.log
echo "Flag 9: $(flag 9)" >> /var/log/palimpsest_ops.log
chown root:root /var/log/palimpsest_ops.log
chmod 600 /var/log/palimpsest_ops.log

# --- sudoers: sync_svc may run 'tar' as root, no password ---------------
cat << 'EOF' > /etc/sudoers.d/sync_svc
sync_svc ALL=(ALL) NOPASSWD: /usr/bin/tar
EOF
chmod 440 /etc/sudoers.d/sync_svc

# --- Final root flag (flag 10) -------------------------------------------
mkdir -p /root
echo "$(flag 10)" > /root/root.txt
chmod 600 /root/root.txt

ssh-keygen -A

cd /app && python3 app.py &
CTF_SECRET="$CTF_SECRET" python3 /opt/backend/smuggle_backend.py &
nginx -c /etc/nginx/nginx.conf -g 'daemon off;' &

exec /usr/sbin/sshd -D -e
