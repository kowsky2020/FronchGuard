#!/bin/bash
set -euo pipefail
umask 077
test "$(id -u)" = 0
web=/usr/local/lib/fg-central/web14
cd "$web"
sha256sum -c - <<'HASH'
5f1ebd6b456b4eb8ffc1290ba87cecbfafb66f2864a9cc7f60d3ae5d00b7edbc  central.js
5b35723f7052df6f24913b7cb459d6b66e93d9a87b3f45cbf78651f255c12110  central_public.html
f7265bf64086936e215bd2bf8aec32e6bc094fe206f5db3f26f9e7f03b04bc59  FronchGuard-D15-Beta.zip
HASH
b=$(mktemp -d /var/lib/fg20-site.XXXXXXXX)
cp -p central.js central_public.html "$b/"
sed -n "/^  }else if(web && s.role==='player' && (s.offers.length || s.permits.length)){/,/^  }$/p" "$1/central.js" | sed '1s/}else if/if/' > "$b/button"
sed "/^  const s=session,grid=/r $b/button" central.js > "$b/js"
cp "$1/central_public.html" "$b/html"
chmod 644 "$b/html" "$b/js"
(cd "$b"; sha256sum -c - <<'HASH'
978d29ef125f309d307dcf183e5829eb4c356f1be44e67aea6cfca690e69182c  js
350cda080caf69d8259e2afef7eb086520ca9cbed4588cd7fb8582acad90b0d3  html
HASH
)
trap 'cp -p "$b/central.js" "$b/central_public.html" "$web/"' ERR
mv "$b/js" central.js
mv "$b/html" central_public.html
for path in panel.js ''; do
    curl -fsS --max-time 10 -H 'Host: fg-beta.example.invalid:8443' "http://127.0.0.1:27445/central/$path" > "$b/result"
    if test -n "$path"; then cmp "$b/result" central.js; else cmp "$b/result" central_public.html; fi
done
trap - ERR
echo D20-SITE-OK "$b"
