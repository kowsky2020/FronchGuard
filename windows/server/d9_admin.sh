#!/bin/bash
# Operator terminal only. No signing, no access to private credentials.
set -euo pipefail
umask 077
tool="$HOME/.local/lib/fronchguard-d8/beta_enroll.py"
pki="$HOME/fronchguard-experiments/v031f2e3b/pki-lab"
root="$HOME/fg-dynamic-v031f2e3b/authority/client"
queue() { sudo -u fgd9 /usr/bin/python3 -IB /usr/local/lib/fg-d9/d9.py "$@"; }
case "$1" in
 invite)
   queue invite fg-beta.example.invalid "$2" ;;
 renew)
   queue invite fg-beta.example.invalid "$2" "$3" ;;
 pending)
   queue pending ;;
 cancel)
   queue cancel "$2" ;;
 review|approve|publish)
   id="$2"
   [[ "$id" =~ ^client-[a-f0-9]{32}$ ]]
   dir=$(mktemp -d)
   queue export "$id" >"$dir/request.csr"
   read -r subject proof < <(python3 -IB "$tool" "$pki" "$dir/request.csr")
   test "$subject" = "$id"
   case "$1" in
    review)
      echo "$subject $proof" ;;
    approve)
      test "$proof" = "$3"
      python3 -IB "$tool" "$pki" "$dir/request.csr" --registry "$root" --confirm "$3"
      echo "Firma manual pendiente para $id" ;;
    publish)
      test -f "$3"
      python3 -B "$pki/client_enroll.py" export "$root" "$id" "$dir/player.crt"
      openssl verify -partial_chain -CAfile "$root/client-ca.crt" -crl_check -CRLfile "$3" -purpose sslclient "$dir/player.crt"
      sudo install -m600 -o fgd9 -g fgd9 "$dir/player.crt" "/var/lib/fg-d9/$id.crt"
      sudo install -m600 -o fgd9 -g fgd9 "$root/client-ca.crt" /var/lib/fg-d9/issuer.crt
      queue publish "$id" "/var/lib/fg-d9/$id.crt" /var/lib/fg-d9/issuer.crt
      echo "Certificado disponible para $id" ;;
   esac ;;
 *) echo 'invite | pending | review | approve | publish | renew | cancel' >&2; exit 2 ;;
esac
