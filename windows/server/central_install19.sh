#!/bin/bash
set -euo pipefail
umask 077
test "$(id -u)" = 0
lab=fg19
if [[ ${1-} == D22 ]]; then
    lab=fg22
    test -z "$(ss -Hltn 'sport = :27448')"
    systemctl is-active --quiet fg-player18.socket
    test "$(date +%s)" -lt 1799712000
fi
test ! -e /opt/${lab}
test ! -e /etc/${lab}
for user in ${lab}ca ${lab}core ${lab}web; do
    if id "$user" >/dev/null 2>&1; then exit 3; fi
done
dir=/opt/${lab}
keys=/etc/${lab}
install -d -m 0755 "$dir" "$dir/public" "$dir/public/rc3" "$dir/rc5"
for name in central_isolated19.py central_ephemeral18.py central_auto17.py central_mail18.py central_service17.py central_network.py central_gateway.py central_portal.py central_api.py central.py central_external.py central_public.py central_web.py central_factors.py central_trust.py d9.py;do
  install -m 0644 "$name" "$dir/$name"
done
(cd "$dir";sha256sum -c - <<'CHECK'
6fcaf1dabe8ee33fa1b7e14cf2ea745579427bb662d2ede5c3c920d73371666c  central_isolated19.py
aea9bf09ed5eb21735f5c031c1079acbfdc1bbd978c8de756ab5b34e9fcbfbd6  central_ephemeral18.py
c22d9493df2c5a803ec46ac641d805a065c97756780aba8289b9ac4b9fc57cb3  central_auto17.py
3270b0ec7b19a9df5d7e262a46e0447055d9ca2211aa501f4cc09dfb675e0c75  central_mail18.py
88d1095e62010491dd6a949d47489f9b7d4e18f91cb798fb638e87846613f899  central_service17.py
4d50a0d1708f73b7eddaf70e922b6e59c3c519519886813c3ee79fda9f3551cd  central_network.py
91b758af191d5f8438ba36bac30b1dda4bb53552a7b6ae0a114a3e3dd1a93278  central_gateway.py
fac68073dc99f00ab901148a9ef000f0e505ba3fdfc57f77b00de06b505d9390  central_portal.py
f19b1d24f58f2edd6f5691f521365b58274db4d9074bd3c03a1d873655c02fc5  central_api.py
5008b90a00faeb4f3d76d27d4f92ae01699b7ac92b56912b8d114ea180a93601  central.py
d51f3c71d4ad2f977bded7e7e4a71c269b39700f8374cdff878f9404256f717b  central_external.py
ed0a86f73667fff103f1298e61b71c41156437385efb61c0fe147ce1b6f7608c  central_public.py
963981311270365df6bb493a9d284c754fa3188549723bc3cbfe46b8b06d3411  central_web.py
c6421341f1fafd98c80a127f74a6027cbe4a9d897bf3219d6d4a87e252937ac3  central_factors.py
394a276b73a10a8b633a9bbb7739dc85d1bde240809ab2ef2c1a075107201ab5  central_trust.py
245a91a792e3ed2434d1b2e79fa40c0266cb5d7c2fd42301c8aa0d4bce96dfcc  d9.py
CHECK
)
if [[ $lab == fg22 ]]; then
  install -m 0644 central_cluster20.py "$dir/central_cluster20.py"
  echo "57c2a37f463f3546e5b3e7d1e2f0086bb0ab47b9730cf81f086df6b2c61fd667  $dir/central_cluster20.py" | sha256sum -c -
  install -m 0644 central_open21.py "$dir/central_open21.py"
  echo "0c601c15d2bb4290bb3de1a478df4ba7f1a5b7025400acb755815aaf8feccbd0  $dir/central_open21.py" | sha256sum -c -
fi
for release in public/rc3 rc5; do
  for file in fg-release.tsv fg-release.sig FronchGuardGuiRecoveryLab.exe FronchGuardLauncherWorker.exe; do
    install -m 0644 "$release/$file" "$dir/$release/$file"
  done
done
ln -s /usr/local/lib/fg-central/web14/lib/usr/lib/python3/dist-packages/fido2 "$dir/fido2"
cd "$dir"
python3 -IB -c 'import sys;sys.path.insert(0,".");import central_service17 as a;a.release();a.trust.release(a.ROOT/"public/rc3")'
install -d -m 0700 "$keys"
for role in client server tls;do
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -x509 -days 35 -sha256 -subj "/CN=$lab LAB $role" -keyout "$keys/$role" -out "$role-ca.crt" -addext basicConstraints=critical,CA:TRUE,pathlen:0 -addext keyUsage=critical,keyCertSign,cRLSign
done
openssl genpkey -algorithm ED25519 -out "$keys/updates"
openssl pkey -in "$keys/updates" -pubout -outform DER | tail -c32 > updates.pub
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=${lab}.invalid -keyout "$keys/https" -out https.csr
printf '%s\n' basicConstraints=critical,CA:FALSE extendedKeyUsage=serverAuth keyUsage=critical,digitalSignature subjectAltName=IP:192.0.2.10 > tls.ext
openssl x509 -req -in https.csr -CA tls-ca.crt -CAkey "$keys/tls" -days 29 -sha256 -extfile tls.ext -out https.crt
openssl verify -CAfile tls-ca.crt -verify_ip 192.0.2.10 -purpose sslserver https.crt
chmod 0644 *.crt updates.pub
for role in ca core web;do
    user=${lab}$role
    useradd --system --user-group --no-create-home --shell /usr/sbin/nologin "$user"
    f=/etc/systemd/system/$user.service
    test ! -e "$f"
    cat >"$f" <<UNIT
[Unit]
Description=FronchGuard $lab trial $role
After=network.target
[Service]
User=$user
RuntimeDirectory=$user
RuntimeDirectoryMode=0750
WorkingDirectory=/opt/${lab}
ExecStart=/usr/bin/python3 -IBu /opt/${lab}/central_isolated19.py $role
Restart=on-failure
RestartSec=3
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectHome=yes
ProtectSystem=strict
ProtectControlGroups=yes
ProtectKernelTunables=yes
CapabilityBoundingSet=
LimitCORE=0
UMask=0077
TasksMax=24
MemoryMax=512M
UNIT
    if test "$role" != web;then
        echo "StateDirectory=$user" >>"$f"
        echo StateDirectoryMode=0700 >>"$f"
        echo RestrictAddressFamilies=AF_UNIX >>"$f"
        echo PrivateNetwork=yes >>"$f"
    fi
    case "$role" in
    ca) for item in client server updates;do echo "LoadCredential=$item:$keys/$item" >> "$f";done;;
    core) echo "SupplementaryGroups=${lab}ca fgcentral" >>"$f";;
    web) echo "SupplementaryGroups=${lab}core" >>"$f"
         echo "LoadCredential=https:$keys/https" >>"$f"
         echo 'RestrictAddressFamilies=AF_INET AF_UNIX' >>"$f"
         echo IPAddressDeny=any >>"$f"
         echo IPAddressAllow=192.168.100.37/32 >>"$f";;
    esac
    chmod 644 "$f"
done
systemctl daemon-reload
for user in ${lab}ca ${lab}core ${lab}web;do
    systemctl start "$user"
    sleep 2
    for attempt in {1..15}; do
        systemctl is-active --quiet "$user" && break
        sleep 1
    done
    systemctl is-active "$user"
done
echo "${lab^^}-LAN-READY"
