#!/bin/bash
set -euo pipefail
umask 077
test -t 0
sha256sum -c - <<'PINS'
587a159bf9de2bdca7740eea3e5a08d9784c1206a7b025e856ccca376eacf2a6  central_probe26.py
486ea63001b84a39b8d33c75dd19364157193eff17821945f779cdd59370b8b1  central_install26.sh
PINS
sudo -v
echo 'En Central entra como jugador D24. Si ya estabas dentro, sali y volve a ingresar.'
echo 'No escribas el codigo ni la clave de Central en esta terminal.'
for n in 1 2 3; do
    read -r -p 'Cuando veas el perfil, deja la web abierta y pulsa Enter aqui. ' _
    sudo -v
    sudo -n -u fgcentral python3 -IB - < central_probe26.py | tee probe26.log
    if grep -qx eligible probe26.log || { grep -qx 'renewal 1' probe26.log && grep -qx 'recent 1' probe26.log; }; then
        sudo bash central_install26.sh
        exit 0
    fi
    if ! grep -qx 'recent 0' probe26.log; then
        echo 'D26: informar solo los conteos. No repetir el alta.'
        exit 1
    fi
    echo 'Falta una sesion reciente del jugador. Volve a ingresar en la web.'
done
exit 1
