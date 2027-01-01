# D414-A19 — Validación del módulo nativo con ReHLDS

Fecha del informe del operador: 1 de enero de 2027.

Resultado: prueba de motor real en laboratorio aislado completada.
No se instaló ni sustituyó el módulo de producción.

## Evidencia reportada por el operador

- A16: compilación y enlace Linux i386 completados.
- A17: pruebas de ABI y hooks, con rechazo esperado de inicio incompleto.
- A19C: se resolvieron los insumos faltantes del entorno de juego y la
  biblioteca Steam SDK32 local, sin modificar el motor ni los binarios.
- Arranque de Auth nativo y activación real del mapa confirmados.
- Tres marcadores de frames completados observados.
- Estado de enforcement nativo y cierre normal de Auth confirmados.
- Servicio temporal aislado: salida 0, 7.656 s, pico 131.4 MiB.
- Módulo de producción y estados de los servicios intactos.

Candidato A16 SHA-256:

    3a452e5c8dbd1490458c1e7085d89b4c93d79659b8a097ebad472753e6be1b9f

Estas son comprobaciones reportadas en la máquina de desarrollo, no una
auditoría externa ni una reproducción independiente del binario.

## Límites y criterios pendientes

- No hubo autorización real de un jugador con el nuevo módulo.
- La prueba no acredita eficacia de detección en una partida real.
- Sigue pendiente un build reproducible a partir del árbol sanitizado y
  de dependencias obtenidas legítimamente por el desarrollador.
- Los SDK y archivos históricos de terceros retenidos permanecen fuera
  del repositorio. GPL v3 se aplica al código propio; se preservan los
  términos de terceros.
- No se cambia la distribución 0.9.4, el motor congelado, la PKI ni el
  módulo instalado.

La revisión D414 de este snapshot se cierra para permitir el diseño D415.
El ingreso positivo, rechazo, revocación y cierre de una sesión real
deben comprobarse en un servidor de ensayo antes de distribuir A16.
La publicación del repositorio y la entrega de binarios son decisiones
separadas; este informe no autoriza ninguna de ellas.
