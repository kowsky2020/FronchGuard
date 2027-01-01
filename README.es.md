# FronchGuard

Proyecto independiente de anticheat para Counter-Strike 1.6, dirigido y
mantenido por Facundo Fronchkowsky
([kowsky2020](https://github.com/kowsky2020)).

[English](README.md) · [Sitio oficial](https://play.fronchguard.net.ar/) ·
[Transparencia](docs/TRANSPARENCY.md) · [Compilación](docs/BUILD.md) ·
[Estado y pruebas](docs/RELEASE-STATUS.md)

FronchGuard nació como proyecto personal para jugar y colaborar con
comunidades de CS 1.6. Combina un cliente Windows, autenticación,
comprobaciones de integridad y autorización del lado del servidor. El
cliente de jugadores es gratuito. No está afiliado a Valve ni distribuye
el juego.

## Desarrollo asistido por IA

Desde el desarrollo del proyecto utilicé herramientas de inteligencia
artificial, incluyendo ChatGPT/Codex, para generar y modificar código,
analizar arquitectura, preparar pruebas, diagnosticar errores y redactar
documentación. Yo dirigí las decisiones del proyecto y ejecuté las pruebas
que se describen en mis entornos Windows y Ubuntu.

No pretendo afirmar que todo el código fue escrito a mano ni que la IA
sustituye la revisión de seguridad. No existe una auditoría independiente
completada que pueda certificar el proyecto. Publico las fuentes para
facilitar la revisión, recibir correcciones y permitir la colaboración.

## Estado real

- La versión 0.9.4 fue probada y distribuida a través del portal del
  proyecto, con inicio de sesión recordado y comprobación de actualizaciones
  firmadas.
- El candidato nativo A16 superó compilación Linux i386, pruebas ABI,
  pruebas sintéticas de hooks y la prueba de arranque, frames y cierre
  con ReHLDS real en un entorno aislado (A19C).
- A16 todavía no sustituyó al módulo de producción. Falta probar la
  autorización de jugadores reales con él.
- Todavía no se demostró una compilación reproducible desde las fuentes
  que genere los mismos binarios del instalador 0.9.4. El último
  instalador validado no tenía firma Authenticode; las firmas Ed25519
  de distribución cumplen una función distinta.
- Central multiservidor y el instalador para comunidades son etapas
  siguientes, todavía en desarrollo.

Este repositorio es una **publicación de fuentes en desarrollo**, no una
certificación de seguridad, ni una entrega reproducible completa de la
versión distribuida, ni una promesa de detectar todas las trampas.

## Licencias y colaboración

El código propio se ofrece bajo GPL v3 ([LICENSE](LICENSE)).
Los recursos y dependencias de terceros conservan sus respectivas
condiciones. Los SDK externos y archivos históricos con redistribución
sin confirmar permanecen fuera de este árbol.

Se agradecen las revisiones y propuestas concretas. Para cuestiones de
seguridad, consultá [SECURITY.md](SECURITY.md). No compartas claves,
credenciales, datos de jugadores o detalles operativos sensibles.
