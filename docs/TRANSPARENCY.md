# Transparency / Transparencia

This is a personal, AI-assisted development project. The maintainer
decided to publish the project-owned source to support inspection and
community collaboration. Publication is not an independent security audit.

## AI-assisted development

ChatGPT/Codex has provided substantial assistance with source code,
architecture proposals, debugging, compilation and test scripts, and
documentation. The maintainer directed the project and executed the
operator-reported tests. Neither the volume of code produced, the use of
AI, nor a passing local test proves correct security behavior. Human,
independent review of the implementation is welcome.

## Evidence and boundaries

- Operator-reported release testing: 0.9.4 launcher installation,
  remembered account, update workflow and connection to the existing
  game server. The source tree contains historical and recovered variants;
  matching the distributed binary from a clean environment has not been
  established.
- D414-A14: 673 recovered source/resource files in the reviewed snapshot.
  The disclosure screen was heuristic and is not a guarantee that all
  sensitive indicators were detected.
- D414-A16/A17: new native integration candidate and eight source/test
  files; Linux i386 native link, actual DSO ABI and synthetic hooks tested.
- D414-A19C: actual ReHLDS map activation, three completed-frame health
  markers, enforcement status and normal shutdown in an isolated test.
  No real player authorization with A16; no replacement of production.
- The project has not undergone a completed independent security audit.
  No claim is made of universal cheat detection, resistance to every
  bypass, or a production-ready multiservidor installation package.

## Distribution and source relationship

The last validated Windows distribution used project Ed25519 manifests
and did not have Authenticode code signing. A valid project signature
verifies an artifact against the project's signing key; it is not an
independent safety certification. Source snapshots and distributed
binaries must not be assumed identical. Reproducible builds and
independent verification remain goals.

## Licenses and excluded inputs

The operator chose GPL v3 for the project's own code. Third-party SDK
files and historical template-derived files with redistribution questions
were kept outside this source snapshot (275 + 8 historical files). The
new integration is included without publishing the withheld SDK.
Eleven artwork resources were approved by the project operator; this is
not an independent rights audit. Preserve existing third-party notices.

The public-source preview is not a claim that all corresponding source
and third-party build inputs for 0.9.4 have been reconstructed or that
every external redistribution issue has been resolved.

## Español

FronchGuard se desarrolló con asistencia sustancial de IA, incluyendo
ChatGPT/Codex. El responsable dirigió el desarrollo y realizó las pruebas
reportadas en sus propios equipos. No se afirma que todo el código se
escribió manualmente, que fue auditado de forma independiente, ni que
detecte todas las trampas. Se invita a la comunidad a revisar el código.

La publicación permite examinar las fuentes recuperadas y el trabajo
en curso. No demuestra una compilación reproducible de los binarios
distribuidos ni la autorización de jugadores reales con el módulo A16.
Se mantienen fuera las dependencias externas y archivos históricos
cuya redistribución no está resuelta. Se conserva GPL v3 para el código
propio y las condiciones correspondientes de terceros.
