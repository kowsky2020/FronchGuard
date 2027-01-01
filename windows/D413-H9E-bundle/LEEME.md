# D413-H9E — Instalador inicial unificado

Candidato de WiX Burn estándar, con ambos MSI existentes incrustados (sin recompilarlos):
- Updater 0.1.0: 40ef6ac113cb89e0d1b847e464b653fdf91e5f14f821856b6a0134fcc3496203
- Launcher 0.9.4: 736b524c4e75ea697454d1b451f985ff1202252b46088af1d7694014fd2e93bf

Extraer en D:\FronchGuard-Work\D413-H9E-bundle. Copiar el bloque de COMPILAR-WINDOWS.txt en PowerShell x64 normal. Si falta la extensión oficial de WiX 7.0.1, se obtiene en el caché local del proyecto a través de WiX/NuGet. No se instala el programa ni se altera producción.

El resultado será output\FronchGuard-Setup-0.9.4.exe. La comprobación extrae el contenedor sin ejecutar el instalador y exige los dos MSI exactos. No hay acciones personalizadas, programas arbitrarios, descarga remota de MSI, credenciales, inicio del launcher ni elevación personalizada en el código del bundle. Se usa el asistente de WiX y las transacciones normales de Windows Installer. No se modifica el comportamiento del actualizador.

## Antes de publicación

- Revisar el hash, los MSI extraídos y el análisis local con Defender activo. El bundle no tiene Authenticode: no desactivar protecciones si Windows lo bloquea.
- Probar instalación nueva y sobre instalación MSI anterior, cancelación, sesión conservada y autorización.
- Ambos MSI siguen registrados individualmente y visibles en Aplicaciones instaladas. El bundle es el asistente inicial, no el gestor de todas las futuras versiones; al actualizar por MSI fuera del bundle, comprobar que cada producto puede mantenerse y desinstalarse desde Windows. No asumir que desinstalar el bundle antiguo elimina un launcher actualizado. Mantener visibles los MSI y no ocultar registros ni agregar acciones personalizadas.
- Probar desinstalación en una máquina de prueba antes de publicar. No desinstalar ni degradar la instalación de uso diario para realizar esta prueba sin respaldo.
- Conservar los MSI técnicos firmados con Ed25519 y el canal updates412 existente. El bundle inicial tendrá su propio hash y manifiesto de distribución; actualizar el enlace web solo después de verificarlo. No enviar el EXE bundle como si fuera un MSI al actualizador.

El código WXS se ha revisado contra el esquema documentado de WiX, pero no se ha compilado en Windows en el entorno de preparación. No se afirma que la instalación nueva o la desinstalación estén probadas todavía.
