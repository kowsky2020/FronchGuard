# D413-H9D — candidato privado de actualización integrada

Base: H8C (0.9.2) y piloto de transacción MSI H9C1. No contiene binarios compilados ni claves privadas. No publica, instala ni modifica el backend actual.

## Etapa 1: compilación y pruebas

Extraer en D:\FronchGuard-Work\D413-H9D-candidate. Abrir PRUEBAS-WINDOWS.txt en Bloc de notas y copiar su bloque completo a PowerShell normal x64. Reutiliza los recursos H8C y los paquetes D8, RC8 y D413 exactos ya existentes, y genera tres MSI y tres EXE en D413-H9D-output. Conserva instalado H8C. No ejecutar todavía los MSI generados. Si una prueba falla, conservar la salida y el directorio; no sobrescribir.

## Diseño del piloto

- 0.9.3 (secuencia 12) y 0.9.4 (13) conservan cuenta, perfil, release interno y mecanismos de autenticación de H8C.
- Auxiliar estable instalado por separado en Program Files, sin servicio, tarea, inicio automático ni credenciales del jugador. Su SHA-256 exacto se compila dentro del launcher.
- Al elegir Actualizar ahora: UAC normal, cierre del launcher tras aceptación de Windows, comprobación del auxiliar y una confirmación adicional. El auxiliar exige que no se estén ejecutando juego, selector ni launcher; no termina procesos.
- El auxiliar obtiene exclusivamente la transición firmada para la imagen realmente instalada, valida clave Ed25519, origen exacto, secuencia consecutiva, vigencia y release interno; verifica MSI, registro/identidad y fichero de launcher extraído de su gabinete. No acepta rutas, URLs, comandos ni MSI arbitrarios. Las acciones personalizadas no se permiten para la actualización automática.
- La fase de instalación comprueba directorios/archivos y ACL nativas, conserva procedencia de Internet y usa Windows Installer. MSI hace su propia transacción; el auxiliar verifica el producto y los bytes instalados. En éxito el usuario reabre el launcher desde el acceso directo habitual, sin elevarlo. No hay reinicio forzado, ejecución silenciosa, downgrade, ni reintentos automáticos. Un fallo no se declara recuperado sin observación real.
- Se mantiene la descarga manual verificada. La versión anterior necesita una instalación inicial manual del auxiliar y del launcher 0.9.3. El empaquetado público de una sola instalación se decidirá después del piloto. El auxiliar no se actualiza a sí mismo.

## Pruebas que faltan antes de publicar

1. Compilar y verificar hashes, identidad y contenido de los tres MSI; análisis con Defender activo y revisión del código/registro.
2. Instalar manualmente el auxiliar y 0.9.3 (solo PC de pruebas). Comprobar login H7, autorización, preservación de perfil y salida normal.
3. Preparar transición 12 → 13 firmada por el operador, exclusiva para el hash piloto. Probar cancelación de UAC/confirmación, archivo alterado, firma inválida, vencimiento, juego abierto y fallo de red. No modificar la distribución principal.
4. Probar Actualizar ahora, comprobar que solo se instala 0.9.4, revisar MSI y hash real, reabrir con usuario normal y autorizar el juego. Probar cancelación/error de Windows Installer y verificar el estado observado. No lanzar automáticamente un rollback manual.
5. Revisión previa a publicación, respaldo, verificación externa y mecanismo de retirada de la transición. MSI y auxiliar aún carecen de firma Authenticode; no se cambia SmartScreen ni política de Windows. La firma Ed25519 interna no sustituye la confianza de editor de Windows.

Limitaciones: candidato no compilado en la máquina donde se preparó; puede requerir correcciones de compilación y de comportamiento Win32/MSI en Windows. Evaluación ACL conservadora, no prueba general de acceso efectivo. Acotado a la rama 0.9.x con un launcher principal por MSI y release interno D413; no instala actualizaciones arbitrarias ni de otras ramas. La prueba H9C1 fue un laboratorio inerte, no validación pública del mecanismo nuevo.
