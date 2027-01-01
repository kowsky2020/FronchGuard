# D415 — Central multiservidor (propuesta de implementación)

Objetivo: un jugador con su cuenta FronchGuard puede seleccionar y jugar
en servidores registrados de distintas comunidades, sin configurar claves
ni confiar en una identidad compartida de servidor. El portal y el
servidor existentes siguen operativos mientras se desarrolla D415.

## Alcance inicial propuesto

- Comunidades gratuitas durante el piloto, con aprobación del operador,
  sin pagos ni suscripciones en esta etapa.
- Registro de comunidades y servidores con identificadores independientes,
  propietario y operadores delegados; cada servidor tiene identidad, clave
  y renovación propias. No entregar claves privadas de Central.
- Estado, endpoint, certificado y elegibilidad vinculados al servidor
  concreto; una baja de un servidor no revoca a los demás.
- Autorización de jugadores por servidor: preservar restricciones globales,
  distinguir sanción de revocación técnica y permitir restricciones locales.
  Un administrador comunitario no puede levantar sanciones globales ni
  administrar otra comunidad.
- Consulta de autorización desde servidores remotos mediante canal
  autenticado. No publicar el socket privado actual de Central ni confiar
  en huellas declaradas por un servidor sin comprobar su identidad.
- Catálogo con metadatos públicos mínimos; selección en launcher mediante
  descriptor de servidor firmado, con destino y vigencia verificados.
  El portal, Central y launcher no deben aceptar destinos arbitrarios ni
  compartir credenciales entre comunidades.
- Auditoría aislada, revocación, rotación y tratamiento explícito de caída
  de Central. No transformar falta de respuesta en autorización válida.
- Compatibilidad gradual con 0.9.4 y el servidor actual. No cambiar
  binarios, política de firewall, motor, base real ni servicios durante
  el diseño o las pruebas de laboratorio.

## Etapas

1. A1: inventario de esquemas SQLite, relaciones existentes, puntos
   de código con referencias de servidor fijo y límites de los servicios.
   Solo metadatos, hashes y recuentos; no filas de cuentas ni secretos.
2. A2: especificación de propiedad, registro, aprobación y separación
   de permisos; modelo aditivo probado en una base sintética.
3. A3: autorización aislada por servidor y pruebas de fuga entre
   comunidades, cambio de identidad, revocación y caducidad.
4. A4: enrolamiento de un servidor remoto, canal de consulta autenticado
   y renovación de identidad; pruebas de rechazo y de desconexión.
5. A5: catálogo de servidores y selector de jugador, descriptores firmados,
   verificación de destinos y compatibilidad de clientes.
6. A6: pruebas de dos comunidades y migración controlada, con rollback
   de configuración/código sin deshacer actividad legítima en Central.
7. D416: empaquetado instalable y documentación para comunidades,
   después de superar los criterios de autorización y administración.

## Aceptación

Dos comunidades de laboratorio con administradores independientes y al
menos un jugador de prueba común. Debe comprobarse acceso válido en ambos
servidores, rechazo sin identidad, rechazo de sesión caducada/revocada,
restricción local sin afectar a la otra comunidad, sanción global cuando
corresponda, cierre del cliente, rotación y aislamiento de datos.
Verificar el nuevo módulo con un jugador real antes de distribuirlo.
No se considera autorizado un servidor solo por aparecer en el catálogo.

Esta es una propuesta de diseño, no una implementación ni una autorización
de despliegue. Los detalles se ajustarán al esquema real de Central y se
validarán sin escribir en producción.
