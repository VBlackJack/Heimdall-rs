# Copyright 2026 Julien Bombled
# Licensed under the Apache License, Version 2.0. See LICENSE.

ui-window-title = Heimdall-rs
ui-window-title-detached = { $tab } - Separada
# A test build's title, its test data folder after it.
ui-window-title-test-data = { $title } [datos de prueba: { $folder }]
# An alternate instance's title, its data folder (--data-dir) after it.
ui-window-title-data = { $title } [datos: { $folder }]
# Why a --data-dir folder did not start the application, in a message box and on the console.
ui-data-dir-error-title = Heimdall no puede iniciarse
ui-data-dir-error-no-value = { $option } necesita a continuación la ruta completa de una carpeta.
ui-data-dir-error-not-text = La carpeta tras { $option } no es un texto válido: { $folder }
ui-data-dir-error-unknown = Opción desconocida { $given }: la carpeta de datos se indica con { $option } <ruta completa>.
ui-data-dir-error-not-absolute = La carpeta de datos debe ser una ruta completa: { $folder }
ui-data-dir-error-overlaps = La carpeta de datos { $folder } se solapa con una de sus propias carpetas: { $real }. Elija una carpeta distinta.
ui-data-dir-error-unusable = No se puede usar la carpeta de datos: { $detail }
ui-data-dir-error-already-set = Ya hay una carpeta de datos en uso.
ui-data-dir-error-test-build = Una compilación de prueba toma sus carpetas de su carpeta de datos de prueba, no de { $option }.

ui-sidebar-title = Sesiones
ui-sidebar-tools-tab = Herramientas
ui-desktop-send-keys = Enviar teclas
ui-desktop-send-keys-tooltip = Enviar teclas al remoto
ui-vnc-clipboard = Portapapeles
ui-vnc-clipboard-tooltip = Sincronizar el portapapeles
ui-desktop-match-window = Igualar a la ventana
ui-desktop-fit-window = Ajustar a la ventana
ui-desktop-fullscreen-tooltip = Alternar pantalla completa (F11)
ui-desktop-keys-ctrl-alt-del = Ctrl+Alt+Supr
ui-desktop-keys-windows = Tecla Windows
ui-desktop-keys-alt-tab = Alt+Tab
ui-desktop-keys-ctrl-esc = Ctrl+Esc (menú Inicio)
ui-desktop-keys-escape = Esc
ui-desktop-keys-print-screen = Impr Pant
ui-desktop-keys-win-l = Win+L (bloquear estación de trabajo)
ui-desktop-keys-win-d = Win+D (mostrar escritorio)
ui-desktop-keys-win-e = Win+E (explorador de archivos)
ui-tree-search-placeholder = Buscar
ui-tree-search-tooltip = Buscar sesiones (Ctrl+F)
ui-tree-search-clear = Borrar búsqueda
ui-tree-search-clear-button = x
ui-tree-search-no-results = Ninguna sesión coincide con la búsqueda.
ui-tree-filter-tooltip = Filtros
ui-tree-filter-protocols = Protocolos
ui-tree-filter-connected = Conectadas
ui-tree-filter-gateway = Vía pasarela
ui-tree-filter-gateway-badge = Mostrar insignia de pasarela
ui-tree-filter-no-results = Ninguna sesión coincide con tu búsqueda y filtros.
ui-tree-filter-reset = Restablecer todos los filtros
ui-sidebar-lock-tooltip = Bloquear espacio de trabajo (Ctrl+L)
ui-settings-search-placeholder = Buscar en ajustes...
ui-settings-search-tooltip = Buscar en la configuración (Ctrl+F)
ui-settings-search-clear = Borrar filtro de búsqueda
ui-settings-search-results = Resultados: { $count }
ui-settings-search-no-results = No hay ajustes coincidentes
ui-settings-find-modified = Buscar ajustes modificados
ui-settings-find-modified-hint = Muestra los ajustes que difieren de su valor predeterminado.
ui-settings-modified-badge = Modificado
ui-settings-modified-from-default = Modificado, valor predeterminado: { $value }
ui-settings-reset-to-default = Restablecer
ui-settings-reset-to-default-tooltip = Restablecer el valor predeterminado: { $value }
ui-settings-tab-general = General
ui-settings-tab-terminal = Terminal
ui-settings-tab-ssh = SSH
ui-settings-tab-rdp = RDP
ui-settings-tab-security = Seguridad
ui-settings-section-appearance = Apariencia
ui-settings-section-behavior = Comportamiento
ui-settings-section-updates = Actualizaciones
ui-settings-section-import = Archivo e importación
ui-settings-section-shared-sources = Orígenes compartidos
ui-settings-section-tools = Herramientas e integraciones
ui-settings-section-onboarding = Recorrido de bienvenida
ui-settings-section-terminal = Terminal
ui-settings-section-ssh-connection = Conexión
ui-settings-section-ssh-session = Sesión
ui-settings-section-sftp-x11 = SFTP y X11
ui-settings-section-ssh-host-keys = Claves de host
ui-settings-section-rdp-display = Pantalla y audio
ui-settings-section-rdp-behavior = Comportamiento
ui-settings-section-rdp-certificates = Certificados
ui-settings-section-gateways = Pasarelas
ui-settings-section-overview = Resumen
ui-settings-section-vault = Contraseña maestra y PIN
ui-settings-section-provider = Proveedor de credenciales
ui-settings-section-connection-checks = Comprobaciones al conectar
ui-settings-applies-new-connections = Se aplica a las conexiones abiertas después del cambio
ui-settings-applies-new-sessions = Se aplica a las sesiones abiertas después del cambio
ui-settings-applies-as-changed = Los ajustes se aplican en cuanto los cambia
ui-settings-posture-title = Resumen de seguridad
ui-settings-posture-description = Las opciones de este panel que afectan a la seguridad, tal como están ahora. Una línea que requiere atención explica por qué y lleva al ajuste.
ui-settings-posture-summary-none = Ningún ajuste de riesgo
ui-settings-posture-summary = { $count ->
    [one] { $count } elemento requiere atención
   *[other] { $count } elementos requieren atención
}
ui-settings-posture-line = { $label }: { $state }
ui-settings-posture-go-to = Ir al ajuste
ui-settings-posture-state-enabled = Activada
ui-settings-posture-state-disabled = Desactivada
ui-settings-posture-state-after-minutes = { $minutes ->
    [one] Tras { $minutes } minuto de inactividad
   *[other] Tras { $minutes } minutos de inactividad
}
ui-settings-posture-state-never = Nunca
ui-settings-posture-state-requires-vault = Necesita la contraseña maestra
ui-settings-posture-state-required = Obligatorio
ui-settings-posture-state-not-required = No obligatorio
ui-settings-posture-label-rdp-nla = Autenticación a nivel de red (NLA) en RDP
ui-settings-posture-label-rdp-strict-server-auth = Autenticación estricta del servidor RDP
ui-settings-posture-label-transcripts = Transcripciones de sesión
ui-settings-posture-label-ps-policy = Política de ejecución de PowerShell
ui-settings-posture-label-vault = Contraseña maestra
ui-settings-posture-label-auto-lock = Bloqueo automático por inactividad
ui-settings-posture-label-disconnect-on-lock = Desconexión de sesiones al bloquear
ui-settings-posture-label-credential-guard = Credential Guard
ui-settings-posture-label-windows-hello = Windows Hello antes de conectar
ui-settings-posture-label-update-checks = Búsqueda automática de actualizaciones
ui-settings-posture-label-known-hosts-sync = Importación de known_hosts al iniciar
ui-settings-posture-warning-rdp-nla = Sin NLA, inicias sesión en un servidor que no ha demostrado su identidad.
ui-settings-posture-warning-transcripts = Cada sesión de terminal se escribe en un archivo, incluidas contraseñas o tokens que el terminal repita.
ui-settings-posture-warning-ps-policy = Esta política desactiva la comprobación de firma de scripts en las sesiones de PowerShell que abre Heimdall.
ui-settings-posture-warning-auto-lock = La contraseña maestra queda desbloqueada mientras Heimdall esté abierto.
ui-settings-posture-warning-update-checks = Una versión de seguridad pasa desapercibida hasta que compruebes a mano.
ui-settings-posture-warning-known-hosts-sync = En cada inicio, las claves de host de known_hosts, un archivo que otros programas también escriben, se aprueban sin preguntar.
ui-settings-pin-title = PIN de la aplicación
ui-settings-pin-enabled = Actualmente hay un PIN establecido.
ui-settings-pin-disabled = No hay ningún PIN establecido.
ui-settings-pin-configure = Configurar PIN...
ui-pin-enter-title = Introduce el PIN
ui-pin-setup-title = Configurar PIN
ui-pin-field-pin = PIN
ui-pin-field-current = PIN actual
ui-pin-field-new = PIN nuevo
ui-pin-field-confirm = Confirmar PIN
ui-pin-unlock-button = Desbloquear
ui-pin-save-button = Guardar
ui-pin-remove-button = Quitar PIN
ui-pin-problem-wrong = PIN incorrecto. { $remaining ->
    [one] Queda { $remaining } intento.
   *[other] Quedan { $remaining } intentos.
}
ui-pin-problem-locked-out = Demasiados intentos incorrectos. Inténtalo de nuevo en { $minutes ->
    [one] { $minutes } minuto.
   *[other] { $minutes } minutos.
}
ui-pin-problem-wrong-current = El PIN actual es incorrecto.
ui-pin-problem-too-short = El PIN debe tener al menos { $min } dígitos.
ui-pin-problem-too-long = El PIN debe tener como máximo { $max } dígitos.
ui-pin-problem-not-digits = El PIN solo puede contener dígitos.
ui-pin-problem-mismatch = Los PIN no coinciden.
ui-pin-problem-system = No se pudo guardar el PIN: { $detail }
ui-settings-vault-title = Contraseña maestra
ui-settings-provider-title = Proveedor de credenciales externo
ui-settings-connection-checks = Comprobaciones al conectar
ui-settings-require-credential-guard = Requerir Credential Guard
ui-settings-require-credential-guard-hint = Cuando está activado, cualquier sesión RDP, en el cliente integrado o en Conexión a Escritorio remoto, solo se inicia mientras Credential Guard está activo en este equipo. Si no lo está, o no se puede leer su estado, la sesión se bloquea.
ui-settings-credential-guard-enabled = Credential Guard: activado
ui-settings-credential-guard-disabled = Credential Guard: no disponible
ui-settings-credential-guard-disabled-reason = Credential Guard: no disponible ({ $reason })
ui-settings-credential-guard-reason-not-windows = este sistema no es Windows
ui-settings-credential-guard-reason-no-system-folder = se desconoce la carpeta del sistema de Windows
ui-settings-credential-guard-reason-not-started = PowerShell no pudo iniciarse: { $detail }
ui-settings-credential-guard-reason-timed-out = sin respuesta en { $seconds } segundos
ui-settings-credential-guard-reason-exited = PowerShell terminó con el código { $code }
ui-settings-credential-guard-reason-stopped = PowerShell terminó sin código de salida
ui-settings-credential-guard-reason-no-instance = Device Guard no indica ningún estado
ui-settings-credential-guard-reason-unread = no se pudo leer la respuesta: { $detail }
ui-settings-credential-guard-reason-no-value = no se indica ningún servicio de seguridad
ui-settings-credential-guard-reason-invalid-value = no se pueden leer los servicios de seguridad indicados
ui-settings-require-windows-hello = Requerir Windows Hello antes de conectar
ui-settings-require-windows-hello-hint = Cuando está activado, se requiere una verificación correcta de Windows Hello (biométrica o PIN) antes de usar las credenciales almacenadas. Si Windows Hello no está disponible o configurado, se bloquean las conexiones.
ui-settings-require-windows-hello-windows-only = Windows Hello solo está disponible en Windows: aquí se bloquean las conexiones mientras esté activado.
ui-settings-windows-hello-grace = Volver a verificar después de
ui-settings-windows-hello-grace-refused = El periodo de gracia de Windows Hello debe estar entre { $min } y { $max } minutos.
ui-profile-field-vault-entry = Nombre de la entrada en el almacén
ui-profile-vault-entry-placeholder = Déjalo vacío para usar el nombre para mostrar
ui-profile-vault-entry-help = Nombre opcional de la entrada de este servidor en el gestor de contraseñas externo. Se usa para la búsqueda {"{"}Title{"}"} del proveedor de credenciales; si está vacío, se usa el nombre para mostrar.
ui-status-provider-no-password = El proveedor de credenciales externo no devolvió ninguna contraseña para "{ $name }". Comprueba la configuración del comando en Ajustes > Seguridad.
ui-status-provider-failed = Falló el proveedor de credenciales externo: { $detail }
ui-status-provider-timed-out = El proveedor de credenciales externo ({ $program }) no respondió en { $milliseconds } ms. Aumenta el tiempo de espera en Ajustes > Seguridad si tu almacén pide confirmar cada solicitud.
ui-status-provider-option-like-value = No se ejecutó el proveedor de credenciales externo: el valor de { $placeholder } para "{ $name }" empieza por un guion y la herramienta lo leería como una opción. Cambia el nombre de la entrada del almacén o la ruta.
ui-status-provider-unquotable-value = No se ejecutó el proveedor de credenciales externo: el valor de { $placeholder } para "{ $name }" contiene caracteres que el intérprete de comandos no puede tomar como texto simple. Cambia el nombre de la entrada del almacén o la ruta.
ui-status-provider-output-too-long = El proveedor de credenciales externo mostró mucho más que una contraseña para "{ $name }". Comprueba la configuración del comando en Ajustes > Seguridad.
ui-status-windows-hello-unavailable = Se requiere Windows Hello pero no está disponible. Configura Windows Hello o desactiva el requisito en Ajustes.
ui-status-windows-hello-failed = Falló la verificación de Windows Hello. Conexión cancelada.
ui-status-windows-hello-cancelled = Se canceló la verificación de Windows Hello. Conexión cancelada.
ui-status-credential-guard-required = Se requiere Credential Guard, pero no está activo en este equipo o no se pudo comprobar su estado
ui-status-scheduled-triggered = Tarea programada iniciada. Conectando a { $name }...
ui-status-scheduled-failed = Error de tarea programada: { $reason }
ui-status-scheduled-refused = Error de tarea programada: una programación no abre "{ $name }": { $reason }
ui-status-scheduled-suspended = La tarea programada de { $name } se desactivó tras { $count } fallos seguidos
ui-nav-scheduled = Programado
ui-scheduled-title = Conexiones programadas
ui-scheduled-add = + Añadir
ui-scheduled-edit = Editar
ui-scheduled-delete = Eliminar
ui-scheduled-empty = No hay tareas programadas configuradas.
ui-scheduled-empty-add = Crear tarea
ui-scheduled-column-enabled = Act.
ui-scheduled-column-server = Sesión
ui-scheduled-column-type = Tipo
ui-scheduled-column-schedule = Programación
ui-scheduled-column-last-run = Última ejecución
ui-scheduled-column-next-run = Próxima ejecución
ui-scheduled-column-outcome = Último resultado
ui-scheduled-schedule-daily = Diario { $time }
ui-scheduled-schedule-interval = Cada { $minutes } min
ui-scheduled-dialog-add-title = Añadir tarea programada
ui-scheduled-dialog-edit-title = Editar tarea programada
ui-scheduled-field-server = Sesión:
ui-scheduled-field-server-placeholder = Selecciona la sesión a la que conectar
ui-scheduled-field-kind = Tipo de programación:
ui-scheduled-kind-daily = Diario
ui-scheduled-kind-interval = Intervalo
ui-scheduled-field-time = Hora del día:
ui-scheduled-field-time-hint = Formato de 24 horas, p. ej. 08:00
ui-scheduled-field-interval = Intervalo (minutos):
ui-scheduled-field-interval-suffix = min
ui-scheduled-field-enabled = Activada
ui-scheduled-next-run-daily = Próxima ejecución: { $day } a las { $time }
ui-scheduled-next-run-today = hoy
ui-scheduled-next-run-tomorrow = mañana
ui-scheduled-next-run-interval = { $minutes ->
    [one] Próxima ejecución: en { $minutes } minuto (cada { $minutes } min)
   *[other] Próxima ejecución: en { $minutes } minutos (cada { $minutes } min)
}
ui-scheduled-problem-server = Selecciona una sesión.
ui-scheduled-problem-time = Formato de hora no válido. Usa HH:mm (24 horas).
ui-scheduled-problem-interval = El intervalo debe ser un número positivo de minutos.
ui-scheduled-save = Guardar
ui-scheduled-delete-title = Eliminar tarea programada
ui-scheduled-delete-body = ¿Seguro que quieres eliminar la tarea programada "{ $name }"?
ui-scheduled-discard-title = Cambios sin guardar
ui-scheduled-discard-body = Tienes cambios sin guardar. ¿Descartarlos y cerrar?
ui-scheduled-discard-keep = Seguir editando
ui-scheduled-discard-confirm = Descartar
ui-scheduled-outcome-ran = Conectada
ui-scheduled-outcome-missed = Omitida: Heimdall estaba cerrado
ui-scheduled-outcome-deferred = Esperando el desbloqueo
ui-scheduled-outcome-suspended = Desactivada tras { $count } fallos: { $reason }
ui-status-scheduled-added = Tarea programada "{ $name }" creada.
ui-status-scheduled-updated = Tarea programada "{ $name }" actualizada.
ui-status-scheduled-deleted = Tarea programada "{ $name }" eliminada.
ui-scheduled-refusal-local-program = es un shell o un programa local
ui-scheduled-refusal-external-client = se abre en un cliente externo (PuTTY o Conexión a Escritorio remoto)
ui-scheduled-refusal-rd-gateway = pasa por una puerta de enlace de Escritorio remoto, que se abre en Conexión a Escritorio remoto
ui-scheduled-refusal-citrix = es una aplicación Citrix, iniciada por el cliente Citrix Workspace
ui-scheduled-refusal-winrm-no-account = inicia sesión con la cuenta de Windows que ejecuta Heimdall, o no indica ninguna cuenta
ui-scheduled-refusal-winrm-password = su contraseña no está guardada
ui-scheduled-refusal-x11 = reenvía X11, lo que iniciaría el servidor X local
ui-scheduled-refusal-steps = sus pasos posteriores a la conexión no están aprobados
ui-scheduled-refusal-remote-forward = su reenvío remoto (-R) aún no está permitido
ui-scheduled-refusal-files-browser = el explorador de archivos está desactivado
ui-status-scheduled-deferred = La conexión programada a { $name } espera a que se desbloquee el espacio de trabajo
ui-scheduled-failure-not-found = Servidor "{ $name }" no encontrado
ui-scheduled-failure-name-ambiguous = varias sesiones se llaman "{ $name }": edita la tarea para elegir una
ui-scheduled-failure-credential-unavailable = no hay credenciales guardadas para "{ $name }"
ui-scheduled-failure-verification-required = "{ $name }" requeriría pedir Windows Hello o Credential Guard
ui-scheduled-failure-confirmation-required = la clave o el certificado de "{ $name }" aún no es de confianza
ui-scheduled-failure-session-limit = se alcanzó el límite de sesiones
ui-scheduled-failure-connection-failed = la conexión a "{ $name }" falló
ui-status-vault-hello-enrol-again-failed = El almacén se desbloqueó, pero no se pudo reactivar el desbloqueo con Windows Hello.
ui-windows-hello-verify-reason = Verifica tu identidad para conectar
ui-settings-provider-enabled = Usar proveedor de credenciales externo
ui-settings-provider-disabled-hint = Activa "Usar proveedor de credenciales externo" para configurar estas opciones
ui-settings-provider-preset = Preajuste de configuración rápida
ui-settings-provider-type = Tipo de proveedor
ui-settings-provider-type-command = Comando externo
ui-settings-provider-type-credman = Administrador de credenciales de Windows
ui-settings-provider-credman-help = Lee credenciales genéricas del Administrador de credenciales de Windows. La entrada se busca por el nombre de entrada del almacén del perfil, o por su nombre para mostrar si no está establecido.
ui-settings-provider-preset-custom = Personalizado
ui-settings-provider-command = Comando del proveedor
ui-settings-provider-command-placeholder = p. ej. keepassxc-cli show -s {"{"}title{"}"}
ui-settings-provider-placeholders = Variables: {"{"}Host{"}"}  {"{"}Port{"}"}  {"{"}User{"}"}  {"{"}Title{"}"}  {"{"}Database{"}"}  {"{"}KeyFile{"}"}
ui-settings-provider-username = Comando de usuario (opcional)
ui-settings-provider-username-placeholder = p. ej. keepassxc-cli show -s -a UserName {"{"}title{"}"}
ui-settings-provider-username-help = Segundo comando opcional que obtiene el usuario del almacén. Se ejecuta solo cuando el perfil no tiene usuario; su salida reemplaza al usuario. Si falla, se recurre al usuario almacenado.
ui-settings-provider-unlock = Secreto de desbloqueo
ui-settings-provider-unlock-placeholder = Contraseña maestra de la base de datos o frase de contraseña GPG
ui-settings-provider-unlock-help = Se envía a la entrada estándar del comando, para las herramientas que piden desbloqueo (p. ej. keepassxc-cli o pass). Se guarda con tus contraseñas guardadas; déjalo vacío si no hace falta.
ui-settings-provider-unlock-save = Guardar
ui-settings-provider-unlock-saved = Hay un secreto de desbloqueo guardado.
ui-settings-provider-unlock-forget = Olvidar
ui-settings-provider-database = Ruta de la base de datos
ui-settings-provider-key-file = Ruta del archivo de clave
ui-settings-provider-key-file-hint = Necesario cuando se selecciona un preajuste de archivo de clave de KeePassXC.
ui-settings-browse-database-filter = Archivos de base de datos
ui-settings-browse-key-file-filter = Archivos de clave
ui-settings-provider-test = Probar
ui-settings-provider-test-running = Probando...
ui-settings-provider-test-success = Contraseña obtenida para "{ $entry }".
ui-settings-provider-test-success-user = Contraseña y nombre de usuario ({ $username }) obtenidos para "{ $entry }".
ui-settings-provider-test-shape-multiline = El valor leído ocupa { $lines } líneas: si la herramienta muestra más que la contraseña, activa "Usar solo la primera línea de la salida".
ui-settings-provider-test-shape-edge-space = El valor leído empieza o termina con un espacio: se envía tal cual.
ui-settings-provider-test-entry = Entrada del almacén que buscar
ui-settings-provider-test-entry-placeholder = Nombre de una entrada de tu almacén, tal como la buscaría un perfil de servidor
ui-settings-provider-test-no-entry = Introduce primero el nombre de una entrada de tu almacén.
ui-settings-provider-test-option-like-value = El valor de { $placeholder } empieza por un guion y la herramienta lo leería como una opción. Cambia el nombre de la entrada del almacén o la ruta.
ui-settings-provider-test-unquotable-value = El valor de { $placeholder } contiene caracteres que el intérprete de comandos no puede tomar como texto simple. Cambia el nombre de la entrada del almacén o la ruta.
ui-settings-provider-test-output-too-long = El comando mostró mucho más que una contraseña, así que no se tomó nada. Comprueba el comando.
ui-settings-provider-test-no-result = No hay contraseña para "{ $entry }": el comando falló o no mostró nada. Comprueba el nombre de la entrada, el secreto de desbloqueo y la ruta de la base de datos.
ui-settings-provider-test-timeout = El comando ({ $program }) no respondió en { $milliseconds } ms. Comprueba que la herramienta de línea de comandos está instalada y responde.
ui-settings-provider-test-no-command = Introduce primero una plantilla de comando.
ui-settings-provider-test-no-key-file = Selecciona primero un archivo de clave.
ui-settings-provider-test-unclosed-quote = Una comilla del comando no está cerrada.
ui-settings-provider-test-error = Falló la prueba: { $detail }
ui-provider-launch-not-found = programa no encontrado: { $program }
ui-provider-launch-permission-denied = permiso denegado: { $program }
ui-provider-store-unreadable = no se pudo leer el Administrador de credenciales de Windows
ui-provider-launch-other = no se pudo iniciar { $program }
ui-settings-provider-first-line = Usar solo la primera línea de la salida
ui-settings-provider-first-line-help = Toma solo la primera línea no vacía de la salida del comando, ignorando el texto de estado final. Necesario para KeePass2 KPScript (que añade una línea "OK: ...") y útil para pass (notas después de la contraseña).
ui-settings-provider-keepass2-hint = KeePass2: KPScript recibe la contraseña maestra en su línea de comandos (-pw:), lo que la expone. Para bases de datos .kdbx, keepassxc-cli es más seguro: lee la contraseña de la base de datos desde la entrada estándar mediante el campo Secreto de desbloqueo de arriba.
ui-settings-vault-explanation = Cifra tus credenciales almacenadas bajo una contraseña maestra. Se te pedirá cada vez que se inicie la aplicación.
ui-settings-vault-enabled = Activado
ui-settings-vault-disabled = Desactivado
ui-settings-vault-enable = Activar contraseña maestra
ui-settings-vault-change = Cambiar
ui-settings-vault-disable = Desactivar
ui-settings-vault-hello-enable = Activar desbloqueo con Windows Hello
ui-settings-vault-hello-disable = Desactivar desbloqueo con Windows Hello
ui-settings-vault-hello-max-days = Volver a pedir la contraseña maestra después de (0 = nunca)
ui-settings-vault-hello-max-days-hint = Windows Hello desbloquea el almacén hasta que pasan estos días desde la última vez que se escribió la contraseña maestra; después se pide la contraseña maestra una vez.
ui-settings-vault-hello-max-days-refused = El recordatorio de la contraseña maestra debe estar entre { $min } y { $max } días.
ui-settings-vault-hello-status-available = El desbloqueo con Windows Hello está disponible para este almacén.
ui-settings-vault-hello-status-enabled = El desbloqueo con Windows Hello está activado.
ui-settings-vault-hello-status-unavailable = El desbloqueo con Windows Hello requiere un dispositivo TPM 2.0 y Windows Hello.
ui-settings-vault-hello-status-enrolling = Activando el desbloqueo con Windows Hello
ui-settings-vault-hello-status-unlock-required = Desbloquea el almacén con tu contraseña maestra antes de activar el desbloqueo con Windows Hello.
ui-settings-auto-lock = Bloqueo automático por inactividad (0 = desactivado)
ui-settings-auto-lock-hint = Bloquea el espacio de trabajo tras este número de minutos de inactividad a nivel de todo el sistema. 0 desactiva el bloqueo automático.
ui-settings-auto-lock-requires-vault = El bloqueo automático y la desconexión al bloquear necesitan la contraseña maestra de arriba: actívala para usarlos.
ui-settings-auto-lock-refused = El umbral de bloqueo automático por inactividad debe estar entre { $min } y { $max } minutos.
ui-settings-disconnect-on-lock = Desconectar sesiones al bloquear
ui-settings-disconnect-on-lock-hint = De forma predeterminada, las sesiones siguen ejecutándose ocultas tras el bloqueo. Activa esto para desconectarlas cuando se bloquee el espacio de trabajo.
ui-profile-field-password = Contraseña
ui-profile-password-saved = Contraseña guardada
ui-profile-password-clear = Borrar
ui-profile-password-clear-tooltip = Eliminar la contraseña guardada para esta sesión
ui-profile-password-locked = Desbloquea el almacén para guardar o cambiar una contraseña.
ui-profile-password-no-store = Este sistema no tiene almacén de credenciales: define una contraseña maestra para guardar contraseñas.
ui-profile-error-username-for-password = Una contraseña guardada necesita un nombre de usuario.
ui-vault-unlock-title = Introduce tu contraseña maestra
ui-vault-unlock-button = Desbloquear
ui-vault-unlock-busy = Desbloqueando el almacén
ui-vault-locked-title = Espacio de trabajo bloqueado
ui-vault-locked-body = Introduce tu contraseña maestra para desbloquear.
ui-vault-enable-title = Establece una contraseña maestra
ui-vault-enable-body = Tus credenciales almacenadas se cifrarán bajo esta contraseña. La necesitarás cada vez que se inicie la aplicación. No se puede recuperar ni restablecer: si la olvidas, Heimdall ya no se abrirá y las credenciales almacenadas se perderán.
ui-vault-enable-button = Activar
ui-vault-enable-busy = Cifrando tus credenciales almacenadas
ui-vault-change-title = Cambia tu contraseña maestra
ui-vault-change-button = Cambiar
ui-vault-change-busy = Actualizando la contraseña maestra
ui-vault-disable-title = Desactiva tu contraseña maestra
ui-vault-disable-warning =
    Tus credenciales guardadas volverán a estar solo en el almacén de credenciales del sistema y ya no se pedirá la contraseña maestra al iniciar.

    Las contraseñas de las copias de tus archivos de datos de Heimdall hechas mientras la contraseña maestra estaba activada, como las copias de seguridad, siguen selladas con su clave y ya no se podrán leer una vez desactivada.
ui-vault-disable-button = Desactivar
ui-vault-disable-busy = Eliminando la protección por contraseña maestra
ui-vault-field-master = Contraseña maestra
ui-vault-field-current = Contraseña maestra actual
ui-vault-field-new = Nueva contraseña maestra
ui-vault-field-confirm = Confirmar contraseña maestra
ui-vault-policy-hint = Usa al menos { $min } caracteres.
ui-vault-policy-ok = La fortaleza de la contraseña es suficiente.
ui-vault-policy-too-short = Demasiado corta: usa al menos { $min } caracteres.
ui-vault-policy-complexity = Usa al menos { $classes } tipos de caracteres (minúscula, mayúscula, dígito, símbolo), o { $long } caracteres o más.
ui-vault-problem-unreadable = Contraseña maestra incorrecta o almacén dañado.
ui-vault-problem-mismatch = Las contraseñas no coinciden.
ui-vault-problem-no-system-store = Este sistema no tiene almacén de credenciales para recuperar las contraseñas: la contraseña maestra se mantiene.
ui-vault-problem-exists = Ya existe un almacén.
ui-vault-problem-secret-damaged = Ya no se puede leer en memoria un secreto guardado. Bloquee y desbloquee el almacén e inténtelo de nuevo.
ui-vault-hello-unlock-button = Desbloquear con Windows Hello
ui-vault-hello-unlock-busy = Esperando a Windows Hello
ui-vault-problem-hello-locked = Windows Hello está temporalmente bloqueado. Usa tu contraseña maestra.
ui-vault-problem-hello-not-found = Windows Hello ya no está configurado. Desbloquea con tu contraseña maestra.
ui-vault-problem-hello-failed = No se pudo desbloquear con Windows Hello. Usa tu contraseña maestra.
ui-vault-hello-enrol-again-title = ¿Volver a activar el desbloqueo con Windows Hello?
ui-vault-hello-enrol-again-body = Windows Hello se restableció o se eliminó en este dispositivo. ¿Volver a activar ahora el desbloqueo con Windows Hello para este almacén?
ui-vault-hello-enrol-again-button = Volver a activar
ui-vault-problem-system = No se pudo usar el archivo del almacén: { $detail }
ui-vault-save-failed-title = No se pudo guardar la contraseña.
ui-sidebar-group-none = (Sin carpeta)

ui-home-welcome = Bienvenido a Heimdall-rs.
ui-home-subtitle = Añade una sesión, importa tus conexiones existentes o explora las herramientas integradas para empezar.
ui-home-add-button = Añadir sesión
ui-home-import-button = Importar conexiones
ui-home-explore-tools-button = Explorar herramientas
ui-home-shortcuts = Ctrl+N para añadir una sesión · Ctrl+K para conexión rápida · F1 para todos los atajos
ui-home-select = Selecciona una sesión en el panel lateral para ver sus detalles.
ui-home-select-hint = Ctrl+K: conexión rápida a un host o apertura de una herramienta.

ui-tab-close-button = ✕
ui-tab-bell-badge = campana

ui-connect-progress = Conectando con { $target }...
ui-connect-cancel-button = Cancelar
ui-connect-security-key-touch = Toca tu llave de seguridad para iniciar sesión en { $target }.

ui-hostkey-title = Servidor desconocido
ui-hostkey-body = Es la primera conexión a { $host } en el puerto { $port }. Comprueba que la huella siguiente es la del servidor antes de confiar en él.
ui-hostkey-fingerprint = Huella: { $fingerprint }
ui-hostkey-accept-button = Confiar y conectar
ui-hostkey-trust-once-button = Confiar solo en esta sesión
ui-hostkey-reject-button = No conectar
ui-certificate-title = Certificado de servidor no reconocido
ui-certificate-body = "{ $name }" respondió en { $host }:{ $port } con un certificado que este perfil nunca ha aprobado.
ui-certificate-caution = Heimdall no puede saber si es la máquina esperada. Apruébalo solo si reconoces la huella siguiente, o si sabes que varias máquinas responden a este nombre.
ui-certificate-fingerprint = Huella SHA-256: { $fingerprint }
ui-certificate-key-fingerprint = Clave pública SHA-256: { $fingerprint }
ui-certificate-trust-button = Confiar en este certificado
ui-certificate-trust-once-button = Solo esta vez
ui-certificate-refuse-button = No conectar

ui-prompt-submit-button = Continuar
ui-prompt-cancel-button = Cancelar
ui-prompt-username-title = Nombre de usuario para { $target }
ui-prompt-password-title = Contraseña de { $user } en { $target }
ui-prompt-password-retry = La contraseña fue rechazada. Inténtalo de nuevo.
ui-prompt-passphrase-title = Frase de contraseña de la clave { $path }
ui-prompt-passphrase-retry = La frase de contraseña no desbloqueó la clave. Inténtalo de nuevo.
ui-prompt-server-password-title = Contraseña del servidor VNC { $target }
ui-prompt-interactive-title = { $user } en { $host }: el servidor pregunta
ui-prompt-server-text = El servidor indica: { $text }

ui-session-closed = Sesión finalizada.
ui-session-closed-status = Sesión finalizada: el proceso terminó con el código { $status }.
ui-session-cancelled = La conexión se ha cancelado.
ui-session-failed-title = La conexión ha fallado
ui-session-close-button = Cerrar la pestaña

ui-error-invalid-host = El nombre de host no es válido.
ui-error-invalid-username = El nombre de usuario no es válido.
ui-error-network = No se pudo contactar con el servidor: { $detail }
ui-error-timeout = El servidor no respondió a tiempo.
ui-error-hostkey-changed = La clave del servidor no es la registrada. Alguien podría estar interceptando la conexión. Registrada: { $recorded }. Presentada: { $offered }. Si el cambio es esperado, olvide este servidor: su nueva clave se le preguntará entonces.
ui-error-hostkey-algorithm = El servidor, o una pasarela de su ruta, ya no ofrece el tipo de clave registrado ({ $recorded }). Alguien podría estar interceptando la conexión. Pida a su administrador la huella de la nueva clave. Solo si el cambio está confirmado, elimine las claves antiguas de ese servidor en Ajustes, pestaña SSH, Claves de host de confianza, o reinicie Heimdall si se confió en ella solo para esta ejecución; después reconecte y compare la huella.
ui-error-pinned-certificate-invalid = El certificado de confianza para { $target } ya no es válido: conexión rechazada. { $issue } Válido hasta: { $until }. Clave: { $fingerprint }. Si el servidor tiene un certificado nuevo, olvide este servidor: entonces se le preguntará por su certificado.
ui-hostcert-reason = Certificado de host no aprobado: { $reason }.
ui-hostcert-reason-not-presented = se ha designado una autoridad para este servidor, pero presentó una clave y no un certificado
ui-hostcert-reason-unknown-authority = su certificado no está firmado por una autoridad designada para este servidor
ui-hostcert-reason-not-host = su certificado no es un certificado de host
ui-hostcert-reason-critical-options = su certificado lleva opciones críticas
ui-hostcert-reason-weak-signature = su certificado está firmado con un algoritmo débil o desconocido
ui-hostcert-reason-bad-signature = la firma de su certificado no se verifica
ui-hostcert-reason-not-yet-valid = su certificado todavía no es válido
ui-hostcert-reason-expired = su certificado ha caducado
ui-hostcert-reason-no-principals = su certificado no nombra a ningún principal
ui-hostcert-reason-principal-mismatch = su certificado no nombra a este servidor
ui-hostcert-reason-key-not-offered = la clave que lleva su certificado es de un tipo que no se ofreció
ui-error-known-hosts = No se pudo usar el archivo de hosts conocidos: { $detail }
ui-error-trust-rules = No se pudo usar el archivo de reglas de confianza: { $detail }. Si una línea no es válida, corríjala. Apartar el archivo quita también todas las autoridades y todas las claves revocadas que contiene.
ui-error-key-unreadable = No se pudo leer el archivo de clave { $path }.
ui-error-key-unknown-format = El archivo { $path } no es una clave privada en un formato soportado.
ui-error-key-needs-passphrase = La clave { $path } está cifrada y no se dio ninguna frase de contraseña.
ui-error-key-wrong-passphrase = La frase de contraseña no desbloqueó la clave { $path }.
ui-error-key-invalid = No se pudo cargar la clave { $path }.
ui-error-key-security-key = La clave { $path } está en una llave de seguridad. Cárgala en un agente SSH que use Heimdall (ssh-add o el agente OpenSSH de Windows), revisa el ajuste del agente SSH y vuelve a conectar.
ui-error-security-key-timeout = No se tocó la llave de seguridad a tiempo. Vuelve a conectar y toca la llave cuando lo pida.
ui-error-agent-sign-timeout = El agente SSH no respondió a tiempo. Comprueba que no esté esperando una confirmación y vuelve a conectar.
ui-error-auth-failed = La autenticación falló. Métodos probados: { $methods }.
ui-error-auth-failed-none = La autenticación falló: el servidor no aceptó ningún método que Heimdall pudiera ofrecer.
ui-error-disconnected = El servidor cerró la conexión.
ui-error-disconnected-message = El servidor cerró la conexión: { $message }
ui-error-connection-lost = La sesión se desconectó de forma inesperada.
ui-error-cancelled = Cancelado.
ui-error-prompt-timeout = Una pregunta quedó sin respuesta demasiado tiempo.
ui-error-pty-refused = El servidor se negó a abrir un terminal.
ui-error-shell-refused = El servidor se negó a iniciar un shell.
ui-error-subsystem-refused = El servidor se negó a iniciar { $name }.
ui-error-protocol = Error del protocolo SSH: { $detail }

ui-auth-method-agent = agente SSH
ui-auth-method-key-file = archivo de clave
ui-auth-method-keyboard-interactive = teclado interactivo
ui-auth-method-password = contraseña

ui-dialog-ok-button = Aceptar
ui-dialog-cancel-button = Cancelar
ui-dialog-close-tab-title = ¿Cerrar esta sesión?
ui-dialog-close-tab-body = La sesión sigue abierta. Cerrar la pestaña la desconecta.
ui-dialog-close-tab-confirm = Cerrar
ui-dialog-exit-title = ¿Salir de Heimdall?
ui-dialog-exit-body = { $count ->
    [one] { $count } sesión sigue abierta y se desconectará.
   *[other] { $count } sesiones siguen abiertas y se desconectarán.
}
ui-dialog-exit-confirm = Salir
ui-dialog-new-folder-title = Nueva carpeta
ui-dialog-new-folder-confirm = Crear
ui-dialog-rename-title = Cambiar nombre
ui-dialog-rename-confirm = Cambiar nombre
ui-dialog-name-placeholder = Nombre
ui-dialog-delete-title = ¿Eliminar?
ui-dialog-delete-file-body = { $name } se eliminará. No se puede deshacer.
ui-dialog-delete-folder-body = La carpeta { $name } y todo su contenido se eliminarán. Los enlaces que contiene se quitan, nunca aquello a lo que apuntan. No se puede deshacer.
ui-dialog-delete-confirm = Eliminar
ui-dialog-paste-title = ¿Pegar varias líneas?
ui-dialog-paste-body = { $count ->
    [one] El texto contiene { $count } línea. El shell puede ejecutarla como un comando en cuanto llega.
   *[other] El texto contiene { $count } líneas. El shell puede ejecutar cada una como un comando en cuanto llega.
}
ui-dialog-paste-confirm = Pegar
ui-dialog-import-title = Importación terminada
ui-dialog-scan-added-title = Sesiones añadidas
ui-dialog-import-counts = Añadidos: { $added }. Actualizados: { $updated }. Sin cambios: { $unchanged }.
ui-dialog-import-actions = { $imported ->
    [one] { $imported } importado
   *[other] { $imported } importados
}, { $replaced ->
    [one] { $replaced } reemplazado
   *[other] { $replaced } reemplazados
}, { $renamed ->
    [one] { $renamed } renombrado automáticamente
   *[other] { $renamed } renombrados automáticamente
}, { $skipped ->
    [one] { $skipped } omitido
   *[other] { $skipped } omitidos
}.
ui-dialog-import-agent-key-unlimited =
    { $count ->
        [one] { $count } sesión ya no está limitada a una sola clave de agente.
       *[other] { $count } sesiones ya no están limitadas a una sola clave de agente.
    }
ui-dialog-import-gateways = Pasarelas SSH: { $created ->
    [one] { $created } creada
   *[other] { $created } creadas
}, { $merged ->
    [one] { $merged } fusionada
   *[other] { $merged } fusionadas
}, { $orphans ->
    [one] { $orphans } referencia huérfana
   *[other] { $orphans } referencias huérfanas
}.
ui-dialog-import-gateways-orphans-action = Algunas sesiones importadas siguen haciendo referencia a pasarelas SSH que faltan. Vuelve a exportar desde una versión que incluya pasarelas, o vuelve a crear o reasignar la pasarela en Ajustes antes de conectar.
ui-dialog-import-skipped = Descartados:
ui-dialog-import-skipped-item = { $name }: { $reason }
ui-dialog-import-failed-title = La importación no pudo ejecutarse
ui-import-file-title = Importar sesiones
ui-import-file-filter-all = Todos los compatibles
ui-import-file-filter-json = JSON
ui-import-file-filter-rdp = Archivos RDP
ui-import-file-filter-any = Todos los archivos
ui-import-file-confirm = { $count ->
    [one] ¿Importar { $count } sesión? Las sesiones existentes con el mismo ID se actualizarán.
   *[other] ¿Importar { $count } sesiones? Las sesiones existentes con el mismo ID se actualizarán.
}
ui-import-file-confirm-folders = { $count ->
    [one] ¿Crear { $count } carpeta vacía a partir de este archivo? Ninguna de sus sesiones se puede importar.
   *[other] ¿Crear { $count } carpetas vacías a partir de este archivo? Ninguna de sus sesiones se puede importar.
}
ui-import-file-confirm-mobaxterm = { $count ->
    [one] ¿Importar { $count } sesión de MobaXterm? Las contraseñas no se pueden importar y deberán volver a introducirse.
   *[other] ¿Importar { $count } sesiones de MobaXterm? Las contraseñas no se pueden importar y deberán volver a introducirse.
}
ui-import-file-button = Importar
ui-import-file-nothing = No se encontraron sesiones en el archivo seleccionado.
ui-import-file-folders-created = { $count ->
    [one] Se creó { $count } carpeta vacía.
   *[other] Se crearon { $count } carpetas vacías.
}
ui-import-file-too-many-folders = El archivo contiene más carpetas de las que Heimdall crea desde un solo archivo: solo se conservaron las { $limit } primeras.
ui-import-file-unreadable = No se pudo leer el archivo: { $detail }
ui-import-file-encrypted = El archivo está cifrado por completo. Descífralo antes en mRemoteNG (Archivo > Guardar como, sin cifrado).
ui-import-mobaxterm-unresolved-variable = Sesión "{ $session }": la variable [{ $name }] no tiene valor, así que su usuario se conservó tal como estaba. Defínela en Ajustes > Variables de MobaXterm y vuelve a importar.
ui-import-mobaxterm-invalid-gateway = La sesión "{ $session }" no se importó: su pasarela SSH "{ $host }" no es un host válido. Importarla alcanzaría el servidor sin pasar por la pasarela que pide el archivo.
ui-import-mobaxterm-invalid-rd-gateway = La sesión "{ $session }" no se importó: su puerta de enlace RD "{ $host }" no es un host válido. Importarla alcanzaría el servidor sin pasar por la puerta de enlace que pide el archivo.
ui-import-mobaxterm-rd-gateway-unsupported = La sesión "{ $session }" no se importó: inicia sesión en su puerta de enlace RD "{ $host }" de un modo que Heimdall no reproduce (una tarjeta inteligente, o un ajuste que no reconoce). Importarla alcanzaría el servidor sin pasar por la puerta de enlace que pide el archivo.
ui-import-mobaxterm-unsupported-type = La sesión "{ $session }" no se importó: el tipo de sesión { $kind } no es compatible.
ui-import-mobaxterm-ftp = La sesión "{ $session }" no se importó: FTP envía su contraseña en claro, y las sesiones FTP todavía no se importan.
ui-import-mobaxterm-wsl = La sesión "{ $session }" no se importó: es una distribución WSL, un sistema Linux del equipo que ejecuta MobaXterm, sin nada a lo que conectarse.
ui-import-mobaxterm-jump-host = La sesión "{ $session }" no se importó: pasa por el host de salto SSH "{ $host }"; Heimdall no enruta este protocolo a través de un host de salto, y una conexión directa lo eludiría.
ui-import-mobaxterm-proxy = La sesión "{ $session }" no se importó: pasa por el proxy "{ $host }"; Heimdall no usa un proxy para este protocolo, y una conexión directa lo eludiría.
ui-import-mobaxterm-proxy-no-host = La sesión "{ $session }" no se importó: pasa por un proxy; Heimdall no usa un proxy para este protocolo, y una conexión directa lo eludiría.
ui-import-mobaxterm-duplicate = La sesión "{ $session }" no se importó: otra sesión del archivo tiene la misma carpeta y el mismo nombre, y se conserva la primera.
ui-import-mobaxterm-password-kept = No se pudo borrar la contraseña guardada de "{ $profile }", y la sesión ahora apunta a otro host, cuenta o ruta: bórrela en los ajustes de la sesión.
ui-import-file-too-large = El archivo es demasiado grande para importar ({ $size } bytes).
ui-import-mobaxterm-passwords = Las contraseñas de MobaXterm están cifradas con un algoritmo propietario y no se pudieron importar. Vuelve a introducir las credenciales de cada sesión.
ui-import-mobaxterm-passwords-detected = { $count ->
    [one] Se detectó { $count } contraseña almacenada en el archivo de MobaXterm. MobaXterm la cifra con un algoritmo propietario, así que no se importó; vuelve a introducir las credenciales de la sesión afectada.
   *[other] Se detectaron { $count } contraseñas almacenadas en el archivo de MobaXterm. MobaXterm las cifra con un algoritmo propietario, así que no se importaron; vuelve a introducir las credenciales de las sesiones afectadas.
}
ui-dialog-store-title = No se pudo usar un archivo de configuración
ui-dialog-store-body = No se pudo usar { $file }, que queda intacto. Heimdall arrancó sin él. Sus cambios se guardan en { $saved }, que se vuelve a abrir en cada arranque mientras no se pueda usar { $file }.
ui-dialog-store-body-reopened = No se pudo usar { $file }, que queda intacto. Heimdall abrió en su lugar { $saved }, donde se guardaron sus cambios tras un arranque similar, y sigue guardando ahí.
ui-dialog-store-body-copy = No se pudo leer { $saved } o no existía, y se cargó desde su última copia válida: pueden faltar los cambios guardados después de esa copia.
ui-dialog-store-body-next = No se pudieron usar { $file } ni { $previous }, que quedan intactos. Heimdall arrancó sin ellos. Sus cambios se guardan en { $saved }, que se vuelve a abrir en cada arranque mientras no se pueda usar { $file }.
ui-dialog-store-body-nowhere = No se pudo usar { $file }, que queda intacto. Heimdall arrancó sin él. Sus cambios no se pueden guardar: tampoco se puede usar { $saved }.
ui-dialog-store-return = Cuando { $file } se pueda usar de nuevo, solo se abrirá ese archivo: el contenido de { $saved } no se le añade.
ui-dialog-store-vault = No se definió ninguna contraseña maestra: Heimdall no conoce las contraseñas de los perfiles de { $file }.
ui-dialog-save-failed-title = Error al guardar
ui-dialog-save-failed-body = No se pudo guardar: { $detail }
ui-dialog-store-changed-title = Perfiles no guardados
ui-dialog-store-changed-body = El archivo de perfiles fue modificado por otro programa u otro Heimdall desde que se leyó, así que este cambio no se guardó y el archivo quedó como estaba. Vuelva a abrir Heimdall para cargar el archivo actual y luego repita el cambio.
ui-dialog-config-recovered-title = Configuración restaurada
ui-dialog-config-recovered-body = No se pudo leer { $documents } o no existía, y se cargó desde su última copia válida. Pueden faltar los cambios guardados después de esa copia. Un archivo dañado que no está vacío se copia a su lado, con un nombre que contiene .unreadable, antes de ser reemplazado. Para volver a los valores predeterminados, cierre Heimdall y elimine el archivo y su copia .bak. Para borrarlo todo, elimine también las copias .unreadable.
ui-dialog-config-recovered-separator = {", "}
ui-dialog-detail = Detalle: { $detail }

ui-import-skip-not-ssh = no es un perfil SSH ({ $kind })
ui-import-skip-web-console = consola web ({ $kind }) no importada: crea una sesión Web a mano
ui-import-skip-missing-host = no tiene host
ui-import-skip-missing-id = no tiene identificador
ui-import-skip-invalid-port = puerto no válido { $port }
ui-import-skip-invalid-local-port = el puerto local del túnel { $port } debe estar entre 1 y 65535
ui-import-skip-invalid-host = el host "{ $host }" no es un nombre de host ni una dirección
ui-import-trust-switches-off = { $profile }: desactivados por la importación: { $switches }. Vuelva a activarlos en el perfil si confía en su origen.
ui-import-path-cleared = { $profile }: la ruta { $field } apuntaba a un recurso compartido de red o a un dispositivo y se borró ({ $value }). Vuelva a introducirla en el perfil si confía en esa ubicación.
ui-import-kept-as-saved = { $profile }: se mantiene como está guardado aquí: { $settings }.
ui-import-kept-session-logging = registro de sesión desactivado
ui-import-kept-nla = autenticación a nivel de red obligatoria
ui-import-kept-strict-server-auth = autenticación estricta del servidor
ui-import-kept-vnc-tls = TLS obligatorio
ui-import-kept-vnc-password = contraseña obligatoria
ui-dialog-import-recording = Perfiles que graban sus sesiones: { $names }
ui-import-trust-agent = reenvío del agente SSH
ui-import-trust-x11 = reenvío X11
ui-import-trust-session-logging = registro de sesión propio del perfil (ahora en Heredar)
ui-import-trust-drives = redirección de unidades
ui-import-trust-usb = redirección USB
ui-import-trust-webcam = redirección de la cámara web
ui-import-trust-com-ports = redirección de puertos serie
ui-import-path-ssh-key = de la clave privada
ui-import-path-ssh-certificate = del certificado de usuario
ui-import-path-gateway-key = de la clave privada de la puerta de enlace
ui-import-path-gateway-certificate = del certificado de usuario de la puerta de enlace
ui-import-path-folder-key = de la clave privada predeterminada de la carpeta
ui-import-path-ica-file = del archivo ICA

ui-tab-files-title = { $name } (archivos)
ui-tab-rdp-forced-embedded-title = { $name } (incrustado forzado)

ui-files-local-title = Este equipo
ui-files-remote-title = Servidor
ui-files-ftp-cleartext-badge = Enviado en texto claro (sin TLS)
ui-files-up-tooltip = Subir un nivel
ui-files-refresh-tooltip = Actualizar directorio
ui-files-new-folder-button = Nueva carpeta
ui-files-new-folder-tooltip = Crear nueva carpeta
ui-files-download-button = Descargar
ui-files-upload-button = Enviar
ui-files-upload-files-tooltip = Subir archivos
ui-files-download-selected-tooltip = Descargar la selección (Ctrl+Mayús+D)
ui-files-loading = Cargando...
ui-files-listing-in-progress-tooltip = Listado en curso: espera a que se cargue la carpeta
ui-files-empty = Carpeta vacía
ui-files-cancel-button = Cancelar
ui-files-transfers-title = Transferencias
ui-files-transfer-download = Descarga de { $name }
ui-files-transfer-upload = Envío de { $name }
ui-files-state-running = { $done } de { $total }
ui-files-state-running-unknown = { $done }
ui-files-state-done = Terminado
ui-files-state-incomplete = Terminado, { $count ->
    [one] { $count } elemento omitido (un enlace, un nombre inutilizable o un fallo)
   *[other] { $count } elementos omitidos (enlaces, nombres inutilizables o fallos)
}
ui-files-state-cancelled = Cancelado; vuelva a iniciarlo para reanudar
ui-files-state-failed = Error: { $reason }
ui-files-size-bytes = { $value } B
ui-files-size-kib = { $value } KiB
ui-files-size-mib = { $value } MiB
ui-files-size-gib = { $value } GiB

ui-files-error-server = El servidor lo rechazó: { $message }
ui-files-error-no-such-file = el archivo no existe
ui-files-error-permission-denied = permiso denegado
ui-files-error-unsupported = el servidor no admite esta operación
ui-files-error-failure = la operación falló
ui-files-error-session = La sesión SFTP terminó.
ui-files-error-local = Este equipo lo rechazó: { $detail }
ui-files-error-local-disk-full = El disco local está lleno. Libere espacio e inténtelo de nuevo.
ui-files-error-unsafe-name = El nombre del servidor "{ $name }" no se puede usar aquí: { $reason }.
ui-files-error-not-a-file = Solo se pueden transferir archivos y carpetas, no enlaces ni archivos especiales.
ui-files-error-too-large = La carpeta contiene demasiados elementos para recorrerla.
ui-files-error-invalid-name = Ese nombre no se puede usar.
ui-files-error-exists = Ya existe un elemento con ese nombre.
ui-files-name-not-a-name = no es un nombre de archivo
ui-files-name-separator = contiene un separador de carpetas
ui-files-name-control = contiene un carácter de control
ui-files-name-forbidden = contiene "{ $character }"
ui-files-name-reserved = es un nombre reservado por Windows
ui-files-name-trailing = termina con un punto o un espacio
ui-files-name-too-long = es demasiado largo

ui-profile-new-title = Nuevo perfil
ui-profile-edit-title = Editar perfil
ui-profile-field-name = Nombre para mostrar *
ui-profile-field-group = Grupo
ui-profile-field-host = Dirección del servidor
ui-profile-field-username = Nombre de usuario
ui-profile-field-key = Archivo de clave privada
ui-profile-optional = opcional
ui-profile-host-placeholder = servidor.ejemplo.es
ui-profile-save-button = Guardar
ui-profile-error-name-missing = Dé un nombre al perfil.
ui-profile-error-host-missing = Escribe la dirección del servidor.
ui-profile-error-host-invalid = La dirección del servidor no puede contener espacios.
ui-profile-error-host-has-user = Pon el nombre de usuario en su propio campo, no en la dirección.
ui-profile-error-host-has-port = Pon el puerto en su propio campo, no en la dirección.
ui-profile-error-port-invalid = El puerto es un número de 1 a 65535.
ui-profile-error-username-invalid = El nombre de usuario no puede contener espacios.
ui-profile-error-control = Un campo contiene un carácter de control.
ui-dialog-delete-profile-title = ¿Eliminar el perfil?
ui-dialog-delete-profile-body = El perfil { $name } se eliminará. Las sesiones abiertas siguen abiertas. No se puede deshacer.
ui-dialog-delete-profile-confirm = Eliminar

ui-session-forget-server-button = Olvidar este servidor
ui-session-reconnect-button = Reconectar
ui-session-trusted-host-keys-button = Abrir claves de host de confianza
ui-session-accept-new-key-button = Aceptar nueva clave (destructivo)
ui-error-security-refused = El servidor rechazó la seguridad que exige Heimdall (autenticación a nivel de red): { $detail }
ui-error-rdp-protocol = Error RDP: { $detail }
ui-error-vnc-protocol = Error VNC: { $detail }
ui-error-vnc-security-refused = El servidor VNC no ofrece ninguna seguridad que Heimdall acepte (ofrecidas: { $offered }). Heimdall acepta la autenticación VNC, directa o dentro de Tight o VeNCrypt, el TLS de VeNCrypt con un certificado de servidor (X509Vnc, X509Plain, X509None), y un servidor que no pide contraseña solo si el perfil lo permite. El TLS anónimo (TLSVnc, TLSPlain, TLSNone) no es compatible.
ui-error-vnc-tls-required = Hay un certificado de confianza para este servidor VNC, pero ya no ofrece TLS (ofrecidas: { $offered }). Heimdall no recurre a una conexión sin cifrar: alguien puede estar entre tú y el servidor. Si el servidor se reconfiguró, olvida su certificado en Ajustes, pestaña SSH, Certificados VNC de confianza.
ui-error-vnc-tls-required-by-profile = Este perfil VNC exige TLS y el servidor no lo ofrece (ofrecidas: { $offered }). Heimdall no recurre a una conexión sin cifrar. Si el servidor no puede cifrar, desmarque "Exigir TLS" en el perfil.
ui-session-vnc-unencrypted = Sin cifrar: este escritorio y lo que escribes cruzan la red en claro.
ui-session-vnc-encrypted = Cifrado con { $version }, certificado del servidor verificado.
ui-session-vnc-quality = Calidad
ui-session-vnc-quality-best = Mejor calidad
ui-session-vnc-quality-balanced = Equilibrado
ui-session-vnc-quality-performance = Rendimiento
ui-session-vnc-quality-low-bandwidth = Bajo ancho de banda
ui-local-starting = Iniciando { $name }...
ui-local-admin-badge = ADMIN
ui-local-elevated-starting = { $name }: Windows pide permisos de administrador.
ui-local-elevated-started = { $name } se ejecuta como administrador en su propia ventana.
ui-local-elevated-cancelled = El usuario canceló la elevación de privilegios.
ui-local-elevated-failed = No se pudo iniciar el proceso elevado: { $detail }
ui-local-elevated-unsupported = Ejecutar como administrador solo está disponible en Windows. No se inició nada.
ui-local-elevated-program = Programa: { $program }
ui-local-elevated-open-again-button = Abrirlo de nuevo
ui-error-local-shell = No se pudo iniciar el shell local: { $detail }
ui-import-skip-unsafe-local = su programa, sus argumentos o su carpeta no se pueden ejecutar tal cual (ruta relativa, comilla, carácter NUL o carpeta en otra máquina)
ui-dialog-local-title = ¿Ejecutar este programa?
ui-dialog-local-body = El perfil { $name } ejecuta el comando siguiente. Heimdall solo lo ejecuta con tu acuerdo, y vuelve a preguntar si cambia.
ui-dialog-local-folder = Se inicia en: { $folder }
ui-dialog-local-rereads = Este programa vuelve a leer su línea de comandos con sus propias reglas: & | ^ < > y % son comandos, no texto.
ui-dialog-local-elevated = Se ejecuta como administrador, en su propia ventana, cuando Windows pide permisos de administrador.
ui-dialog-local-confirm = Ejecutar
ui-dialog-citrix-ica-title = ¿Abrir este archivo de Citrix?
ui-dialog-citrix-ica-body = El perfil { $name } abre el archivo ICA siguiente con Citrix Workspace. Heimdall solo lo abre con tu acuerdo, y vuelve a preguntar si el perfil indica otro archivo.
ui-dialog-citrix-ica-confirm = Permitir y ejecutar
ui-dialog-citrix-ica-decline = No ejecutar
ui-dialog-run-script-title = ¿Ejecutar este script?
ui-dialog-run-script-body = { $name } se ejecuta en una nueva pestaña con el comando siguiente, con tus permisos. Heimdall vuelve a preguntar cada vez que se ejecuta.
ui-dialog-send-command-title = ¿Enviar este comando?
ui-dialog-send-command-body = El comando de abajo se escribe en { $name } y se ejecuta con Entrar, con los derechos de esa sesión. Heimdall lo pregunta cada vez.
ui-dialog-send-command-dangerous = Este comando está marcado como peligroso: puede destruir datos o detener un servicio.
ui-dialog-send-command-typed-as-is = Este paso es un comando escrito tal cual, no una acción de la biblioteca. Léalo antes de enviarlo.
ui-dialog-send-command-confirm = Enviar
ui-dialog-broadcast-command-title = ¿Enviar este comando a varias sesiones?
ui-dialog-broadcast-command-body = El comando de abajo se escribe en cada sesión indicada ({ $count }) y se ejecuta allí con Intro, con los derechos de cada sesión. Heimdall pregunta cada vez.
ui-dialog-broadcast-command-confirm = Enviar a todas
ui-error-remote-forward = El servidor SSH no quiso escuchar en su puerto { $port } para el reenvío remoto: el reenvío está desactivado en él, o el puerto ya está en uso allí.
ui-error-proxy-port = El proxy SOCKS no pudo abrir el puerto local { $port }: quizá otro programa lo usa. ({ $detail })
ui-error-proxy-incomplete = El proxy de salida está activado pero no tiene host ni puerto. Corríjalo en el perfil: Heimdall nunca se conecta directamente en su lugar.
ui-error-proxy-unreachable = No se pudo acceder al proxy de salida.
ui-error-proxy-timeout = El proxy de salida no respondió a tiempo.
ui-error-proxy-closed = La conexión con el proxy de salida se interrumpió antes de que transmitiera la conexión.
ui-error-proxy-bad-answer = El proxy de salida respondió de una forma que este protocolo no permite. Compruebe su tipo.
ui-error-proxy-auth-required = El proxy de salida pide un nombre de usuario y una contraseña.
ui-error-proxy-auth-refused = El proxy de salida rechazó el nombre de usuario y la contraseña.
ui-error-proxy-no-method = El proxy de salida no acepta ninguna de las formas de identificarse que Heimdall ofrece.
ui-error-proxy-refused = El proxy de salida se negó a transmitir la conexión.
ui-error-proxy-not-allowed = Las reglas del proxy de salida no permiten este destino.
ui-error-proxy-target-unreachable = No se puede llegar al destino desde el proxy de salida.
ui-error-proxy-target-refused = El destino rechazó la conexión establecida por el proxy de salida.
ui-error-proxy-http-status = El proxy de salida rechazó la conexión (HTTP { $code }).
ui-error-proxy-unsendable = Este destino o esta cuenta no puede pasar por este tipo de proxy de salida.
ui-error-proxy-target-lookup = Este nombre de host no se pudo resolver aquí o no tiene dirección IPv4: SOCKS4 envía una dirección; use SOCKS4a o SOCKS5 para que el proxy lo resuelva.
ui-error-jump-refused = La pasarela SSH no quiso conectarse a { $target }: el reenvío está desactivado en ella, o ese host no es accesible desde ella.
ui-import-skip-missing-username = inicia sesión con una cuenta que no nombra
ui-import-skip-unknown-identity = inicia sesión con un modo de identidad que Heimdall no conoce
ui-import-skip-unknown-proxy = usa un tipo de proxy de salida que Heimdall no conoce
ui-error-hostkey-changed-at = La clave de host de { $target } no es la registrada: la conexión podría estar interceptada. Registrada: { $recorded }. Presentada: { $offered }.
ui-error-hostkey-revoked = La clave de host de { $target } está revocada: se rechazó la conexión. Clave: { $fingerprint }.
ui-error-gateway-missing = La pasarela SSH { $id } por la que pasa este perfil no está en los perfiles.
ui-error-gateway-loop = La pasarela SSH { $id } se alcanza a través de sí misma, por sus padres.
ui-error-gateway-too-deep = Se superó la profundidad máxima de la cadena de pasarelas. Reduce el número de pasarelas encadenadas.
ui-tree-connect = Conectar
ui-tree-connect-with = Conectar con...
ui-tree-connect-with-tooltip = Anular el modo RDP del perfil solo para esta conexión.
ui-tree-connect-embedded = Conectar (incrustado)
ui-tree-connect-external-mstsc = Conectar (mstsc externo)
ui-tree-connect-as = Conectar como...
ui-tree-edit = Editar
ui-tree-duplicate = Duplicar
ui-tree-duplicate-suffix = {" "}(copia)
ui-tree-copy-hostname = Copiar nombre de host
ui-tree-copy-username = Copiar usuario
ui-tree-copy-address = Copiar dirección
ui-tree-copy-ssh-command = Copiar comando SSH
ui-tree-delete = Eliminar
ui-tree-menu-move-up = Subir
ui-tree-menu-move-down = Bajar
ui-tree-add-session = Añadir sesión
ui-tree-add-tool = Añadir herramienta
ui-tree-tool-open = Abrir en una pestaña
ui-tree-tool-remove = Quitar herramienta
ui-tool-picker-title = Añadir una herramienta
ui-tool-picker-prompt = Elija la herramienta que se guardará en el árbol.
ui-tool-picker-search = Buscar herramientas
ui-tool-picker-host = Host
ui-tool-picker-confirm = Añadir
ui-tree-import-sessions = Importar sesiones
ui-tree-export-sessions = Exportar sesiones
ui-dialog-export-title = Exportar sesiones
ui-dialog-export-done = { $count ->
    [one] { $count } sesión exportada correctamente.
   *[other] { $count } sesiones exportadas correctamente.
}
ui-dialog-export-credentials = Las credenciales no se incluyeron en el archivo de exportación.
ui-dialog-export-proxy = Un proxy SOCKS4a, si lo hay, se escribe como SOCKS4: al releerlo, el nombre del servidor se resuelve en este equipo, no en el proxy.
ui-dialog-export-failed = Falló la exportación: { $detail }
ui-export-filter-json = Archivos JSON
ui-tree-import-openssh = Importar configuración de OpenSSH...
ui-openssh-title = Importar configuración de OpenSSH
ui-openssh-summary = { $total ->
    [one] { $total } candidato
   *[other] { $total } candidatos
} - { $new ->
    [one] { $new } nuevo
   *[other] { $new } nuevos
}, { $duplicate ->
    [one] { $duplicate } duplicado
   *[other] { $duplicate } duplicados
}
ui-openssh-hint = Las entradas ProxyJump se importan como cadenas de pasarela SSH.
ui-openssh-choose-all = Importar todo
ui-openssh-column-alias = Alias
ui-openssh-column-host = HostName
ui-openssh-column-port = Puerto
ui-openssh-column-user = Usuario
ui-openssh-column-key = IdentityFile
ui-openssh-column-chain = Cadena de pasarelas
ui-openssh-route-lost = Ruta no importada: conexión directa
ui-openssh-route-hidden = La ruta puede estar incompleta: compruebe su archivo
ui-openssh-column-status = Estado
ui-openssh-status-new = Nuevo
ui-openssh-status-duplicate = Duplicado
ui-openssh-reusing = reutilizando la pasarela existente "{ $name }"
ui-openssh-diagnostics = Diagnóstico ({ $count })
ui-openssh-diag-line = Línea { $line }: { $said }
ui-openssh-diag-match = Bloque Match no leído
ui-openssh-diag-include = Directiva Include no seguida: { $value }
ui-openssh-diag-quote = Línea no leída, una comilla no está cerrada: { $value }
ui-openssh-diag-include-refused = Include rechazado (fuera de las carpetas permitidas, ruta de red, enlace, archivo de otro usuario o modificable por otros, o límite alcanzado): { $value }
ui-openssh-diag-include-nomatch = Ningún archivo coincide con el Include: { $value }
ui-openssh-diag-file-line = { $file }, línea { $line }: { $said }
ui-openssh-diag-wildcard = Alias con comodín ignorado: { $value }
ui-openssh-diag-unknown = Directiva desconocida ignorada: { $value }
ui-openssh-diag-remote-command = RemoteCommand omitido, no es una sola línea que se pueda escribir: { $value }
ui-openssh-diag-remote-token = RemoteCommand importado tal cual, sus marcadores % no se sustituyen: { $value }
ui-openssh-diag-port = Puerto { $value } no válido; se usará 22 en su lugar
ui-openssh-diag-duplicate = Alias duplicado dentro del archivo ignorado: { $value }
ui-openssh-diag-proxycommand = ProxyCommand no es compatible; Heimdall solo admite saltos TCP nativos mediante ProxyJump: { $value }
ui-openssh-diag-mixed = ProxyJump y ProxyCommand combinados; usa solo ProxyJump para la importación en Heimdall: { $value }
ui-openssh-diag-jump-token = ProxyJump con tokens de OpenSSH (%h/%p/%r) no es compatible: { $value }
ui-openssh-diag-cycle = Se detectó un ciclo de ProxyJump en la cadena del host { $value }
ui-openssh-diag-syntax = Sintaxis de ProxyJump no reconocida: { $value }
ui-openssh-diag-jump-long = La cadena ProxyJump tiene más pasarelas de las que admite Heimdall-rs; ruta no importada: { $value }
ui-openssh-diag-tilde = El ~ de IdentityFile se expandió a la carpeta personal: { $value }
ui-openssh-diag-identity-token = La ruta de clave conserva un token de OpenSSH que Heimdall no expande (como %d o %u); revise la ruta importada: { $value }
ui-openssh-diag-jump-certificate = El certificado de un host de salto no se importa: indíquelo en su pasarela SSH.
ui-openssh-diag-fallback = Falta HostName; se usará el alias en su lugar: { $value }
ui-openssh-diag-host-token = HostName usa un token de OpenSSH que Heimdall no puede expandir (solo se admite %h); host omitido: { $value }
ui-openssh-diag-host-long = HostName es demasiado largo una vez expandido; host omitido: { $value }
ui-openssh-diag-rforward-not-imported = RemoteForward no importado (los reenvíos remotos de Heimdall siempre apuntan a un puerto de bucle local; no se admiten otros hosts, sockets ni reenvíos dinámicos): { $value }
ui-openssh-diag-rforward-extra = RemoteForward adicional omitido (Heimdall conserva un solo reenvío remoto por host): { $value }
ui-openssh-diag-rforward-bind = Dirección de escucha de RemoteForward omitida (el servidor decide dónde escucha): { $value }
ui-openssh-diag-rforward-consent = RemoteForward importado; se le preguntará antes de abrirlo, en la primera conexión ({ $value })
ui-openssh-diag-lforward-not-imported = LocalForward no importado (el valor no es un puerto de escucha y un destino válidos): { $value }
ui-openssh-diag-lforward-bind = Dirección de escucha de LocalForward omitida (Heimdall siempre escucha en la dirección de bucle local): { $value }
ui-openssh-diag-dforward-not-imported = DynamicForward no importado (el valor no tiene un puerto válido): { $value }
ui-openssh-diag-dforward-bind = Dirección de escucha de DynamicForward omitida (Heimdall siempre escucha en la dirección de bucle local): { $value }
ui-openssh-diag-dforward-extra = DynamicForward adicional omitido (Heimdall conserva un solo puerto SOCKS por host): { $value }
ui-openssh-diag-shared-forward = { $value } se aplica a { $count ->
    [one] { $count } host
   *[other] { $count } hosts
}: cada una de sus sesiones abre esta escucha
ui-openssh-diag-too-large = Este archivo supera un límite de la importación (líneas, nombres o su longitud, hosts, patrones, redirecciones o cadenas de pasarelas): no se importa nada de él
ui-openssh-diag-more = { $count ->
    [one] { $count } nota más no se muestra
   *[other] { $count } notas más no se muestran
}
ui-openssh-diag-certificate-dropped = CertificateFile no es una ruta absoluta o usa un token de OpenSSH; certificado no importado: { $value }
ui-openssh-import-button = Importar
ui-openssh-done = { $imported ->
    [one] { $imported } importado
   *[other] { $imported } importados
}, { $duplicates ->
    [one] { $duplicates } omitido
   *[other] { $duplicates } omitidos
} (duplicados), { $warnings ->
    [one] { $warnings } aviso
   *[other] { $warnings } avisos
}
ui-openssh-done-gateways = { $count ->
    [one] { $count } pasarela SSH creada para las cadenas ProxyJump.
   *[other] { $count } pasarelas SSH creadas para las cadenas ProxyJump.
}
ui-openssh-unreadable = No se puede leer el archivo seleccionado: { $detail }
ui-openssh-too-large = El archivo seleccionado supera { $limit } MiB: { $path }
ui-openssh-not-file = La ruta seleccionada no es un archivo normal: { $path }
ui-openssh-insecure = El archivo seleccionado pertenece a otro usuario, u otros pueden escribir en él, y no se lee: { $path }
ui-openssh-empty = El archivo seleccionado no contiene entradas importables.
ui-tree-import-putty = Importar sesiones de PuTTY...
ui-tree-import-citrix = Importar aplicaciones de Citrix
ui-putty-title = Importar sesiones de PuTTY
ui-sessions-summary-invalid = { $total ->
    [one] { $total } candidato
   *[other] { $total } candidatos
} - { $new ->
    [one] { $new } nuevo
   *[other] { $new } nuevos
}, { $duplicate ->
    [one] { $duplicate } duplicado
   *[other] { $duplicate } duplicados
}, { $invalid ->
    [one] { $invalid } no válido
   *[other] { $invalid } no válidos
}
ui-sessions-status-invalid = No válido
ui-sessions-no-host = (sin host)
ui-putty-diag-default = Ajustes predeterminados de PuTTY omitidos: { $session }
ui-putty-diag-not-ssh = Sesión "{ $session }" ignorada porque el protocolo "{ $value }" no es SSH
ui-putty-diag-missing-host = La sesión "{ $session }" no tiene nombre de host y se marcará como no válida
ui-putty-diag-port = La sesión "{ $session }" tiene un puerto no válido "{ $value }"; se usará 22 en su lugar
ui-putty-diag-ppk = La sesión "{ $session }" hace referencia a una clave .ppk conservada sin convertir: { $value }
ui-putty-diag-proxy = La sesión "{ $session }" define ajustes de proxy que se capturaron pero no se asignaron: { $value }
ui-putty-diag-forwards = La sesión "{ $session }" define { $count ->
    [one] { $count } túnel que se capturó pero no se asignó
   *[other] { $count } túneles que se capturaron pero no se asignaron
}
ui-putty-diag-command = La sesión "{ $session }" define un comando de inicio que se capturó pero no se asignó: { $value }
ui-putty-done = { $imported ->
    [one] { $imported } importado
   *[other] { $imported } importados
}, { $duplicates ->
    [one] { $duplicates } omitido
   *[other] { $duplicates } omitidos
} (duplicados), { $invalid ->
    [one] { $invalid } no válido
   *[other] { $invalid } no válidos
}, { $warnings ->
    [one] { $warnings } aviso
   *[other] { $warnings } avisos
}
ui-putty-unreadable = No se pudieron leer las sesiones de PuTTY: { $detail }
ui-putty-empty = No se encontraron sesiones SSH de PuTTY.
ui-tree-import-rdp = Importar archivos RDP...
ui-rdp-title = Importar archivos .rdp
ui-rdp-filter = Archivos de Escritorio remoto
ui-rdp-summary = { $chosen ->
    [one] { $chosen } seleccionado
   *[other] { $chosen } seleccionados
} / { $files ->
    [one] { $files } archivo
   *[other] { $files } archivos
}, { $conflicts ->
    [one] { $conflicts } conflicto
   *[other] { $conflicts } conflictos
}, { $passwords ->
    [one] { $passwords } aviso de contraseña.
   *[other] { $passwords } avisos de contraseña.
}
ui-rdp-unreadable = { $count ->
    [one] No se pudo leer { $count } archivo.
   *[other] No se pudieron leer { $count } archivos.
}
ui-rdp-select-all = Seleccionar todo
ui-rdp-select-none = No seleccionar nada
ui-rdp-apply-all = Aplicar a todos los conflictos:
ui-rdp-column-source = Origen
ui-rdp-column-name = Nombre
ui-rdp-column-host = Host
ui-rdp-column-status = Estado
ui-rdp-column-conflict = Conflicto
ui-rdp-conflict-skip = Omitir
ui-rdp-conflict-replace = Reemplazar
ui-rdp-conflict-rename = Renombrar automáticamente
ui-rdp-status-invalid-address = Falta la dirección de destino RDP o no es válida.
ui-rdp-status-rd-gateway = Pasa por una puerta de enlace de Escritorio remoto, aún no admitido
ui-rdp-status-conflict = Conflicto con { $name }
ui-rdp-status-password = Contraseña no importada
ui-rdp-status-partial = Asignación parcial
ui-rdp-status-nla-off = Desactiva la autenticación a nivel de red (NLA)
ui-rdp-status-reset = Se desactivarán: { $switches }
ui-rdp-status-moved = La dirección cambia: { $from } -> { $to }
ui-rdp-status-clears-password = Se borrará la contraseña guardada aquí
ui-rdp-status-unknown = { $count ->
    [one] { $count } clave desconocida
   *[other] { $count } claves desconocidas
}
ui-rdp-import-button = Importar seleccionados
ui-rdp-rename = { $name } (Importado { $n })
ui-rdp-fallback-name = RDP importado
ui-rdp-done = { $imported ->
    [one] { $imported } importado
   *[other] { $imported } importados
}, { $replaced ->
    [one] { $replaced } reemplazado
   *[other] { $replaced } reemplazados
}, { $renamed ->
    [one] { $renamed } renombrado automáticamente
   *[other] { $renamed } renombrados automáticamente
}, { $skipped ->
    [one] { $skipped } omitido
   *[other] { $skipped } omitidos
}, { $passwords ->
    [one] { $passwords } contraseña ignorada.
   *[other] { $passwords } contraseñas ignoradas.
}
ui-rdp-done-moved = { $profile }: la dirección cambió de { $from } a { $to }.
ui-rdp-done-password-cleared = { $profile }: se borró la contraseña guardada, era para otro servidor, puerto o cuenta. Vuelva a introducirla en los ajustes de la sesión.
ui-rdp-done-password-not-cleared = { $profile }: la sesión ahora apunta a otro servidor, puerto o cuenta, y no se pudo comprobar ni borrar su contraseña guardada. Si hay una, bórrela en los ajustes de la sesión.
ui-rdp-nothing = No se encontraron archivos .rdp válidos para importar.
ui-profile-import-title = Importar perfiles
ui-profile-import-subtitle = { $count ->
    [one] { $count } perfil listo para importar.
   *[other] { $count } perfiles listos para importar.
}
ui-profile-import-summary = { $chosen ->
    [one] { $chosen } perfil seleccionado de { $total }
   *[other] { $chosen } perfiles seleccionados de { $total }
}, { $conflicts ->
    [one] { $conflicts } conflicto
   *[other] { $conflicts } conflictos
}.
ui-profile-import-button = Importar seleccionados
ui-profile-import-source = { $file }#{ $position }
ui-tree-import-known-hosts = Importar hosts SSH de confianza...
ui-hostkeys-title = Importar hosts SSH de confianza
ui-hostkeys-pick-title = Seleccionar archivo known_hosts
ui-hostkeys-summary = { $total ->
    [one] { $total } entrada
   *[other] { $total } entradas
}: { $new ->
    [one] { $new } nueva
   *[other] { $new } nuevas
}, { $existing } ya de confianza, { $conflicts } en conflicto
ui-hostkeys-column-host = Host
ui-hostkeys-column-type = Tipo
ui-hostkeys-column-fingerprint = Huella
ui-hostkeys-column-notes = Notas
ui-hostkeys-status-new = Nuevo
ui-hostkeys-status-existing = Ya es de confianza
ui-hostkeys-status-conflict = Conflicto
ui-hostkeys-status-revoked = Revocada
ui-hostkeys-note-existing = La misma huella ya es de confianza
ui-hostkeys-note-conflict-store = Conflicto con la huella que ya es de confianza
ui-hostkeys-note-conflict-file = Varias huellas distintas para este host en el archivo de origen
ui-hostkeys-note-revoked = Esta clave está revocada: no se importa
ui-hostkeys-diag-hashed = La entrada de known_hosts con hash no es compatible (línea { $line }).
ui-hostkeys-diag-pattern = Patrón de host no compatible en la línea { $line }: { $value }
ui-hostkeys-diag-key-type = Tipo de clave no compatible en la línea { $line }: { $value }
ui-hostkeys-diag-malformed = Línea { $line } mal formada: { $value }
ui-hostkeys-malformed-too-long = línea demasiado larga
ui-hostkeys-malformed-fields = { $count ->
    [one] { $count } campo en lugar de 3
   *[other] { $count } campos en lugar de 3
}
ui-hostkeys-malformed-bad-key = no se puede leer la clave
ui-hostkeys-malformed-marker = marcador desconocido { $marker }
ui-hostkeys-done = { $imported ->
    [one] { $imported } importada
   *[other] { $imported } importadas
}, { $existing ->
    [one] { $existing } omitida (ya de confianza)
   *[other] { $existing } omitidas (ya de confianza)
}, { $conflicts ->
    [one] { $conflicts } omitida (conflicto)
   *[other] { $conflicts } omitidas (conflicto)
}, { $warnings ->
    [one] { $warnings } aviso
   *[other] { $warnings } avisos
}
ui-hostkeys-empty = No se encontraron entradas utilizables en el archivo known_hosts seleccionado.
ui-hostkeys-unreadable = No se pudo leer el archivo: { $detail }
ui-hostkeys-too-large = El archivo es demasiado grande para importar ({ $size } bytes).
ui-hostkeys-undecodable = su marca de orden de bytes no coincide con su contenido
ui-hostkeys-choose-all = Importar todas las claves nuevas
ui-hostkeys-rules-title = Reglas de confianza del archivo
ui-hostkeys-rules-intro = Una autoridad de certificación es una clave que avala servidores: Heimdall acepta los servidores que firmó sin preguntarle. Ninguna está marcada. Las claves revocadas están marcadas: Heimdall las rechaza.
ui-hostkeys-rules-too-many = Este archivo tiene más de { $max } reglas de confianza: no se ofrece ninguna.
ui-hostkeys-rules-unread-revoked = { $count ->
    [one] No se pudo leer { $count } línea @revoked de este archivo: lo que revoca no se rechaza.
   *[other] No se pudieron leer { $count } líneas @revoked de este archivo: lo que revocan no se rechaza.
}
ui-hostkeys-rules-unread-authorities = { $count ->
    [one] No se pudo leer { $count } línea @cert-authority de este archivo y no se ofrece.
   *[other] No se pudieron leer { $count } líneas @cert-authority de este archivo y no se ofrecen.
}
ui-hostkeys-rules-more-revoked = { $count ->
    [one] y { $count } clave revocada más, también importada
   *[other] y { $count } claves revocadas más, también importadas
}
ui-hostkeys-rules-existing = { $count ->
    [one] { $count } clave revocada ya está en sus reglas.
   *[other] { $count } claves revocadas ya están en sus reglas.
}
ui-hostkeys-rule-existing = Ya está en sus reglas
ui-hostkeys-rule-revoked = Revocada: no se puede confiar en ella
ui-hostkeys-rule-key-type = El tipo de clave { $kind } no es compatible: nunca se usaría
ui-hostkeys-rule-small-key = Esta clave RSA tiene menos de 1024 bits: nunca se usaría
ui-hostkeys-rule-warning = Si marca esto, Heimdall aceptará cualquier servidor indicado aquí que esta clave haya firmado, aunque la clave propia del servidor haya cambiado. Compare la huella con la que le dio su administrador. Servidores indicados: { $servers }.
ui-hostkeys-rule-broad = Esto abarca todos los servidores a los que se conecta. Quien tenga esta clave puede hacerse pasar por cualquiera de ellos.
ui-hostkeys-import-and-trust = { $count ->
    [one] Importar y confiar en { $count } autoridad
   *[other] Importar y confiar en { $count } autoridades
}
ui-hostkeys-done-rules = Reglas de confianza añadidas: autoridades de certificación { $authorities }, claves revocadas { $revocations }.
ui-hostkeys-summary-revoked = { $count ->
    [one] { $count } revocada: no se importa
   *[other] { $count } revocadas: no se importan
}
ui-hostkeys-rules-more-unusable = { $count ->
    [one] y { $count } clave revocada más que nunca se usaría
   *[other] y { $count } claves revocadas más que nunca se usarían
}
ui-hostkeys-done-revoked = { $count ->
    [one] { $count } clave omitida (revocada)
   *[other] { $count } claves omitidas (revocadas)
}
ui-hostkeys-done-unwritten = { $count ->
    [one] No se escribió { $count } elemento marcado: revocado, registrado o contradicho desde la vista previa.
   *[other] No se escribieron { $count } elementos marcados: revocados, registrados o contradichos desde la vista previa.
}
ui-hostkeys-rules-failed = No se importó nada: el archivo de reglas de confianza no se puede usar. { $detail }. Si una línea no es válida, corríjala. Apartar el archivo quita también todas las autoridades y todas las claves revocadas que contiene.
ui-hostkeys-keys-not-recorded = Las claves no se registraron. No se pudo leer el archivo: { $detail }
ui-hostkeys-keys-not-recorded-rules = Las claves no se registraron: el archivo de reglas de confianza no se puede usar. { $detail }
ui-hostkeys-keys-not-saved = Las claves no se registraron: { $detail }
ui-hostkeys-keys-partly-recorded = { $count ->
    [one] Se registró { $count } clave antes del fallo, las demás no: { $detail }
   *[other] Se registraron { $count } claves antes del fallo, las demás no: { $detail }
}
ui-trusted-host-keys-import = Importar known_hosts
ui-tree-add-tooltip = Añadir sesión
ui-tree-more-tooltip = Más acciones
ui-tree-tooltip-host = Host: { $host }
ui-tree-tooltip-user = Usuario: { $user }
ui-tree-tooltip-protocol = Protocolo: { $protocol }
ui-profile-protocol-picker-title = Elige un protocolo
ui-profile-protocol-picker-desc = Selecciona el tipo de conexión que quieres configurar.
ui-profile-protocol-rdp-name = Escritorio remoto
ui-profile-protocol-rdp-desc = Sesión de escritorio remoto de Windows
ui-profile-protocol-ssh-name = SSH
ui-profile-protocol-ssh-desc = Terminal de shell seguro
ui-profile-protocol-winrm-name = WinRM
ui-profile-protocol-winrm-desc = Sesión de administración remota de PowerShell
ui-profile-protocol-sftp-name = SFTP
ui-profile-protocol-sftp-desc = Transferencia de archivos segura por SSH
ui-profile-protocol-ftp-name = FTP
ui-profile-protocol-ftp-desc = Transferencia de archivos clásica
ui-profile-port-ftp = Puerto FTP
ui-profile-credentials-ftp = Autenticación FTP
ui-profile-credentials-ftp-desc = Introduce el usuario y la contraseña FTP. Déjalo en blanco para acceso anónimo.
ui-profile-options-ftp = Opciones FTP
ui-profile-options-ftp-desc = Configura el comportamiento de la conexión FTP.
ui-profile-toggle-passive = Modo pasivo (recomendado para redes con cortafuegos)
ui-profile-toggle-ftps = Activar SSL/TLS (FTPS)
ui-profile-protocol-citrix-name = Citrix
ui-profile-protocol-citrix-desc = Aplicación publicada de Citrix Workspace
ui-profile-citrix-title = Citrix Workspace
ui-profile-citrix-desc = Configura la URL de StoreFront y el nombre de la aplicación, o proporciona un archivo ICA directo.
ui-profile-field-storefront-url = URL de StoreFront
ui-profile-field-app-name = Nombre de la aplicación
ui-profile-citrix-advanced-title = Opciones avanzadas de Citrix
ui-profile-citrix-advanced-desc = Ajustes de archivo ICA, modo transparente e inicio de sesión único.
ui-profile-field-ica-file = Ruta del archivo ICA
ui-profile-citrix-hint = Proporciona una URL de StoreFront + nombre de aplicación, o una ruta de archivo ICA directa.
ui-profile-toggle-seamless = Modo transparente
ui-profile-toggle-sso = Usar SSO (Kerberos)
ui-profile-toggle-sso-hint = Usar inicio de sesión único con la identidad Kerberos de Windows actual. Requiere un cliente unido al dominio.
ui-profile-protocol-local-name = Shell local
ui-profile-protocol-local-desc = Sesión de terminal local
ui-profile-section-basics-local-desc = Nombra la sesión como la muestra el árbol.
ui-profile-local-title = Shell local
ui-profile-local-desc = Configura el ejecutable del shell y los argumentos de inicio.
ui-profile-local-executable = Ejecutable
ui-profile-local-default-shell = El shell predeterminado
ui-profile-local-arguments = Argumentos
ui-profile-local-advanced-title = Opciones avanzadas del shell
ui-profile-local-advanced-desc = La carpeta en la que se inicia el shell.
ui-profile-local-working-directory = Directorio de trabajo
ui-profile-local-run-as-admin = Ejecutar como administrador (abre su propia ventana)
ui-profile-local-run-as-admin-hint = Windows pide permisos de administrador y después inicia el shell en una ventana separada, no en una pestaña.
ui-profile-local-run-as-admin-windows-only = Ejecutar como administrador solo está disponible en Windows: aquí este perfil no abre nada.
ui-profile-error-local-arguments = Los argumentos dejan una comilla abierta.
ui-profile-protocol-vnc-name = VNC
ui-profile-protocol-vnc-desc = Compartición de pantalla remota
ui-profile-protocol-telnet-name = Telnet
ui-profile-protocol-telnet-desc = Terminal heredada sin cifrar
ui-profile-protocol-web-name = Web
ui-profile-protocol-web-desc = Consola web (iLO, iDRAC, switch)
ui-profile-port-web = Puerto web
ui-profile-web-address-title = Dirección web
ui-profile-web-address-desc = La dirección se construye con el host y el puerto anteriores, más estos ajustes.
ui-profile-web-use-http = Usar HTTP simple (sin cifrar)
ui-profile-web-http-warning = HTTP simple envía todo en claro, incluida la contraseña de la consola.
ui-profile-field-web-path = Ruta (opcional)
ui-profile-web-path-placeholder = /login.html
ui-profile-web-address-incomplete = Introduzca un nombre de host o una dirección para ver la dirección.
ui-profile-credentials-web = Inicio de sesión HTTP
ui-profile-credentials-web-desc = La cuenta se guarda con el perfil. El navegador pide la contraseña por sí mismo: Heimdall nunca la pone en la dirección.
ui-profile-web-opening-title = Apertura
ui-profile-web-opening-desc = La consola se abre en el navegador predeterminado de este equipo, nunca dentro de Heimdall.
ui-profile-web-password-hint = Heimdall no guarda ninguna contraseña para una consola web: inicie sesión en el navegador.
ui-profile-web-gateway-hint = A través de una puerta de enlace SSH, el navegador abre un túnel de este equipo (una dirección propia en 127.x.x.x, en un puerto elegido por el sistema) en lugar del nombre de la consola: espere un aviso sobre el nombre del certificado, y una consola que redirige a su propio nombre sale del túnel. El túnel permanece abierto en la página Túneles hasta que lo cierre allí o salga de Heimdall.
ui-profile-path-session-web = Consola web en el navegador
ui-profile-path-client-web-tunnel = Túnel local en una dirección propia en 127.x.x.x, en un puerto elegido por el sistema
ui-status-web-opened = Consola web { $name } abierta en el navegador.
ui-status-tool-unknown = La herramienta { $tool } no está disponible en esta versión.
ui-status-tool-pack-off = Las herramientas del paquete { $pack } están desactivadas. Activa el paquete en Configuración, en Paquetes de herramientas.
ui-status-tool-pack-policy = Las herramientas del paquete { $pack } están prohibidas en este equipo por la política de tu organización.
ui-status-web-opened-through = Consola web { $name } abierta en el navegador a través del túnel de la puerta de enlace SSH en el puerto { $port }. El navegador nombra el túnel, no la consola: es de esperar un aviso sobre el nombre del certificado.
ui-status-web-invalid-address = El host, el puerto y la ruta de este perfil no forman una dirección web. Edite el perfil: el campo host solo admite un nombre o una dirección, sin http:// ni ruta.
ui-status-web-not-loopback = El túnel no escuchaba en la dirección de bucle invertido de este equipo: no se abrió el navegador.
ui-status-web-not-started = No se pudo iniciar el navegador: { $reason }
ui-import-dropped-web-external-program = su propio programa de navegador, ahora el navegador predeterminado del sistema
ui-scheduled-refusal-web = es una consola web, abierta en el navegador del sistema
ui-scheduled-refusal-tool = es una herramienta, que se abre en una pestaña: no hay ninguna conexión que programar
ui-profile-protocol-badge = Protocolo
ui-profile-protocol-rdp-badge = RDP
ui-profile-protocol-local-badge = Local
ui-profile-protocol-change-tooltip = Haz clic para cambiar el protocolo
ui-profile-tab-general = General
ui-profile-tab-options = Opciones
ui-profile-tab-network = Red
ui-profile-tab-info = Información
ui-profile-section-basics = Datos básicos de conexión
ui-profile-section-basics-desc = Establece el host de destino y el puerto de servicio que Heimdall debe abrir.
ui-profile-port-rdp = Puerto RDP remoto
ui-profile-port-ssh = Puerto SSH remoto
ui-profile-port-winrm = Puerto WinRM
ui-profile-port-vnc = Puerto VNC
ui-profile-port-telnet = Puerto Telnet
ui-profile-credentials-rdp = Credenciales RDP
ui-profile-credentials-rdp-desc = Credenciales usadas por la sesión de Escritorio remoto una vez completado el enrutamiento.
ui-profile-credentials-ssh = Credenciales SSH
ui-profile-credentials-ssh-desc = Estas credenciales se usan para la propia sesión SSH o SFTP.
ui-profile-credentials-winrm = Credenciales WinRM
ui-profile-credentials-winrm-desc = La administración remota de PowerShell usa la identidad de Windows actual o una credencial almacenada.
ui-profile-credentials-vnc = Autenticación VNC
ui-profile-credentials-vnc-desc = Configura la contraseña VNC para la autenticación.
ui-profile-username-rdp-placeholder = usuario, DOMINIO\usuario, o usuario@dominio
ui-profile-username-vnc-placeholder = opcional: solo para un servidor que pide un nombre de usuario (VeNCrypt Plain, sobre TLS)
ui-profile-field-domain = Dominio de Windows
ui-profile-domain-placeholder = CORP o corp.ejemplo.com
ui-profile-domain-hint = El nombre NetBIOS (CORP) o el dominio DNS (corp.ejemplo.com). Déjalo vacío si el usuario de arriba ya lleva uno.
ui-profile-winrm-identity = Identidad
ui-profile-winrm-identity-current = Identidad de Windows actual
ui-profile-winrm-identity-stored = Credencial almacenada
ui-profile-winrm-password-hint = Deja la contraseña vacía para escribirla en PowerShell al conectar. Una contraseña guardada que el host rechaza no se vuelve a probar hasta que se guarde una nueva.
ui-profile-options-rdp = Opciones de la sesión RDP
ui-profile-options-rdp-desc = Ajustes de pantalla, transporte y modo de sesión para el cliente de Escritorio remoto.
ui-profile-options-vnc = Opciones VNC
ui-profile-options-vnc-desc = Configura el comportamiento de la pantalla VNC.
ui-profile-options-telnet = Opciones Telnet
ui-profile-options-telnet-desc = Ajustes de conexión Telnet.
ui-profile-toggle-clipboard = Redirigir portapapeles
ui-profile-toggle-drives = Redirigir unidades
ui-profile-toggle-nla = Activar autenticación a nivel de red
ui-profile-rdp-follow-defaults = Usar valores predeterminados globales de RDP
ui-profile-rdp-defaults-banner = Este servidor está usando tus valores predeterminados globales de RDP. Desmarca "Usar valores predeterminados globales de RDP" para establecer opciones por servidor.
ui-profile-rdp-defaults-not-in-effect = Las opciones en gris de abajo vienen de los valores predeterminados globales: los valores que se muestran para ellas son los propios de este servidor, no los que están en vigor.
ui-profile-rdp-tab-display-audio = Pantalla y audio
ui-profile-rdp-display-section = Pantalla
ui-profile-rdp-audio-section = Audio
ui-profile-rdp-microphone = Capturar micrófono local
ui-profile-rdp-multi-monitor = Activar el modo multimonitor
ui-profile-rdp-multi-monitor-note = Multimonitor usa las pantallas locales seleccionadas. Los cambios requieren reconexión.
ui-profile-rdp-monitors-title = Monitores seleccionados
ui-profile-rdp-monitors-caption = Elige qué monitores usa la sesión remota. Si no marcas ninguno = todos los monitores.
ui-profile-rdp-monitors-offline-kept = Se conservan los monitores guardados para esta sesión que no están conectados ahora mismo.
ui-profile-rdp-monitor = Monitor { $number }: { $width }x{ $height }
ui-profile-rdp-monitor-primary = { $monitor } (principal)
ui-profile-rdp-monitor-vertical = { $monitor } (vertical)
ui-profile-rdp-tab-devices = Dispositivos
ui-profile-rdp-tab-performance = Rendimiento
ui-profile-rdp-connection-section = Conexión
ui-profile-rdp-bitmap-cache = Mantener la caché de mapas de bits en disco entre sesiones
ui-profile-rdp-compression = Activar compresión RDP
ui-profile-rdp-hardware-acceleration = Usar renderizado acelerado por hardware
ui-profile-rdp-hardware-acceleration-unsupported = Aún no compatible: el cliente integrado no tiene este ajuste y Conexión a Escritorio remoto (mstsc.exe) no lee ninguno en su archivo .rdp.
ui-profile-rdp-disable-udp = Evitar el sondeo de transporte UDP
ui-profile-rdp-tab-behavior = Comportamiento
ui-profile-rdp-security-section = Seguridad
ui-profile-rdp-full-screen = Abrir en pantalla completa
ui-profile-rdp-mstsc-only = Solo cliente externo (mstsc.exe)
ui-settings-rdp-defaults = Valores predeterminados de RDP
ui-settings-rdp-defaults-hint = Las opciones de todo servidor RDP que usa los valores predeterminados globales.
ui-settings-rdp-default-mode = Modo RDP predeterminado
ui-settings-rdp-default-mode-embedded = Incrustado
ui-settings-rdp-default-mode-external = Externo
ui-settings-rdp-default-mode-hint = Incrustado: el cliente RDP se ejecuta dentro de Heimdall. Externo: abre mstsc.exe en una ventana separada.
ui-profile-toggle-admin = Ejecutar como sesión de administrador (/admin)
ui-profile-audio = Modo de audio
ui-profile-audio-off = Desactivado
ui-profile-audio-local = Reproducción local
ui-profile-audio-on-server = Reproducción remota
ui-profile-audio-local-unavailable = Reproducción local no disponible en esta compilación: el cliente integrado no reproduce ningún sonido.
ui-profile-color-depth = Profundidad de color
ui-profile-color-16 = 16 bits
ui-profile-color-24 = 24 bits
ui-profile-color-32 = 32 bits
ui-profile-resolution-title = Perfil de resolución
ui-profile-resolution-desc = Elige cómo dimensiona este servidor la sesión de Escritorio remoto incrustada.
ui-profile-resolution-mode = Modo de resolución
ui-profile-resolution-fit-window = Ajustar a la ventana
ui-profile-resolution-fixed = Fija
ui-profile-resolution-smart-sizing = Ajuste de tamaño inteligente
ui-profile-resolution-presets = Resoluciones habituales
ui-profile-resolution-custom = Personalizada...
ui-profile-resolution-preset = { $width }x{ $height }
ui-profile-resolution-width = Ancho
ui-profile-resolution-height = Alto
ui-profile-resize-delay = Retraso de redimensionado dinámico (ms)
ui-profile-resize-delay-global = { $ms } (predeterminado global)
ui-profile-resolution-scale-fixed = Escalar la resolución fija para ajustarse al panel
ui-profile-resolution-dynamic = Permitir actualizaciones dinámicas de resolución
ui-profile-nla-off-hint = Sin autenticación a nivel de red, no se envía una contraseña guardada: Heimdall la pide.
ui-profile-toggle-use-ssl = Usar SSL
ui-profile-toggle-skip-cert = Omitir la validación de certificados (inseguro)
ui-profile-toggle-view-only = Modo solo visualización (sin entrada de teclado ni ratón)
ui-profile-toggle-no-password = Permitir un servidor que no pide contraseña
ui-profile-toggle-require-tls = Exigir TLS (rechazar un servidor que no cifra)
ui-profile-telnet-warning = Telnet lo envía todo sin cifrar, contraseñas incluidas.
ui-profile-section-organization = Organización
ui-profile-section-organization-desc = Usa metadatos de agrupación para mantener organizada la lista de sesiones.
ui-profile-section-metadata = Metadatos
ui-profile-section-metadata-desc = Etiquetas opcionales y metadatos de activación por LAN para esta sesión.
ui-profile-folder-placeholder = Producción/Bases de datos
ui-profile-browse-button = Examinar...
ui-profile-browse-key-title = Seleccionar clave SSH
ui-profile-browse-key-all = Todos los archivos
ui-profile-browse-key-ppk = Archivos PPK
ui-profile-browse-key-pem = Archivos PEM
ui-profile-folder-hint = Usa / para anidar carpetas: Producción/Bases de datos coloca esta sesión en Bases de datos, dentro de Producción.
ui-profile-error-username-missing = El usuario es obligatorio.
ui-profile-error-domain-invalid = El dominio no puede contener un espacio ni una comilla doble.
ui-profile-error-fixed-width = El ancho fijo RDP debe estar entre { $min } y { $max }.
ui-profile-error-fixed-height = El alto fijo RDP debe estar entre { $min } y { $max }.
ui-profile-error-resize-delay = Deja vacío el retraso de redimensionado RDP para heredar el valor predeterminado global, introduce 0 para desactivar el bloqueo, o introduce un valor entre { $min } y { $max } ms.
ui-profile-error-socks-port = El puerto SOCKS5 debe ser un número de 0 a 65535; 0 desactiva el proxy.
ui-profile-error-proxy-host = El host del proxy debe ser un nombre de host o una dirección, sin espacio, nombre de usuario ni puerto.
ui-profile-error-proxy-host-ascii = Con un proxy de salida, el nombre del servidor debe ser ASCII: escriba un nombre internacional en su forma xn--.
ui-profile-error-proxy-port = El puerto del proxy debe ser un número de 1 a 65535.
ui-profile-error-proxy-username = El nombre de usuario del proxy no debe contener caracteres de control.
ui-proxy-title = Proxy de salida
ui-proxy-desc = Llega al servidor por un proxy HTTP CONNECT o SOCKS. Con uno activado, Heimdall nunca se conecta directamente: un proxy que falla rechaza la conexión.
ui-proxy-type = Tipo de proxy
ui-proxy-type-none = Ninguno (directo)
ui-proxy-type-http = HTTP CONNECT
ui-proxy-type-socks4 = SOCKS4
ui-proxy-type-socks4a = SOCKS4a
ui-proxy-type-socks5 = SOCKS5
ui-proxy-host = Host del proxy
ui-proxy-port = Puerto del proxy
ui-proxy-username = Usuario del proxy
ui-proxy-password = Contraseña del proxy
ui-proxy-password-saved = Contraseña del proxy guardada
ui-proxy-password-clear = Quitar
ui-proxy-hint-gateway = Se usa cuando esta sesión se conecta directamente. Por una pasarela SSH, configure el proxy en la pasarela.
ui-proxy-hint-nested = El proxy de una pasarela se usa cuando es el primer salto. Detrás de otra pasarela, su proxy se ignora.
ui-proxy-hint-socks4 = SOCKS4 solo envía el nombre de usuario, nunca una contraseña. SOCKS4a deja además que el proxy resuelva el nombre del host.
ui-profile-error-remote-bind-port = El puerto remoto debe ser un número de 0 a 65535; 0 desactiva el reenvío.
ui-profile-error-remote-local-port = El puerto local debe ser un número de 0 a 65535; 0 usa el puerto remoto.
ui-profile-error-local-forward = Una regla de reenvío de puerto local no es válida. Formato esperado: puertoLocal:hostRemoto:puertoRemoto.
ui-profile-gateway-routing = Enrutamiento por pasarela
ui-profile-gateway-routing-desc = Usa una pasarela SSH cuando el servidor de destino solo sea accesible a través de un bastión o host de salto.
ui-profile-direct-connect = Conectar directamente sin pasarela SSH
ui-profile-gateway-direct-hint = Está seleccionada la conexión directa. Desmárcala para enrutar esta sesión a través de una pasarela.
ui-profile-gateway-explain-tunnel = El tráfico se enrutará a través de esta pasarela SSH.
ui-profile-tunnel-port-title = Puerto local del túnel
ui-profile-tunnel-port-desc = Heimdall usa este puerto local para llegar al servicio remoto a través del túnel SSH.
ui-profile-tunnel-port-auto-toggle = Elegir el puerto del túnel automáticamente
ui-profile-tunnel-port-manual = Puerto local manual
ui-profile-tunnel-port-auto = Automático ({ $port })
ui-profile-tunnel-port-ssh-hint = Se usa cuando el shell se abre en PuTTY. Un shell o unos archivos en una pestaña no abren ningún puerto: la conexión se queda dentro de Heimdall.
ui-profile-tunnel-port-rdp-hint = Se usa cuando el escritorio se abre en Conexión a Escritorio remoto. Un escritorio en una pestaña no abre ningún puerto: la conexión se queda dentro de Heimdall.
ui-profile-tunnel-port-busy-hint = Si el puerto ya está ocupado al iniciar la sesión, el sistema elige otro.
ui-profile-error-tunnel-port-missing = Introduce un puerto local del túnel o vuelve a Automático.
ui-profile-error-tunnel-port = El puerto local del túnel debe estar entre 1 y 65535.
ui-profile-socks-title = Proxy SOCKS5
ui-dialog-post-connect-title = ¿Ejecutar comandos posteriores a la conexión?
ui-dialog-post-connect-body = { $count ->
    [one] "{ $name }" se importó y ejecutará automáticamente { $count } comando en esta sesión. Continúa solo si confías en este perfil. ¿Ejecutarlo y recordar esta elección?
   *[other] "{ $name }" se importó y ejecutará automáticamente { $count } comandos en esta sesión. Continúa solo si confías en este perfil. ¿Ejecutarlos y recordar esta elección?
}
ui-dialog-post-connect-run = Ejecutar y recordar
ui-dialog-post-connect-skip = Conectar sin ellos
ui-dialog-post-connect-shared-body = { $count ->
    [one] "{ $name }" procede de un archivo compartido que otras personas pueden modificar. Ejecutará automáticamente { $count } comando en esta sesión. Continúa solo si confías en ese archivo: se vuelve a preguntar cada vez que el archivo lo cambia. ¿Ejecutarlo y recordar esta elección?
   *[other] "{ $name }" procede de un archivo compartido que otras personas pueden modificar. Ejecutará automáticamente { $count } comandos en esta sesión. Continúa solo si confías en ese archivo: se vuelve a preguntar cada vez que el archivo los cambia. ¿Ejecutarlos y recordar esta elección?
}
ui-dialog-remote-forward-title = ¿Abrir el reenvío remoto?
ui-dialog-remote-forward-body = El perfil "{ $name }" aún no es de confianza, por ejemplo porque proviene de un archivo. Pide al servidor que abra el puerto { $bind } y envíe cada conexión recibida al puerto { $local } de este equipo. Si lo permites, lo hace ahora y en cada conexión posterior, sin volver a preguntar.
ui-dialog-remote-forward-caution = Permítelo solo si confías en el servidor y en este perfil.
ui-dialog-remote-forward-allow = Permitir y abrir
ui-dialog-remote-forward-decline = Conectar sin él
ui-dialog-post-connect-remote-forward = Reenvío remoto: puerto del servidor { $bind } al puerto local { $local }
ui-dialog-post-connect-remote-forward-note = También pide al servidor que abra ese puerto y envíe cada conexión recibida a este equipo. Permitirlo abre el reenvío ahora y en cada conexión posterior.
ui-profile-toggle-forward-agent = Reenviar agente SSH
ui-profile-ssh-mode = Modo SSH
ui-profile-ssh-mode-embedded = Incrustado (integrado)
ui-profile-ssh-mode-external = Externo (PuTTY)
ui-profile-ssh-mode-external-desc = Abre PuTTY en una ventana separada. PuTTY pide la contraseña por sí mismo.
ui-profile-remote-os = Sistema operativo del extremo remoto
ui-profile-remote-os-auto = Automático
ui-profile-remote-os-windows = Windows
ui-profile-remote-os-linux = Linux
ui-profile-remote-os-hint = Automático conserva la deducción hecha a partir del protocolo (SSH se lee como Linux; RDP, WinRM y un shell local se leen como ejecutándose en Windows). Indique lo que ejecuta el otro extremo cuando la deducción es errónea, por ejemplo Windows para un servidor SSH que ejecuta Windows o Linux para un shell WSL: la biblioteca de comandos ofrecerá entonces los comandos que le convienen.
ui-profile-toggle-x11 = Activar reenvío X11
ui-profile-toggle-x11-hint = Reenvía la pantalla X11 al equipo local para aplicaciones gráficas (indicador -X)
ui-profile-x11-warning = El reenvío X11 permite al host remoto ver la pantalla de este equipo y las teclas pulsadas en sus ventanas. Actívalo solo para un servidor de confianza.
ui-profile-toggle-compression = Activar compresión
ui-profile-options-ssh = Opciones SSH
ui-profile-options-ssh-desc = Modo de sesión e indicadores de funciones SSH usados por la conexión de shell o transferencia de archivos.
ui-post-connect-title = Secuencia posterior a la conexión
ui-post-connect-hint = Estos pasos se ejecutan una vez lista la sesión SSH incrustada. Los retrasos se aplican antes de cada paso.
ui-post-connect-empty = Aún no hay pasos. Añade un paso para enviar comandos automáticamente en cuanto se conecte esta sesión.
ui-post-connect-command = Comando
ui-post-connect-command-placeholder = Comando a enviar, por ejemplo: sudo -i
ui-post-connect-delay = Retraso (ms)
ui-post-connect-on-failure = En caso de fallo
ui-post-connect-failure-continue = Continuar
ui-post-connect-failure-stop = Detener secuencia
ui-post-connect-order-hint = El orden importa. Los retrasos se aplican antes de cada paso activado.
ui-post-connect-add = Añadir
ui-post-connect-remove = Quitar
ui-post-connect-move-up = Subir
ui-post-connect-move-down = Bajar
ui-post-connect-tooltip = { $progress } - { $status } - { $command }
ui-post-connect-running = En ejecución
ui-post-connect-completed = Completado
ui-post-connect-failed = Fallido
ui-post-connect-skipped = Omitido
ui-post-connect-cancelled = Cancelado
ui-profile-socks-desc = Abre un puerto proxy SOCKS5 local: a través de la pasarela si hay una, por la propia conexión del servidor si no. Pon 0 para desactivarlo.
ui-profile-socks-port = Puerto local
ui-profile-socks-off = Desactivado
ui-profile-remote-title = Reenvío de puerto remoto
ui-profile-remote-desc = Abre un puerto en el servidor SSH y reenvía las conexiones a un puerto local. El puerto remoto es obligatorio; deja el puerto local en 0 para usar el mismo valor.
ui-profile-remote-bind-port = Puerto remoto (servidor)
ui-profile-remote-local-port = Puerto local
ui-profile-remote-local-hint = 0 = igual que el puerto remoto
ui-profile-remote-route = servidor:{ $remote } -> local:{ $local }
ui-profile-local-forwards-title = Reenvíos de puertos locales SSH directos (-L)
ui-profile-local-forwards-hint = Una regla por línea: puertoLocal:hostRemoto:puertoRemoto (p. ej. 8080:127.0.0.1:80 o [::1]:8443:db.internal:5432).
ui-profile-local-forwards-invalid = Regla de reenvío local no válida: "{ $line }". Formato esperado: puertoLocal:hostRemoto:puertoRemoto.
ui-profile-gateway-explain-direct = Selecciona una pasarela si el servidor solo es accesible a través de un host de salto SSH.
ui-profile-edit-gateway = Editar credenciales de la pasarela...
ui-gateway-list-empty = No hay pasarelas configuradas
ui-gateway-empty-hint = Añade una pasarela SSH para establecer conexiones seguras con túnel a tus sesiones.
ui-gateway-add = Añadir pasarela
ui-gateway-add-title = Añadir pasarela SSH
ui-gateway-edit-title = Editar pasarela SSH
ui-gateway-field-name = Nombre
ui-gateway-field-host = Host
ui-gateway-field-port = Puerto
ui-gateway-field-username = Usuario
ui-gateway-field-key = Ruta de la clave
ui-gateway-field-password = Contraseña
ui-gateway-password-hint = Usado para la autenticación SSH por contraseña. Déjalo en blanco si usas autenticación solo con clave o agente SSH.
ui-gateway-field-parent = Pasarela principal
ui-gateway-parent-none = Ninguna (conexión directa)
ui-gateway-error-loop = Una pasarela no puede alcanzarse a través de sí misma.
ui-gateway-field-host-key-fingerprint = Huella de la clave de host
ui-gateway-host-key-fingerprint-hint = Se rellena automáticamente tras la primera conexión. Se usa para verificar la identidad del servidor y evitar la suplantación de clave de host.
ui-tree-gateway-via = vía { $name }
ui-tree-gateway-missing = falta la pasarela

ui-tab-menu-disconnect = Desconectar
ui-tab-menu-rename = Renombrar pestaña
ui-tab-menu-reset-title = Restablecer título
ui-tab-menu-fullscreen = Pantalla completa
ui-tab-menu-reconnect = Reconectar sesión
ui-tab-menu-duplicate = Duplicar sesión
ui-tab-menu-detach = Separar a ventana
ui-detach-reattach = Volver a adjuntar a la ventana principal
ui-tab-menu-close-others = Cerrar las demás
ui-tab-menu-close-right = Cerrar las de la derecha
ui-split-merge-with = Fusionar con...
ui-split-horizontal = Horizontal
ui-split-vertical = Vertical
ui-split-unsplit = Quitar división
ui-split-swap-panes = Intercambiar paneles
ui-split-toggle-orientation = Alternar orientación de la división
ui-split-close-secondary = Cerrar panel secundario
ui-split-detach-secondary = Separar panel secundario
ui-split-max-panes-reached = Se alcanzó el número máximo de paneles ({ $max }).
ui-status-detach-split-refused = Una pestaña dividida no se puede mover a su propia ventana. Deshaga primero la división.
ui-split-menu = Dividir...
ui-split-session-tooltip = Dividir vista de sesión
ui-split-palette-hint = Buscar servidor o elegir sesión activa con la que dividir...
ui-split-drop-to-split = Soltar para dividir
ui-tab-drag-detach-hint = Soltar para separar a una ventana
ui-split-open-in-split = Abrir en división
ui-split-open-in-split-disabled = Abre primero una sesión: una división reparte la sesión activa.
ui-dialog-rename-tab-title = Renombrar pestaña
ui-dialog-rename-tab-prompt = Introduce el nuevo nombre de la pestaña:
ui-dialog-close-tabs-title = Cerrar sesiones
ui-dialog-close-tabs-body = Sesiones a cerrar: { $count }. Aún conectadas: { $live }. ¿Continuar?

ui-session-copy-error-button = Copiar error
ui-session-edit-profile-button = Editar perfil
ui-error-report-header = Informe de error { $protocol } de Heimdall
ui-error-report-time = Hora:
ui-error-report-server = Servidor:
ui-error-report-app = Aplicación:
ui-error-report-tunnel = Túnel:
ui-error-report-tunnel-route = a través de { $route }
ui-error-report-tunnel-hops = { $count ->
    [one] a través de { $count } pasarela SSH
   *[other] a través de { $count } pasarelas SSH
}
ui-error-report-session = Sesión:
ui-error-report-session-duration = conectado durante { $duration }
ui-error-report-duration = { $minutes } min { $seconds } s

ui-error-network-refused = Conexión rechazada.
ui-error-network-reset = Conexión reiniciada.
ui-error-network-timed-out = Se agotó el tiempo de conexión. Comprueba que el host es accesible.
ui-error-network-unreachable = El host o la red no son accesibles. Comprueba el DNS y el enrutamiento.
ui-session-closed-reason = Motivo: { $reason }

## Why an RDP server refused a logon or ended a session, as the C# Heimdall says it.
ui-rdp-severity-warning = Advertencia:
ui-rdp-severity-error = Error:
ui-rdp-reason-bad-credentials = No se aceptaron las credenciales. Verifica tu usuario, contraseña y dominio (NetBIOS DOMINIO\usuario o UPN usuario@dominio.com), luego vuelve a conectar.
ui-rdp-reason-password-expired = La contraseña ha caducado y debe cambiarse antes de conectar.
ui-rdp-reason-account-locked-out = La cuenta está bloqueada actualmente. Espere a que termine el bloqueo o pida a su administrador que la desbloquee.
ui-rdp-reason-account-disabled = La cuenta está deshabilitada en el equipo remoto. Pide a tu administrador que la habilite, luego vuelve a intentar conectar.
ui-rdp-reason-account-expired = La cuenta ha caducado. Pida a su administrador que la renueve.
ui-rdp-reason-time-of-day = No se permite iniciar sesión con esta cuenta en este momento. Una restricción de horario de inicio de sesión en la cuenta terminó la sesión.
ui-rdp-reason-no-authority = No se pudo contactar con ninguna autoridad de autenticación para validar la cuenta. El equipo remoto podría haber perdido el contacto con su controlador de dominio.
ui-rdp-reason-clock-skew = Los relojes de este equipo y del equipo remoto están demasiado desfasados para que la autenticación tenga éxito. Corrige la hora del sistema en uno de los dos, luego vuelve a conectar.
ui-rdp-reason-security-error = Un error de seguridad impidió la conexión. El equipo remoto informó de que los datos de seguridad intercambiados durante la conexión no eran válidos.
ui-rdp-reason-admin-disconnect = El equipo remoto terminó la sesión. Un administrador podría haberla finalizado, la conexión pudo fallar mientras se establecía, o un problema de red pudo haberla interrumpido.
ui-rdp-reason-license = Un error de licencias de Escritorio remoto bloqueó la sesión. Contacta con tu administrador; el servidor de licencias podría ser inaccesible o quedarse sin CAL.
ui-rdp-reason-with-severity = { $severity } { $reason }
ui-rdp-severity-notice = Aviso:
ui-rdp-reason-socket-connect-failed = No se pudo conectar con el equipo remoto. Puede estar apagado, fuera de la red, o Escritorio remoto podría estar desactivado.
ui-rdp-reason-dns-lookup-failed = No se pudo resolver el nombre del equipo remoto. Comprueba si hay errores tipográficos en el nombre de host y verifica tus ajustes de DNS o la conexión VPN.
ui-rdp-reason-connection-timeout = Se agotó el tiempo de espera de la conexión. Verifica que el host remoto sea accesible y que ningún cortafuegos bloquee el puerto de Escritorio remoto (predeterminado 3389).
ui-rdp-reason-socket-closed = Se perdió la conexión de red. Comprueba tu conexión de red o VPN e intenta reconectar.
ui-rdp-reason-connect-timeout = Se agotó el tiempo de espera de la conexión al iniciar la sesión. El equipo remoto no respondió. Comprueba el host y la red, luego vuelve a conectar.
ui-rdp-reason-nla-not-supported = El equipo remoto requiere autenticación a nivel de red, que esta conexión no está usando. Activa NLA en el perfil del servidor, o pregunta a tu administrador si el equipo remoto puede aceptar conexiones sin ella.
ui-rdp-reason-gateway-target-unreachable = La pasarela no pudo alcanzar { $target }. El host de destino o su puerto RDP no son accesibles desde la pasarela SSH.
ui-failure-details-header = Detalles de diagnóstico
ui-failure-details-stage = Etapa
ui-failure-details-code = Código
ui-failure-details-detail = Detalle
ui-failure-details-line = { $label }: { $value }
ui-rdp-stage-tunnel = Túnel RDP
ui-rdp-stage-connection = Conexión RDP
ui-rdp-stage-negotiation = Negociación de seguridad
ui-rdp-stage-certificate = TLS y certificado del servidor
ui-rdp-stage-authentication = Autenticación a nivel de red
ui-rdp-stage-disconnect = Desconexión RDP
ui-rdp-certificate-refused = Conexión cancelada: no aprobaste el certificado que presentó este servidor.

ui-session-reconnecting = Reconectando (intento { $attempt }/{ $max })...
ui-session-reconnecting-in = en { $seconds }s
ui-session-reconnecting-cancel = Cancelar

ui-folder-connect-all = Conectar todo ({ $count })
ui-folder-new = Nueva carpeta
ui-folder-sort = Ordenar de la A a la Z
ui-folder-sort-top-level = Ordenar las carpetas de primer nivel de la A a la Z
ui-folder-rename = Renombrar
ui-folder-move-to = Mover a
ui-folder-move-top = Nivel superior
ui-folder-delete = Eliminar carpeta
ui-folder-new-title = Nueva carpeta
ui-folder-rename-title = Renombrar carpeta
ui-folder-name-field = Nombre de la carpeta:
ui-folder-error-collision = Ya existe una carpeta con este nombre en el mismo nivel.
ui-folder-error-invalid = Un nombre de carpeta no puede estar vacío ni contener "/".
ui-folder-delete-body = ¿Eliminar la carpeta "{ $name }"? Entradas afectadas en esta carpeta y sus subcarpetas, incluidas las ocultas por el filtro actual: { $count }. Todas se moverán a "(Sin carpeta)".
ui-folder-connect-all-title = Conectar todo
ui-folder-connect-all-body = ¿Conectar a las { $count } sesiones de esta carpeta?
ui-folder-connect-all-confirm = Conectar

ui-tree-rename = Renombrar
ui-tree-rename-title = Cambiar nombre de la sesión
ui-tree-move-to-folder = Mover a carpeta

ui-selection-count = { $count } elementos seleccionados
ui-selection-connect = Conectar seleccionados ({ $count })
ui-selection-duplicate = Duplicar seleccionados
ui-selection-delete = Eliminar seleccionados ({ $count })
ui-dialog-delete-selection-title = Eliminar elementos seleccionados
ui-dialog-delete-selection-body = ¿Seguro que quieres eliminar { $count ->
    [one] { $count } elemento seleccionado
   *[other] { $count } elementos seleccionados
}?

ui-palette-placeholder = Buscar host, IP o herramienta... (Ctrl+K)
ui-palette-ssh-to = [SSH] Conectar a { $target }
ui-palette-rdp-to = [RDP] Conectar a { $target }
ui-palette-quick-connect = Conexión rápida
ui-palette-nothing = No se encontraron resultados. Prueba con un host, ssh usuario@host o tools.
ui-palette-mode-split = Modo dividido
ui-palette-hints = Intro = abrir · Ctrl+Intro = dividir · tools = herramientas · ping 1.1.1.1 = lanzar · Esc = cerrar
ui-palette-servers = Servidores
ui-palette-active-sessions = Sesiones activas
ui-palette-recent-tools = Herramientas recientes
ui-palette-tools = Herramientas
ui-palette-merge-session = ↔ { $title }
ui-palette-merge-detail = Sesión activa: fusionar sin reconectar
ui-palette-account = · { $account }
ui-palette-tool-badge = TOOL

ui-status-ready = Listo. Selecciona una sesión o abre una herramienta para empezar.
ui-status-connected = Conectado a: { $name }
ui-status-connected-short = Conectado
ui-status-state = { $name }: { $state }
ui-status-connecting = Conectando...
ui-status-reconnecting = Reconectando...
ui-status-disconnected = Desconectado
ui-status-error = Error
ui-status-copied = Copiado al portapapeles: { $text }
ui-status-report-now = Ahora: { $text }
ui-status-report-line = { $time } { $text }
ui-status-folder-created = Carpeta "{ $path }" creada.
ui-status-sessions = { $count ->
    [one] { $count } sesión
   *[other] { $count } sesiones
}
ui-status-sessions-filtered = { $shown } de { $count ->
    [one] { $count } sesión
   *[other] { $count } sesiones
}
ui-status-separator = {" | "}

ui-find-placeholder = Buscar...
ui-find-previous = ▲
ui-find-next = ▼
ui-find-close = ✕
ui-find-nothing = No coincide

ui-settings-terminal = Apariencia de la terminal
ui-settings-color-scheme = Esquema de color
ui-settings-minimum-contrast = Contraste mínimo
ui-settings-minimum-contrast-off = Desactivado
ui-settings-minimum-contrast-low = 3:1 (texto grande)
ui-settings-minimum-contrast-standard = 4,5:1
ui-settings-minimum-contrast-high = 7:1 (estricto)
ui-settings-lines-unit = líneas
ui-settings-terminal-scrollback = Historial de desplazamiento
ui-settings-terminal-scrollback-hint = Cada pestaña usa memoria a medida que se llena su historial: en un terminal de 200 columnas, hasta unos 48 MB con 10 000 líneas y 480 MB con 100 000.
ui-settings-terminal-scrollback-refused = El historial de la terminal debe estar entre { $min } y { $max } líneas.
ui-settings-terminal-osc52-write = Permitir que los programas del terminal escriban en el portapapeles (OSC 52)
ui-settings-terminal-osc52-write-hint = Un programa de un terminal, incluso en un servidor, puede entonces reemplazar lo que está a punto de pegar. La lectura del portapapeles sigue bloqueada.
ui-settings-terminal-copy-on-select = Copiar el texto en cuanto se selecciona
ui-settings-terminal-copy-on-select-hint = Si se desactiva, el clic derecho o Ctrl+C copian su selección visible (no un resultado de búsqueda) y después la quitan. Sin ella, el clic derecho pega y Ctrl+C llega al shell.

## Terminal highlight rules in the Settings page, as the C# "Highlight rules" of its Terminal card.
ui-settings-terminal-highlights = Resaltar palabras clave de registros en los terminales
ui-settings-terminal-highlights-hint = Dibuja en color el texto que coincide con una regla de abajo. Solo cambia lo que se muestra: la sesión, su transcripción y lo que copia conservan el texto tal como se envió. Los programas de pantalla completa se dejan como se dibujan.
ui-terminal-highlight-title = Reglas de resaltado
ui-terminal-highlight-description = Cuando varias reglas coinciden con un fragmento de texto, gana la coincidencia que empieza primero y, en caso de empate, la regla más alta de la lista. Como máximo { $max } reglas; cada patrón es una expresión regular, aplicada a una línea de la pantalla cada vez.
ui-terminal-highlight-name = Nombre
ui-terminal-highlight-pattern = Patrón (expresión regular)
ui-terminal-highlight-add = Añadir regla
ui-terminal-highlight-remove = Quitar
ui-terminal-highlight-up = Subir
ui-terminal-highlight-down = Bajar
ui-terminal-highlight-reset = Restablecer las reglas predeterminadas
ui-terminal-highlight-max-rules = Como máximo { $max } reglas de resaltado.
ui-terminal-highlight-pattern-required = El patrón es obligatorio.
ui-terminal-highlight-pattern-too-long = El patrón no puede superar { $max } caracteres.
ui-terminal-highlight-pattern-invalid = Patrón no válido: { $reason }
ui-terminal-highlight-name-too-long = El nombre no puede superar { $max } caracteres.
ui-terminal-highlight-color-red = Rojo
ui-terminal-highlight-color-yellow = Amarillo
ui-terminal-highlight-color-green = Verde
ui-terminal-highlight-color-cyan = Cian
ui-terminal-highlight-color-magenta = Magenta
ui-terminal-highlight-color-blue = Azul
ui-settings-appearance = Apariencia
ui-vault-problem-locked-out = Demasiados intentos incorrectos. Inténtalo de nuevo en { $minutes ->
    [one] { $minutes } minuto.
   *[other] { $minutes } minutos.
}
ui-settings-language = Idioma
ui-settings-language-en = Inglés
ui-settings-language-fr = Français
ui-settings-language-es = Español
ui-settings-theme = Tema
ui-theme-dracula = Dracula
ui-theme-drakul = Drakul
ui-theme-striga = Striga
ui-theme-cinder = Cinder
ui-theme-bracken = Bracken
ui-theme-tarn = Tarn
ui-theme-mortis = Mortis
ui-theme-slate = Slate
ui-theme-magellan = Magellan
ui-theme-voivode = Voivode
ui-theme-carmilla = Carmilla
ui-theme-whitby = Whitby
ui-theme-vesper = Vesper
ui-theme-parchment = Parchment
ui-theme-folio = Folio
ui-theme-wormwood = Wormwood
ui-theme-sconce = Sconce
ui-theme-high-contrast = Alto contraste
ui-settings-accent = Acento
ui-accent-default = Predeterminado
ui-accent-blue = Azul
ui-accent-cyan = Cian
ui-accent-green = Verde
ui-accent-orange = Naranja
ui-accent-pink = Rosa
ui-accent-purple = Morado
ui-accent-red = Rojo
ui-accent-yellow = Amarillo
ui-settings-font-size = Tamaño de fuente
ui-settings-font-size-unit = px
ui-settings-font-size-refused = El tamaño de fuente de la terminal debe estar entre { $min } y { $max }.
ui-settings-font-family = Familia de fuente
ui-settings-font-family-missing = { $family } no está instalada en este equipo: la terminal usa { $fallback }.
ui-scheme-default = Predeterminado
ui-scheme-dracula = Dracula
ui-scheme-solarized-dark = Solarized oscuro
ui-scheme-monokai = Monokai
ui-scheme-nord = Nord

ui-tab-menu-start-transcript = Iniciar transcripción
ui-tab-menu-stop-transcript = Detener transcripción
ui-tab-recording = REC
ui-tab-recording-tooltip = Se está grabando la salida de la sesión
ui-status-transcript-started = Transcripción iniciada: { $path }
ui-status-transcript-stopped = Transcripción detenida
ui-status-transcript-failed = No se pudo escribir la transcripción y se detuvo: { $reason }
ui-transcript-header = ===== Sesión iniciada { $started } | { $protocol } | host { $host } | { $title } =====
ui-transcript-footer = ===== Sesión finalizada { $ended } | duración { $duration } =====

## Grabación de sesión (.cast), como el grabador asciinema del C#.
ui-tab-menu-start-cast = Grabar la sesión (.cast)
ui-tab-menu-stop-cast = Detener la grabación y exportar...
ui-tab-menu-stop-cast-capped = Grabación detenida en su límite de tamaño: exportar...
ui-tab-menu-export-cast = Exportar la última grabación...
ui-cast-export-title = ¿Enmascarar los secretos de la grabación .cast?
ui-cast-export-message = ¿Exportar la grabación asciinema (.cast) con los secretos detectados (tokens, contraseñas, claves privadas) enmascarados, o sin enmascarar? Cancelar o Esc descarta la grabación sin exportarla.
ui-cast-export-message-kept = ¿Exportar la última grabación asciinema (.cast) con los secretos detectados (tokens, contraseñas, claves privadas) enmascarados, o sin enmascarar? Cancelar o Esc conserva la grabación para exportarla más tarde.
ui-cast-export-best-effort = Lo que usted escribe no se graba como tal, pero todo lo que muestra el shell sí, incluido el eco de lo que escribe. El enmascarado es de mejor esfuerzo y trabaja sobre la salida bruta: un secreto de una forma que ninguna regla conoce, o cortado por códigos de control de pantalla, no se enmascara. Lea un archivo enmascarado antes de compartirlo.
ui-cast-export-truncated = La grabación alcanzó su límite de tamaño y se detiene en ese punto.
ui-cast-export-working = Preparando la grabación...
ui-cast-export-mask = Enmascarar secretos
ui-cast-export-unmasked = Exportar sin enmascarar
ui-cast-export-save-title = Guardar la grabación
ui-cast-export-filter = asciinema v2 (*.cast)
ui-status-cast-started = Grabando la sesión (.cast)...
ui-status-cast-empty = La grabación estaba vacía, por lo que no se conservó.
ui-status-cast-kept = Se conservó la grabación de { $name }. Use "Exportar la última grabación" en el menú de una pestaña.
ui-status-cast-cap = La grabación alcanzó su límite de tamaño y no toma nada más. Deténgala para exportar lo que contiene.
ui-status-cast-saved = Grabación guardada en { $path } ({ $events ->
    [one] { $events } evento
   *[other] { $events } eventos
}).
ui-status-cast-cancelled = Exportación cancelada; la última grabación sigue conservada.
ui-status-cast-refused = Exportación rechazada: la regla de enmascarado "{ $rule }" tardó demasiado. No se escribió nada y la grabación se conserva.
ui-status-cast-too-large = La grabación es demasiado larga para enmascararla, así que no se escribió nada. Se conserva: expórtela sin enmascarar si lo acepta.
ui-status-cast-failed = No se pudo guardar la grabación: { $reason }. Se conserva.
ui-status-cast-not-prepared = No se pudo preparar la grabación. Se conserva.
ui-transcript-dropped = [... { $count } caracteres de salida no registrados: no se pudo escribir en la carpeta de registros ...]
ui-settings-session-logging = Registro de sesión
ui-settings-ssh-auto-reconnect = Reconexión automática SSH
ui-settings-ssh-auto-reconnect-description = Reintentar automáticamente una sesión SSH que se desconecta de forma inesperada. Desactivado de forma predeterminada.
ui-settings-ssh-auto-reconnect-enable = Activar reconexión automática limitada
ui-settings-ssh-auto-reconnect-attempts = Intentos máximos antes de pasar a reconexión manual
ui-settings-session-log-directory = Directorio de registro de sesiones:
ui-settings-session-log-directory-hint = Carpeta de los registros de sesión, relativa a la carpeta de configuración salvo si es absoluta. Pulsa Intro para aplicar.
ui-settings-browse-log-directory-title = Seleccionar carpeta de registro de sesión
ui-settings-session-log-retention = Eliminar transcripciones con más de
ui-settings-days-unit = días
ui-settings-minutes-unit = min
ui-settings-session-log-retention-hint = 0 conserva todas las transcripciones. Solo se eliminan las transcripciones de sesión; los registros de eventos y de operaciones de archivos se conservan.
ui-settings-session-log-retention-refused = La retención de transcripciones debe ser 0 (conservar todo) o estar entre { $min } y { $max } días.

ui-broadcast-button = DIFUSIÓN
ui-broadcast-toggle-tooltip = Activar/desactivar la difusión (enviar a todos los terminales), Ctrl+Alt+B
ui-broadcast-on = Modo difusión ACTIVADO - { $scope }
ui-broadcast-off = Modo difusión DESACTIVADO
ui-broadcast-scope-current = Pestaña actual
ui-broadcast-scope-all = Todas las pestañas
ui-broadcast-scope-selected = Pestañas seleccionadas ({ $count })
ui-broadcast-scope-status = Ámbito de difusión: { $scope }
ui-broadcast-scope-tooltip = Alcance de la difusión (clic para pasar de la pestaña actual a todas las pestañas y a las pestañas marcadas)
ui-broadcast-target-on = ◉
ui-broadcast-target-off = ○
ui-broadcast-target-tooltip = Enviar la entrada de difusión a esta sesión (destino de difusión)
ui-dialog-broadcast-title = ¿Difundir a todas las pestañas?
ui-dialog-broadcast-body = Lo que escribas se enviará a los paneles de terminal de todas las pestañas abiertas, incluidas las que se ejecutan en segundo plano. ¿Continuar?
ui-dialog-broadcast-confirm = Difundir

ui-files-go-tooltip = Ir a la ruta

ui-files-column-name = Nombre
ui-files-column-size = Tamaño
ui-files-column-modified = Modificado
ui-files-column-permissions = Permisos
ui-files-column-owner = Propietario
ui-files-sorted-ascending = { $column } ▲
ui-files-sorted-descending = { $column } ▼

ui-files-menu-open = Abrir
ui-files-menu-download = Descargar
ui-files-menu-upload = Enviar
ui-files-menu-rename = Renombrar
ui-files-menu-delete = Eliminar
ui-files-menu-copy-path = Copiar ruta
ui-files-menu-new-folder = Nueva carpeta
ui-files-menu-refresh = Actualizar

ui-files-menu-permissions = Cambiar permisos...
ui-files-menu-properties = Propiedades
ui-dialog-permissions-title = Cambiar permisos
ui-dialog-permissions-label = Permisos (octal, por ejemplo 755):
ui-dialog-permissions-placeholder = 755
ui-dialog-permissions-confirm = Aplicar
ui-files-error-invalid-permissions = Los permisos son de uno a cuatro dígitos octales, como 755 o 4755.
ui-files-properties-title = Propiedades - { $name }
ui-files-properties-name = Nombre:
ui-files-properties-type = Tipo:
ui-files-properties-size = Tamaño:
ui-files-properties-modified = Modificado:
ui-files-properties-permissions = Permisos:
ui-files-properties-owner = Propietario:
ui-files-properties-group = Grupo:
ui-files-properties-path = Ruta:
ui-files-properties-created = Creado:
ui-files-properties-accessed = Accedido:
ui-files-properties-attributes = Atributos:
ui-files-properties-link-target = Destino del enlace:
ui-files-attribute-read-only = Solo lectura
ui-files-attribute-hidden = Oculto
ui-files-attribute-normal = Normal
ui-files-type-file = Archivo
ui-files-type-directory = Directorio
ui-files-type-link = Enlace simbólico
ui-files-type-other = Tipo desconocido

ui-files-selected-count = { $count ->
    [one] { $count } seleccionado
   *[other] { $count } seleccionados
}
ui-dialog-delete-many-body = ¿Eliminar { $count } elementos? Las carpetas se eliminan con todo su contenido. Esto no se puede deshacer.

ui-files-bookmark-button = Marcar esta ruta
ui-files-bookmarks-empty = No hay marcadores guardados
ui-files-bookmark-added = Marcador añadido: { $path }
ui-files-bookmark-not-saved = No se pudo escribir el archivo de marcadores, así que el cambio del marcador no se guardó.

ui-files-filter-placeholder = Filtrar archivos...
ui-files-hidden-toggle = .*
ui-files-hidden-tooltip = Mostrar archivos ocultos
ui-files-local-toggle = Archivos locales
ui-files-local-toggle-tooltip = Mostrar los archivos de este equipo junto a los del servidor
ui-files-sudo-toggle = sudo
ui-files-sudo-tooltip = Explorar como root (sudo)
ui-files-follow-toggle = dir. act.
ui-files-follow-tooltip = Seguir el directorio de la terminal SSH
ui-files-follow-local-tooltip = Seguir el directorio de la terminal
ui-files-sudo-on = Modo sudo activado: explorando como root
ui-files-sudo-off = Modo sudo desactivado
ui-files-item-count = { $count ->
    [one] { $count } elemento
   *[other] { $count } elementos
}
ui-files-item-count-filtered = { $count ->
    [one] { $shown }/{ $count } elemento
   *[other] { $shown }/{ $count } elementos
}
ui-files-hidden-unsafe = { $count ->
    [one] { $count } elemento oculto: su nombre no es seguro de usar aquí
   *[other] { $count } elementos ocultos: sus nombres no son seguros de usar aquí
}
ui-files-hidden-unsafe-terminal = { $count ->
    [one] { $count } elemento oculto: su nombre no es seguro de usar aquí; usa el terminal
   *[other] { $count } elementos ocultos: sus nombres no son seguros de usar aquí; usa el terminal
}
ui-files-unread-lines = { $count ->
    [one] { $count } línea del listado no se pudo leer
   *[other] { $count } líneas del listado no se pudieron leer
}

## Files dragged from Explorer over a Files tab, as the C# `DescribeExternalDrop`.
ui-files-drop-items = { $count ->
    [one] { $count } elemento
   *[other] { $count } elementos
}
ui-files-drop-overlay-target = Subir { $items } a { $folder }
ui-files-drop-overlay-queued = Añadir { $items } a la cola hacia { $folder }

## Files dropped on a SSH terminal, uploaded by SFTP.
ui-terminal-drop-title = Subir archivos por SFTP
ui-terminal-drop-body = ¿Subir { $items } ({ $names }) al directorio remoto { $folder }?
ui-terminal-drop-no-profile = No se pueden subir los archivos: no se encontró un perfil SSH para esta sesión.
ui-terminal-drop-lost = Subida cancelada: la sesión ya no está conectada.
ui-terminal-drop-locked = Subida cancelada: el espacio de trabajo se ha bloqueado.
ui-save-dropped-by-lock = El espacio de trabajo se ha bloqueado: no se ha guardado nada. Vuelva a guardar.
ui-terminal-drop-tab-closed = Subida cancelada: se ha cerrado la pestaña de archivos.
ui-terminal-drop-no-user = No se pueden subir los archivos: el perfil SSH no tiene nombre de usuario.
ui-terminal-drop-profile-changed = No se pueden subir los archivos: el perfil SSH ha cambiado desde que se abrió la sesión.
ui-terminal-drop-connect-failed = Subida cancelada: no se pudo conectar con el servidor.

ui-trusted-host-keys-title = Claves de host de confianza
ui-trusted-host-keys-hint = Revisa las claves de host SSH en las que Heimdall confía para futuras conexiones.
ui-settings-sync-known-hosts = Importar el archivo known_hosts de OpenSSH al iniciar
ui-settings-sync-known-hosts-hint = Cada vez que Heimdall se inicia, las claves de host del archivo .ssh/known_hosts de tu usuario se añaden a esta lista. Una clave distinta de otra ya aprobada aquí no se reemplaza.
ui-trusted-host-keys-search = Buscar hosts de confianza
ui-trusted-host-keys-host = Host:Puerto
ui-trusted-host-keys-algorithm = Algoritmo
ui-trusted-host-keys-fingerprint = Huella
ui-trusted-host-keys-source = Origen
ui-trusted-host-keys-first-seen = Visto por primera vez
ui-trusted-host-keys-last-seen = Visto por última vez
ui-trusted-host-keys-source-user = Confirmado por el usuario
ui-trusted-host-keys-source-imported = known_hosts importado
ui-trusted-host-keys-source-unknown = Desconocido
ui-trusted-host-keys-date-unknown = Desconocida
ui-trusted-host-keys-details = Detalles
ui-trusted-host-keys-copy = Copiar huella
ui-trusted-host-keys-remove = Quitar
ui-trusted-host-keys-empty-title = No hay claves de host de confianza
ui-trusted-host-keys-empty-body = Conéctate primero a un servidor: se pregunta por su clave y luego aparece aquí.
ui-trusted-host-key-details-title = Detalles de la clave de host de confianza
ui-trusted-host-key-details-public-key = Blob de la clave pública
ui-trusted-host-key-details-public-key-unavailable = (no disponible: vuelve a conectar para capturarla)
ui-trusted-host-key-details-close = Cerrar
ui-trusted-certificates-title = Certificados RDP de confianza
ui-trusted-certificates-hint = Certificados aceptados para un escritorio remoto, conservados entre reinicios. Olvidar uno lo quita de la lista de confianza de su servidor.
ui-trusted-certificates-search = Buscar por servidor o huella
ui-trusted-certificates-server = Servidor
ui-trusted-certificates-fingerprint = Huella
ui-trusted-certificates-thumbprint = Certificado: { $thumbprint }
ui-trusted-certificates-subject = Sujeto
ui-trusted-certificates-issuer = Emisor
ui-trusted-certificates-trusted = De confianza desde
ui-trusted-certificates-forget = Olvidar
ui-trusted-certificates-forget-server = Olvidar el servidor
ui-trusted-certificates-empty-title = No hay certificados RDP de confianza
ui-trusted-certificates-empty-body = Aquí se listan los certificados que aceptas al conectar a un escritorio remoto, y pueden revocarse desde aquí.
ui-trusted-ftps-certificates-title = Certificados FTPS de confianza
ui-trusted-ftps-certificates-hint = Certificados aceptados para un servidor FTPS, conservados entre reinicios. Olvidar uno lo quita de la lista de confianza de su servidor.
ui-trusted-ftps-certificates-empty-title = No hay certificados FTPS de confianza
ui-trusted-ftps-certificates-empty-body = Aquí se listan los certificados que aceptas al conectar a un servidor FTPS, y pueden revocarse desde aquí.
ui-trusted-vnc-certificates-title = Certificados VNC de confianza
ui-trusted-vnc-certificates-hint = Certificados aceptados para un servidor VNC que cifra con TLS, conservados entre reinicios. Mientras uno sea de confianza, su servidor debe seguir usando TLS. Olvidar uno lo quita de la lista de confianza de su servidor.
ui-trusted-vnc-certificates-empty-title = No hay certificados VNC de confianza
ui-trusted-vnc-certificates-empty-body = Aquí se listan los certificados que aceptas al conectar a un servidor VNC sobre TLS, y pueden revocarse desde aquí.
ui-trusted-keys-unreadable = No se pudieron leer todas las claves de confianza: { $detail }
ui-trust-rules-title = Autoridades de certificación y claves revocadas
ui-trust-rules-hint = Una autoridad avala servidores, así no se le pregunta por cada uno. Una clave revocada se rechaza para los servidores indicados.
ui-trust-rules-authority = Autoridad de certificación para { $servers }
ui-trust-rules-revoked = Clave revocada para { $servers }
ui-trust-rules-every-server = todos los servidores (*)
ui-trust-rules-hidden-server = un servidor, cuyo nombre está oculto en el archivo
ui-trust-rules-authority-also-revoked = Su clave también está revocada: no se confía en ella para los servidores que esa revocación indica.
ui-trust-rules-more = { $count ->
    [one] { $count } clave revocada más
   *[other] { $count } claves revocadas más
}
ui-trust-rules-empty-title = No hay ninguna autoridad de confianza ni ninguna clave revocada
ui-trust-rules-empty-body = La mayoría de las personas no necesita ninguna: si su empresa firma las claves de sus servidores, importe el archivo known_hosts que le entregó, el que contiene una línea que empieza por @cert-authority.
ui-trust-rules-authorities-not-imported = { $count ->
    [one] ~/.ssh/known_hosts nombra { $count } autoridad de certificación que no se importó. Para revisarla, use "Importar known_hosts" y elija ese archivo.
   *[other] ~/.ssh/known_hosts nombra { $count } autoridades de certificación que no se importaron. Para revisarlas, use "Importar known_hosts" y elija ese archivo.
}
ui-dialog-remove-authority-title = ¿Dejar de confiar en esta autoridad?
ui-dialog-remove-revocation-title = ¿Dejar de rechazar esta clave?
ui-dialog-remove-authority-body = Heimdall volverá a comprobar la clave propia de cada servidor y le preguntará por los que no conozca. Las sesiones abiertas siguen abiertas.
ui-dialog-remove-authority-servers = Avala estos servidores:
ui-dialog-remove-authority-still = Otra regla sigue confiando en esta autoridad para { $servers }.
ui-dialog-remove-revocation-body = Se podrá volver a confiar en un servidor que use esta clave, sin preguntar si su clave sigue en su lista.
ui-dialog-remove-revocation-servers = Estaba marcada como no segura para estos servidores:
ui-dialog-remove-rule-every-server = Esta regla abarca todos los servidores.
ui-dialog-remove-fingerprint = Huella: { $fingerprint }
ui-dialog-remove-revocation-authority = Se volverá a confiar en la autoridad de certificación que tiene la misma clave.
ui-dialog-remove-revocation-returns = Si la línea sigue en ~/.ssh/known_hosts, esta regla volverá en el próximo inicio: bórrela allí también.
ui-dialog-forget-host-key-title = Quitar clave de host de confianza
ui-dialog-forget-host-key-body = ¿Quitar la clave de host de confianza de { $server }?
ui-dialog-forget-host-key-fingerprint = Huella: { $fingerprint }
ui-dialog-forget-host-key-consequence = Quitar esta clave de host de confianza obligará a verificarla de nuevo en la próxima conexión a { $server }.
ui-dialog-forget-host-key-confirm = Quitar
ui-dialog-forget-certificate-title = ¿Olvidar este certificado?
ui-dialog-forget-certificate-body = Heimdall olvidará el certificado { $fingerprint } de { $server }. Solo afecta a ese certificado; cualquier otro certificado de confianza para el mismo servidor lo sigue siendo.
ui-dialog-forget-certificate-keep = Mantener
ui-dialog-forget-certificate-confirm = Olvidar
ui-dialog-forget-server-certificates-title = ¿Olvidar los certificados de este servidor?
ui-dialog-forget-server-certificates-body = { $count ->
    [one] Heimdall olvidará { $count } certificado de confianza para { $server }. La próxima conexión a este servidor volverá a preguntar.
   *[other] Heimdall olvidará los { $count } certificados de confianza para { $server }. La próxima conexión a este servidor volverá a preguntar.
}
ui-status-fingerprint-copied = Huella completa copiada para { $server }.
ui-status-host-key-removed = Clave de host de confianza quitada para { $server }.
ui-status-certificate-forgotten = Certificado olvidado para { $server }.
ui-status-server-certificates-forgotten = Todos los certificados olvidados para { $server }.

## Tunnels opened by hand, as the C# "New tunnel" dialog and tunnels panel say them.
ui-tunnel-new-title = Nuevo túnel
ui-tunnel-new-description = Crea un reenvío de puerto local limitado a la sesión a través de una de tus pasarelas SSH configuradas.
ui-tunnel-gateway-label = Pasarela
ui-tunnel-remote-host-label = Host remoto
ui-tunnel-remote-port-label = Puerto remoto
ui-tunnel-local-port-label = Puerto local
ui-tunnel-label-label = Etiqueta (opcional)
ui-tunnel-open-button = Abrir túnel
ui-tunnel-no-gateways = No hay ninguna pasarela SSH configurada. Añade una en Ajustes antes de crear un túnel.
ui-tunnel-problem-gateway = La pasarela es obligatoria.
ui-tunnel-problem-remote-host = El host remoto es obligatorio.
ui-tunnel-problem-remote-host-invalid = El host remoto debe ser un nombre de host o una dirección IP, sin puerto.
ui-tunnel-problem-remote-port = El puerto remoto debe estar entre { $min } y { $max }.
ui-tunnel-problem-local-port = El puerto local debe estar entre { $min } y { $max }.
ui-tunnel-problem-local-port-in-use = El puerto local { $port } ya lo está usando un túnel activo.
ui-tunnel-problem-remote-port-in-use = El puerto remoto { $port } ya lo está usando un túnel activo.
ui-tunnel-opened = Túnel abierto en el puerto local { $port } → { $host }:{ $remote }.
ui-tunnel-proxy-opened = Proxy SOCKS5 abierto en 127.0.0.1:{ $port }
ui-tunnel-remote-opened = Túnel inverso abierto: remoto:{ $remote } → 127.0.0.1:{ $local }
ui-tunnel-failed = Falló la creación del túnel: { $reason }
ui-tunnel-closed = Túnel en el puerto { $port } cerrado.
ui-tunnels-all-closed = Todos los túneles cerrados.
ui-tunnel-port-copied = Puerto { $port } copiado al portapapeles.
ui-tunnel-closed-reason = { $closed } ({ $reason })
ui-tunnel-auto-reconnect-label = Reconectar automáticamente
ui-tunnel-auto-reconnect-hint = { $attempts ->
    [one] Si la conexión se cae, el túnel se vuelve a abrir solo: { $first } s antes del primer intento, { $attempts } intento como máximo. No se guarda: solo vale para este túnel.
   *[other] Si la conexión se cae, el túnel se vuelve a abrir solo: { $first } s antes del primer intento, hasta { $last } s entre los siguientes, { $attempts } intentos como máximo. No se guarda: solo vale para este túnel.
}
ui-tunnel-reconnected = El túnel del puerto { $port } vuelve a estar abierto.
ui-tunnel-reconnect-stopped = El túnel del puerto { $port } no se reconectará solo: { $reason }
ui-tunnel-reconnect-exhausted = { $attempts ->
    [one] No se pudo volver a abrir el túnel del puerto { $port } tras { $attempts } intento.
   *[other] No se pudo volver a abrir el túnel del puerto { $port } tras { $attempts } intentos.
}
ui-tunnel-reconnect-host-key = Túnel del puerto { $port }: reconexión automática detenida, la clave de host de la pasarela no es de confianza. Vuelva a abrir el túnel a mano para revisarla.
ui-tunnel-reconnect-needs-sign-in = Túnel del puerto { $port }: reconexión automática detenida, la pasarela pide un inicio de sesión que no está guardado. Vuelva a abrir el túnel a mano.
ui-error-local-port-unavailable = El puerto local { $port } ya está en uso o reservado por el sistema.

## The tunnels panel and its status-bar button, as the C# ones.
ui-tunnels-header = Túneles ({ $count })
ui-tunnels-close-all = Cerrar todo
ui-tunnels-close-selected = Cerrar seleccionados
ui-tunnels-close-selected-tooltip = Cerrar túnel seleccionado
ui-tunnels-new = + Nuevo
ui-tunnels-collapse-tooltip = Contraer el panel de túneles
ui-tunnels-toggle-tooltip = Mostrar/ocultar el panel de túneles
ui-tunnels-column-gateway = Pasarela
ui-tunnels-column-label = Etiqueta
ui-tunnels-column-local = Local
ui-tunnels-column-remote = Remoto
ui-tunnels-column-port = Puerto
ui-tunnels-close-tooltip = Cerrar túnel
ui-tunnels-menu-close = Cerrar túnel
ui-tunnels-menu-copy-port = Copiar puerto local
ui-tunnels-menu-close-all = Cerrar todos los túneles
ui-tunnels-empty = No hay túneles activos
ui-tunnels-count =
    { $count ->
        [one] { $count } túnel
       *[other] { $count } túneles
    }
ui-tunnels-collapse-button = ▼

## Port forwards added to a live SSH session, as the C# "Add session port forward" says them.
ui-forward-title = Reenvíos de puertos de la sesión
ui-forward-description = Añade un reenvío -L, -D o -R directamente a esta sesión SSH activa, sin volver a conectar.
ui-forward-toggle = Reenvíos de puertos ({ $count })
ui-forward-toggle-tooltip = Mostrar u ocultar los reenvíos de puertos de esta sesión
ui-forward-mode-local = Reenvío local (-L)
ui-forward-mode-socks = Proxy SOCKS5 dinámico (-D)
ui-forward-mode-remote = Remoto / Inverso (-R)
ui-forward-local-port-label = Puerto local
ui-forward-socks-port-label = Puerto SOCKS5
ui-forward-remote-host-label = Host remoto
ui-forward-remote-port-label = Puerto remoto
ui-forward-remote-target-port-label = Puerto destino local
ui-forward-remote-bind-port-label = Puerto remoto
ui-forward-gateway-ports-hint = Heimdall pide al servidor que escuche solo en 127.0.0.1. Con GatewayPorts yes, el servidor escucha en todas las interfaces; clientspecified respeta la petición de bucle local.
ui-forward-label-label = Etiqueta (opcional)
ui-forward-loopback-note = Por seguridad, las escuchas locales se limitan al bucle local (127.0.0.1).
ui-forward-add-button = Añadir reenvío
ui-forward-close-tooltip = Cerrar este reenvío
ui-forward-empty = Ningún reenvío de puerto en esta sesión.
ui-forward-opening = Abriendo...
ui-forward-row-local = { $bind }:{ $port } → { $host }:{ $remote }
ui-forward-row-socks = Proxy SOCKS5 en { $bind }:{ $port }
ui-forward-row-remote = Puerto del servidor { $remote } → { $bind }:{ $port }
ui-forward-lifetime = Los reenvíos se cierran cuando esta sesión se cierra o se vuelve a conectar.
ui-forward-session-closed = Esta sesión está cerrada: sus reenvíos de puertos están cerrados.
ui-forward-problem-port = El puerto debe ser un número entre { $min } y { $max }.
ui-forward-problem-host = Introduce un nombre de host o una dirección IP remota válidos.
ui-forward-problem-port-in-use = El puerto local { $port } ya lo usa un reenvío de esta sesión.
ui-forward-problem-not-connected = La sesión SSH no está conectada.
ui-forward-failed = Error en el reenvío de puerto: { $reason }
ui-forward-tunnels-title = Reenvíos de puerto de sesión ({ $count })
ui-forward-kind-local = -L
ui-forward-kind-socks = -D
ui-forward-kind-remote = -R
ui-forward-status-opened = Redirección de puerto activa en el puerto { $port }
ui-forward-status-closed = Redirección de puerto cerrada (puerto { $port })
ui-forward-save-to-profile = Guardar como preajuste / perfil
ui-forward-status-saved = Redirección guardada en el perfil de servidor '{ $name }'.
ui-forward-status-save-unavailable = Este túnel no se puede guardar como preajuste ni en un perfil local.

## An SSH key file not there, and what the agents offered a gateway that refused, as the C# says them.
ui-error-key-not-found = No se encontró el archivo de clave SSH: { $path }
ui-error-auth-agent-none = No se ofreció ninguna clave del agente SSH a esta pasarela.
ui-error-auth-agent-one = Se ofreció una clave del agente SSH a esta pasarela y fue rechazada.
ui-error-auth-agent-many = Se ofrecieron { $count } claves del agente SSH a esta pasarela; ninguna fue aceptada.
ui-error-auth-with-agent = { $refused } { $agent }
ui-error-too-many-auth = Demasiados fallos de autenticación: el servidor cerró la conexión antes de que se probara un método que acepta. Cada clave o contraseña rechazada cuenta para su límite (MaxAuthTries).
ui-error-too-many-auth-agent = { $count ->
    [one] Demasiados fallos de autenticación: se ofreció y se rechazó { $count } clave del agente SSH, que cuenta para el límite del servidor (MaxAuthTries). Dale a la sesión su propio archivo de clave, o aumenta MaxAuthTries en el servidor.
   *[other] Demasiados fallos de autenticación: se ofrecieron y se rechazaron { $count } claves del agente SSH, cada una contando para el límite del servidor (MaxAuthTries). Dale a la sesión su propio archivo de clave, o aumenta MaxAuthTries en el servidor.
}
ui-error-too-many-auth-at-gateway = En una pasarela del camino: { $reason }
ui-error-agent-key-not-loaded = La clave del agente SSH { $fingerprint } no está cargada en ningún agente. Esta sesión usa solo esa clave, así que no se probó ninguna otra clave del agente. Cárgala en el agente o elige otra clave en los ajustes de la sesión o de la pasarela y vuelve a conectar.
ui-error-agent-key-not-loaded-at-gateway = En una pasarela del camino: { $reason }

## "Test address" in the profile form, as the C# dialog says it.
ui-address-test-button = Probar dirección
ui-address-test-hint = Comprueba que la dirección y el puerto respondan. No comprueba tu usuario ni contraseña.
ui-address-test-running = Probando la dirección...
ui-address-test-success = La dirección responde: { $address } ({ $millis } ms). No se comprobaron las credenciales.
ui-address-test-success-ssh = La dirección responde y un servidor SSH contestó: { $banner }. No se comprobaron las credenciales.
ui-address-test-failure = La dirección no respondió: { $reason }
ui-address-test-direct-scope = Probado directamente desde este equipo, no a través de { $gateway }.
ui-address-test-cancel = Cancelar
ui-address-test-dns-timeout = Se agotó el tiempo de espera de la búsqueda DNS.
ui-address-test-dns-failed = Falló la búsqueda DNS: { $reason }
ui-address-test-dns-no-results = La búsqueda DNS no devolvió ninguna dirección.
ui-address-test-tcp-timeout = Se agotó el tiempo de espera de la conexión TCP (host: { $address }). El host podría estar apagado, ser inaccesible, o el puerto podría estar bloqueado.
ui-address-test-tcp-failed = No se pudo conectar con { $address }: { $reason }
ui-address-test-cancelled = Prueba cancelada.
ui-address-test-scoped = { $verdict } { $scope }

## The gateway dialog's "Test route", as the C# card.
ui-route-test-title = Probar y entender esta ruta
ui-route-test-workstation = Este equipo
ui-route-test-target-host = Host de destino opcional (déjalo vacío para probar solo las pasarelas)
ui-route-test-target-port = Puerto TCP de destino
ui-route-test-test = Probar ruta
ui-route-test-stop = Detener prueba
ui-route-test-copy = Copiar informe de diagnóstico
ui-route-test-running = Probando la ruta. Los resultados aparecen después de cada paso.
ui-route-test-hop-step = Pasarela { $number }: conexión SSH y autenticación
ui-route-test-target-step = Acceso TCP al destino
ui-route-test-passed = Correcto
ui-route-test-trust-required = No probado: no hay clave de host de confianza. Verifícala y regístrala antes en las claves de host SSH de confianza.
ui-route-test-trust-changed = La clave de host es distinta. Verifica la identidad del servidor antes de actualizar las claves de host SSH de confianza.
ui-route-test-trust-revoked = Una clave de host de confianza de este servidor está revocada. No se contacta.
ui-route-test-trust-policy = No probado: el archivo de reglas de confianza known_hosts.policy, junto a las claves SSH de confianza, no se puede leer o no es válido. Repáralo o elimínalo antes.
ui-route-test-network = Conexión no disponible. Comprueba el host, el puerto, la VPN y el cortafuegos.
ui-route-test-forwarding = No se confirmó el acceso al destino. Comprueba la dirección, el puerto y los permisos de reenvío TCP en la pasarela.
ui-route-test-cancelled = Cancelado.
ui-route-test-interactive = Se requiere autenticación interactiva. Usa una conexión SSH interactiva para investigar el método requerido.
ui-route-test-auth = Fallo de autenticación. Comprueba la cuenta, la clave, la contraseña de la clave y el agente SSH.
ui-route-test-crypto-policy = La política criptográfica SSH rechaza esta puerta de enlace. Conéctate a ella para ver el motivo.
ui-route-test-unavailable = Diagnóstico no disponible o fallo sin clasificar. Comprueba la configuración y los requisitos de autenticación.
ui-route-test-invalid-route = Ruta no válida: comprueba padres faltantes, ciclos y la profundidad máxima de la cadena.
ui-route-test-invalid-target = Introduce un nombre de host o dirección IP de destino válido y un puerto TCP entre 1 y 65535.
ui-route-test-report-header = Diagnóstico de ruta SSH de Heimdall (anonimizado: sin nombres de host, cuentas, rutas de clave ni errores en bruto)
ui-route-test-tcp-only = El paso de destino solo comprueba el acceso TCP. No valida el protocolo de la aplicación ni un inicio de sesión en el destino.
ui-route-test-no-target = No se especificó ningún destino. Solo se probaron las conexiones SSH de las pasarelas.
ui-route-test-hop = { $name } ({ $host }:{ $port })
ui-route-test-step-line = { $step }: { $outcome } ({ $millis } ms)
ui-route-test-hint = Prueba el formulario actual sin guardarlo. Usa solo claves de host de confianza. Las sesiones existentes permanecen abiertas.
ui-route-test-timeout = Tiempo de espera agotado. Comprueba la VPN, el enrutamiento y el cortafuegos.
ui-route-test-separator = {" "}→{" "}

## "Test reachability" in a profile's menu, as the C# tree says it in the status bar.
ui-tree-test-reachability = Probar accesibilidad
ui-status-reachability-testing = Probando { $host }:{ $port } ...
ui-status-reachability-proxy = Este servidor sale por un proxy de salida: una prueba desde este equipo no pasaría por él.
ui-status-reachability-success = { $host }:{ $port } accesible en { $millis } ms
ui-status-reachability-failed = { $host }:{ $port } no accesible: { $reason }

## An RDP tab's "Resolution" menu, as the C# one.
ui-resolution-menu = Resolución
ui-resolution-active-mode = Modo activo
ui-resolution-header = { $label }: { $mode }
ui-resolution-header-size = { $label }: { $mode } ({ $width }x{ $height })
ui-resolution-mode-fit-window = Ajustar a la ventana
ui-resolution-mode-fixed = Fija
ui-resolution-match-window = Igualar a la ventana
ui-resolution-custom = Personalizada...
ui-resolution-skip-stabilization = Omitir estabilización
ui-resolution-custom-title = Resolución personalizada
ui-resolution-custom-prompt = Introduce la resolución como ANCHOxALTO.
ui-resolution-custom-invalid = Resolución no válida. Usa ANCHOxALTO.
ui-resolution-save-default = Guardar como predeterminada para este servidor
ui-resolution-save-default-done = Resolución RDP predeterminada guardada para este servidor.
ui-resolution-save-default-unavailable = No se puede guardar una resolución predeterminada para esta sesión.

## The SSH agent chip of the profile form, as the C# one.
ui-agent-chip-off = No se detectó ningún agente SSH
ui-agent-chip-warn = Agente SSH: { $agent } (sin claves cargadas)
ui-agent-chip-ok = { $count ->
    [one] Agente SSH: { $agent } ({ $count } clave)
   *[other] Agente SSH: { $agent } ({ $count } claves)
}
ui-agent-chip-tooltip = Haz clic para volver a escanear los agentes SSH
ui-files-menu-cut = Cortar
ui-files-menu-paste = Pegar
ui-status-files-cut = { $count ->
    [one] { $count } elemento cortado
   *[other] { $count } elementos cortados
}
ui-status-files-pasted = Pegado completo
ui-status-files-pasted-left-out = { $count ->
    [one] Pegado completo, { $count } elemento omitido (un enlace, un archivo especial o un nombre inutilizable)
   *[other] Pegado completo, { $count } elementos omitidos (enlaces, archivos especiales o nombres inutilizables)
}
ui-status-path-copied = Ruta copiada: { $path }
ui-files-menu-copy = Copiar
ui-files-menu-duplicate = Duplicar
ui-status-files-copied = { $count ->
    [one] { $count } elemento copiado
   *[other] { $count } elementos copiados
}
ui-status-files-duplicated = Duplicado completo
ui-files-error-copy-refused = Copia rechazada: este servidor no realizó la copia del lado del servidor, y Heimdall no recurrirá a una transferencia que podría sobrescribir un destino existente. Copia el archivo localmente, o comprueba que el servidor permite ejecutar cp, ln y mkdir.
ui-files-error-paste-into-itself = No se puede pegar { $name } dentro de sí mismo o de su propia subcarpeta.
ui-files-error-paste-link = No se puede pegar { $name }: los enlaces y uniones no se copian directamente. Pega en su lugar aquello a lo que apuntan.
ui-error-key-not-absolute = La ruta de la clave SSH debe ser absoluta: { $path }
ui-error-certificate-not-absolute = La ruta del certificado de usuario debe ser absoluta: { $path }
ui-error-certificate-not-found = No se encontró el archivo del certificado de usuario: { $path }
ui-error-certificate-not-regular-file = La ruta del certificado de usuario no es un archivo normal: { $path }
ui-error-certificate-unreadable = No se pudo leer el archivo del certificado de usuario { $path }.
ui-error-certificate-too-large = El archivo del certificado de usuario { $path } es demasiado grande para ser un certificado.
ui-error-certificate-not-a-certificate = El archivo { $path } no es un certificado de usuario de OpenSSH.
ui-error-certificate-key-mismatch = El certificado de usuario { $path } se emitió para otra clave distinta de la que usa esta sesión.
ui-files-error-changed-on-server = El archivo cambió en el servidor desde que se abrió: se dejó como estaba.
ui-files-error-changed-since-confirmed = Cambió en el servidor desde que se confirmó la eliminación: se dejó como estaba.
ui-files-error-file-too-large = Los archivos de más de 16 MiB deben descargarse.
ui-files-menu-open-in-terminal = Abrir en terminal
ui-files-menu-open-in-explorer = Abrir en el Explorador
ui-files-menu-run-in-shell = Ejecutar en shell
ui-files-menu-open-with = Abrir con...
ui-files-menu-open-in-editor = Abrir en el editor
ui-status-resolution-reconnected = El cambio de resolución requirió reconexión.
ui-status-stabilization-skipped = Estabilización omitida: la resolución dinámica ahora está activa.
ui-status-rdp-compression-off = El servidor envió datos comprimidos que este cliente no pudo leer: la compresión está desactivada para esta conexión.
ui-resolution-mode-smart-sizing = Ajuste de tamaño inteligente
ui-resolution-tooltip = Cambiar resolución - { $mode }
ui-resolution-tooltip-size = Cambiar resolución - { $mode } ({ $width }x{ $height })
ui-resolution-larger-than-window = Mayor que la ventana; la imagen se escalará.
ui-files-menu-upload-here = Subir aquí...
ui-files-menu-edit-external = Editar con editor externo
ui-status-files-editing = Editando: { $name } - guarda en tu editor para subir automáticamente
ui-status-files-auto-uploaded = Subido automáticamente: { $name }
ui-status-files-auto-upload-refused = La subida automática de { $name } fue rechazada y no se reintentará hasta que vuelvas a guardar: { $reason }
ui-files-error-working-folder-unprotected = El archivo no se abrió: su carpeta de trabajo local no pudo restringirse a tu cuenta, así que su contenido podría haber sido legible por otros usuarios de este equipo.
ui-files-error-editor-failed = No se pudo iniciar el editor externo: { $detail }. Comprueba la ruta del editor en Ajustes.
ui-files-error-editor-runs-files = Iniciar intérpretes de shell u hosts de scripts como editores está bloqueado por motivos de seguridad.
ui-files-error-open-failed = No se pudo abrir en este equipo: { $detail }
ui-files-error-script-character = Este script no se ejecutó: su ruta contiene { $character }, que su intérprete leería como algo más que parte de la ruta. Cambie el nombre del archivo o de su carpeta para ejecutarlo.
ui-files-error-script-not-text = Este script no se ejecutó: su ruta no es un texto válido, que su intérprete no podría recibir tal cual.
ui-settings-external-editor = Editor externo
ui-settings-external-editor-path = Ruta del editor externo
ui-settings-external-editor-hint = Ruta al editor de texto para la edición remota SFTP (déjalo vacío para el predeterminado del sistema)
ui-settings-browse-editor-title = Seleccionar editor externo
ui-settings-putty-path = Ruta de PuTTY (para el modo SSH externo)
ui-settings-putty-path-hint = Necesario cuando el modo SSH está en Externo. Se busca en las carpetas del PATH si se deja en blanco.
ui-settings-browse-putty-title = Seleccionar putty.exe o puttycac.exe
ui-settings-browse-executables = Ejecutables
ui-settings-browse-all-files = Todos los archivos
ui-settings-ssh-default-mode = Modo SSH predeterminado
ui-settings-ssh-default-mode-embedded = Incrustado
ui-settings-ssh-default-mode-external = Externo
ui-settings-ssh-default-mode-hint = Incrustado: la terminal se ejecuta dentro de Heimdall. Externo: abre PuTTY en una ventana separada.
ui-settings-apply-mode-to-all = Aplicar a todas las sesiones guardadas
ui-settings-apply-mode-to-all-tooltip = Guarda este modo como predeterminado y lo escribe en cada sesión guardada de este protocolo
ui-settings-x11 = Servidor X11
ui-settings-x11-server-path = Ruta del servidor X11
ui-settings-x11-server-path-hint = Déjalo en blanco para probar VcXsrv, Xming y Cygwin/X donde se instalan y luego las carpetas del PATH.
ui-settings-browse-x11-title = Seleccionar servidor X11
ui-settings-x11-auto-start = Iniciar el servidor X11 automáticamente cuando sea necesario
ui-settings-citrix = Citrix Workspace
ui-settings-citrix-self-service-path = Ruta de SelfService.exe
ui-settings-citrix-self-service-path-hint = Opcional. Una ruta local absoluta a SelfService.exe, usada para los inicios desde la caché de Workspace. Déjala en blanco para buscarlo donde Citrix Workspace lo instala.
ui-settings-citrix-cache-directory = Carpeta de la caché de SelfService
ui-settings-citrix-cache-directory-hint = Opcional. Una carpeta local absoluta desde la que importar las aplicaciones de Citrix. Déjala en blanco para usar la carpeta Citrix\SelfService de esta cuenta.
ui-settings-citrix-cache-store-prefix = Prefijo del nombre de los archivos de tienda
ui-settings-citrix-cache-store-prefix-hint = Opcional. Solo se analizan los archivos de tienda llamados <prefijo>*_Cache.xml cuando hay varias tiendas. Solo letras, dígitos, espacio, punto, guion y guion bajo.
ui-settings-citrix-ignored = El valor guardado no es válido y se ignora. Introduce uno nuevo o déjalo en blanco.
ui-settings-citrix-refused = No aplicado: este valor no es válido (una ruta local absoluta de este equipo, o un nombre de letras, dígitos, espacio, punto, guion y guion bajo). Se conserva el valor anterior.
ui-citrix-cache-truncated = { $file }: demasiadas aplicaciones, no se leyó el resto.
ui-citrix-cache-total-cap = Demasiadas aplicaciones en el conjunto de archivos de caché: no se leyó el resto.
ui-citrix-cache-duplicates = { $count ->
    [one] Se omitió { $count } aplicación que repetía un identificador de Citrix anterior.
   *[other] Se omitieron { $count } aplicaciones que repetían un identificador de Citrix anterior.
}
ui-citrix-cache-setting-ignored = El ajuste guardado { $setting } no es válido y se ignoró.
ui-dialog-close-edits-body = "{ $name }" tiene un archivo abierto en un editor externo. ¿Cerrar el panel de todos modos? El editor permanece abierto, pero nada enviará su próximo guardado al servidor.
ui-dialog-close-edits-unsent-body = "{ $name }" tiene un archivo abierto en un editor externo y su último guardado no se ha enviado al servidor. ¿Cerrar el panel de todos modos? La copia permanece en la carpeta del editor y puede eliminarse cuando se edite otro archivo; nada la enviará al servidor.
ui-files-edits-title = Editados en un editor externo
ui-files-edit-watching = Cada guardado en el editor se envía al servidor.
ui-files-edit-send-anyway = Enviar mi versión
ui-files-edit-open-folder = Abrir carpeta
ui-files-edit-stop = Dejar de editar
ui-files-error-sudo-password-needed = sudo pide una contraseña en este servidor.
ui-files-error-sudo-password-rejected = sudo rechazó la contraseña.
ui-files-error-sudo-needs-terminal = sudo requiere un terminal en este servidor (requiretty): Heimdall no se lo da, así que nada se ejecutó como root. Permite sudo sin terminal para tu cuenta, o edita el archivo en un shell.
ui-files-error-sudo-untrusted = El sudo encontrado en el servidor no es el del sistema (no es set-user-id root): nada se ejecutó como root.
ui-files-error-sudo-tooling = Transferencia privilegiada rechazada: al servidor le falta una herramienta que necesita (GNU coreutils: stat, cp, sync, mv). Consulta el registro para ver el nombre de la herramienta.
ui-files-error-sudo-failed = Falló la autenticación de sudo.
ui-files-error-sudo-not-permitted = Esta cuenta no tiene permiso para usar sudo en el servidor.
ui-files-error-sudo-missing = No se encuentra sudo en el servidor: no está instalado o no está en la ruta de esta cuenta.
ui-files-error-sudo-locked-out = La cuenta está bloqueada en el servidor: ninguna contraseña servirá hasta que se desbloquee.
ui-files-error-sudo-protected = No eliminado como root: "/", una carpeta de sistema de primer nivel, una carpeta personal en sí, o una ruta que no es absoluta o que sube con "..".
ui-files-error-sudo-path-link = No se ejecutó nada como root: un enlace simbólico en la ruta de esta entrada no es de confianza (no pertenece a root ni a ti, o su carpeta puede ser modificada por otros). Abre la carpeta por su ruta real.
ui-files-error-sudo-hard-link = No se ejecutó nada como root: este archivo tiene otro enlace físico, en una carpeta que otras cuentas pueden modificar.
ui-files-error-sudo-special-file = No se ejecutó nada como root: esta entrada es una tubería, un socket o un dispositivo, no un archivo ni una carpeta.
ui-files-error-sudo-mount-point = No eliminado como root: esta entrada es un punto de montaje, o una carpeta que contiene uno.
ui-files-error-sudo-changed-during = No se cambió nada como root: una carpeta de la ruta, o la propia entrada, fue reemplazada mientras se comprobaba.
ui-files-error-sudo-incomplete = El contenido llegó incompleto o con datos de más al servidor; el archivo no se modificó.
ui-files-error-sudo-pin-failed = No se ejecutó nada como root en este archivo: el servidor no permitió enlazarlo para la comprobación (puede ser inmutable o tener demasiados enlaces).
ui-files-menu-paste-explorer = Pegar desde el Explorador
ui-status-explorer-no-files = No hay archivos copiados en el Explorador.
ui-status-drag-out-several-folders = No arrastrados fuera de la ventana: los archivos no están todos en la misma carpeta.
ui-status-drag-out-unavailable = Los archivos no se pueden arrastrar fuera de esta ventana en este sistema.
ui-status-drag-out-failed = No arrastrados fuera de la ventana: { $reason }
ui-status-rdp-files-too-many = Archivos no copiados al servidor: una copia admite { $count } archivos y carpetas como máximo.
ui-status-rdp-files-too-large = Archivos no copiados al servidor: una copia admite { $size } como máximo.
ui-files-menu-edit-sudo = Editar con sudo
ui-files-edit-save-sudo = Guardar con sudo
ui-status-files-saved-sudo = Guardado mediante sudo: { $name }
ui-dialog-sudo-title = Contraseña de sudo
ui-dialog-sudo-body = sudo pide tu contraseña en este servidor para "{ $name }". Se guarda solo para esta pestaña, hasta que se cierre o sudo la rechace.
ui-dialog-sudo-delete-title = ¿Eliminar como root?
ui-dialog-sudo-delete-body = Estos elementos se eliminarán como root, una carpeta con todo su contenido. No se puede deshacer.
ui-dialog-sudo-delete-more = y { $count } más
ui-dialog-sudo-delete-confirm = Eliminar como root
ui-desktop-save-files = Guardar archivos copiados...
ui-desktop-save-files-tooltip = Guardar los archivos copiados en el servidor en una carpeta de este equipo
ui-desktop-saving-files = Guardando archivos: { $saved } de { $total }
ui-desktop-save-files-cancel = Detener
ui-status-rdp-files-saved = Archivos del servidor guardados: { $count }.
ui-status-rdp-files-save-failed = Archivos del servidor incompletos: { $saved } de { $total } guardados antes del fallo.
ui-status-rdp-files-save-cancelled = Guardado detenido: { $saved } de { $total } guardados.
ui-status-rdp-files-not-saved-too-many = Archivos del servidor no guardados: una copia admite { $count } archivos y carpetas como máximo.
ui-status-rdp-files-not-saved-too-large = Archivos del servidor no guardados: una copia admite { $size } como máximo.
ui-status-rdp-files-not-saved-unknown-size = Archivos del servidor no guardados: el servidor no indicó su tamaño.
ui-files-menu-edit-integrated = Editar
ui-editor-save = Guardar
ui-editor-close = Cerrar
ui-editor-overwrite = Sobrescribir
ui-editor-save-utf8 = Guardar como UTF-8
ui-editor-reload = Recargar
ui-editor-opening = Abriendo { $name }...
ui-editor-position = Lín { $line }, Col { $column }
ui-editor-lines = { $count ->
    [one] { $count } línea
   *[other] { $count } líneas
}
ui-editor-plain-text = Texto sin formato
ui-editor-encoding-utf8 = UTF-8
ui-editor-encoding-utf8-bom = UTF-8 con BOM
ui-editor-encoding-utf16le = UTF-16 LE
ui-editor-encoding-utf16be = UTF-16 BE
ui-editor-encoding-utf32le = UTF-32 LE
ui-editor-encoding-utf32be = UTF-32 BE
ui-editor-encoding-latin1 = Latin-1
ui-editor-ending-lf = LF
ui-editor-ending-crlf = CRLF
ui-editor-ending-cr = CR
ui-editor-notice-latin1 = Este archivo no es UTF-8 válido y se abrió como Latin-1. Al guardar se escribe de nuevo en Latin-1.
ui-editor-notice-saved = Guardado.
ui-editor-notice-changed = El archivo cambió en el servidor desde que se abrió: no se guardó. Sobrescríbalo, recargue la versión del servidor, o cierre sin guardar.
ui-editor-notice-reloaded = { $name } se recargó desde el servidor. Se reemplazó su edición sin guardar.
ui-editor-notice-reload-failed = No se pudo volver a leer el archivo del servidor: su texto se conserva tal como estaba. { $reason }
ui-editor-notice-unencodable = No guardado: el carácter de la línea { $line }, columna { $column } no se puede almacenar en Latin-1.
ui-editor-notice-utf8-loss = Guardarlo como UTF-8 lo conserva, pero un programa que lea el archivo como Latin-1 mostrará mal sus caracteres acentuados.
ui-editor-notice-utf8-refused = Tampoco se puede guardar como UTF-8: el archivo contiene además caracteres de otra codificación, como Windows-1252, que se dañarían.
ui-editor-notice-save-running = El guardado sigue en curso.
ui-editor-notice-session-ended = La sesión terminó: sus cambios se conservan. Vuelva a conectar para guardarlos.
ui-editor-notice-failed = Error al guardar: { $reason }
ui-editor-notice-no-recovery-copy = Nada puede conservar una copia de este texto sin guardar si Heimdall termina de forma inesperada: no hay almacén de credenciales del sistema ni contraseña maestra.
ui-editor-notice-recovered = Recuperado de una copia conservada antes de que Heimdall se cerrara.
ui-editor-notice-recovered-changed = Recuperado de una copia conservada antes de que Heimdall se cerrara. El archivo del servidor cambió o fue reemplazado desde la copia: al guardar se le preguntará antes de sobrescribirlo.
ui-dialog-discard-editor-title = Cambios sin guardar
ui-dialog-discard-editor-body = El archivo tiene cambios sin guardar. ¿Cerrar de todos modos?
ui-dialog-close-editor-body = El editor de "{ $name }" tiene cambios sin guardar. ¿Cerrar y descartarlos?
ui-dialog-close-tool-body = "{ $name }" tiene cambios sin guardar. ¿Guardarlos antes de cerrar la pestaña?
ui-dialog-close-tool-discard = Descartar
ui-dialog-unsaved-editors = { $count ->
    [one] { $count } editor tiene cambios sin guardar, que se perderían.
   *[other] { $count } editores tienen cambios sin guardar, que se perderían.
}
ui-files-error-looks-binary = Este archivo parece binario (un archivo comprimido, una imagen o un programa): descárguelo en su lugar.
ui-files-error-not-text = La marca de codificación de este archivo no corresponde a su contenido: no se puede abrir como texto.
ui-files-error-too-large-for-editor = Demasiado grande para el editor integrado (más de { $size }): use editar con el editor externo.
ui-dialog-binary-title = Archivo binario
ui-dialog-binary-body = "{ $name }" parece un archivo binario (un archivo comprimido, una imagen o un programa) y no se puede mostrar como texto. ¿Descargarlo en su lugar?
ui-dialog-binary-confirm = Descargar
ui-dialog-open-link-title = Abrir enlace
ui-dialog-open-link-body = El texto pulsado lleva a esta dirección, que se abrirá en su navegador:
    { $url }
ui-dialog-open-link-confirm = Abrir
ui-dialog-open-runnable-title = Abrir un programa
ui-dialog-open-runnable-body = Este archivo se ejecuta como un programa en este equipo, con sus permisos. Ábralo solo si confía en él:
    { $path }
ui-dialog-open-runnable-confirm = Abrir
ui-tab-menu-show-health = Mostrar el estado del servidor
ui-tab-menu-hide-health = Ocultar el estado del servidor
ui-health-cpu = CPU
ui-health-memory = Memoria
ui-health-disk = Disco
ui-health-waiting = Leyendo...
ui-health-unsupported = No compatible
ui-health-cpu-value = { $percent } %
ui-health-memory-value = { $used } / { $total } MB
ui-health-disk-value = { $used } / { $total }
ui-find-count = { $index } / { $total }
ui-winrm-diagnostic-logon-failed = El host remoto rechazó las credenciales. Compruebe el nombre de usuario y la contraseña (use la forma usuario@dominio para una cuenta de dominio) y que la cuenta no esté bloqueada.
ui-winrm-diagnostic-access-denied = Acceso denegado por el host remoto. La cuenta necesita el derecho de usar WinRM: pida a su administrador que la añada al grupo Usuarios de administración remota del host.
ui-winrm-diagnostic-trusted-hosts = WinRM rechazó la conexión porque el host no es de confianza para esta autenticación. Use el nombre DNS del host en lugar de su dirección IP, use HTTPS, o pida a su administrador que añada el host a la lista TrustedHosts de este equipo.
ui-winrm-diagnostic-kerberos-principal = La autenticación Kerberos falló para este host. Conéctese con el nombre DNS completo del host en lugar de su dirección IP o un alias corto, y compruebe que el host pertenece a su dominio.
ui-winrm-diagnostic-session-not-entered = No se pudo abrir la sesión WinRM remota. Lea el mensaje de PowerShell de arriba para conocer la causa, y compruebe el nombre de host, el puerto y la identidad de este perfil.
ui-profile-winrm-identity-hint = Kerberos o NTLM se negocia automáticamente. Kerberos necesita el nombre DNS del host, no su dirección IP. Por HTTP el contenido sigue cifrado por Kerberos o NTLM, pero NTLM no verifica la identidad del servidor.
ui-profile-winrm-trusted-hosts-hint = Fuera de un dominio, NTLM por HTTP requiere que el host esté en la lista TrustedHosts de este equipo, o usar HTTPS. Heimdall nunca modifica TrustedHosts.
ui-profile-winrm-https-off-by-gateway = HTTPS se desactivó porque hay una pasarela SSH seleccionada: WinRM por pasarela usa HTTP dentro del túnel. Quite la pasarela para restablecer HTTPS.
ui-error-winrm-tls-no-verify = La conexión TLS de WinRM a '{ $host }' en el puerto { $port } falló aunque la validación del certificado está omitida: el puerto probablemente no responde en TLS. Compruebe que el puerto { $port } es el agente de escucha WinRM HTTPS (normalmente 5986).
ui-files-state-rate = { $progress } - { $rate }/s, quedan { $left }
ui-files-eta-seconds = { $seconds } s
ui-files-eta-minutes = { $minutes } min { $seconds } s
ui-files-eta-hours = { $hours } h { $minutes } min
ui-files-conflict-replace-if-newer = Reemplazar si es más reciente
ui-files-conflict-incoming = Nuevo: { $size }, modificado el { $modified }
ui-files-conflict-existing = Existente: { $size }, modificado el { $modified }
ui-files-conflict-newer = El archivo nuevo es más reciente.
ui-files-conflict-older = El archivo nuevo es más antiguo.
ui-files-conflict-same-time = Misma fecha de modificación.
ui-files-conflict-unknown = desconocido
ui-settings-ssh-agent-preference = Preferencia de agente SSH
ui-settings-ssh-agent-openssh-first = Automático: OpenSSH de Windows primero
ui-settings-ssh-agent-pageant-first = Automático: Pageant primero
ui-settings-ssh-agent-openssh-only = Solo OpenSSH de Windows
ui-settings-ssh-agent-pageant-only = Solo Pageant
ui-settings-ssh-agent-preference-hint = Controla qué claves de agente SSH cargadas intenta primero Heimdall. Los cambios se aplican a la siguiente conexión.
ui-status-screenshot-copied = Captura de pantalla copiada al portapapeles
ui-status-screenshot-failed = No se pudo capturar la pantalla
ui-status-key-replacement-exit = Se está quitando una clave de un servidor: Heimdall se cerrará cuando termine.
ui-status-clipboard-busy = Otro programa está usando el portapapeles; inténtelo de nuevo.
ui-status-secret-copy-failed = No copiado: el portapapeles no pudo recibir el secreto con su protección. No se colocó nada en él.
ui-status-keys-sent = { $keys } enviado al remoto
ui-status-keys-not-sent = No se pudieron enviar las teclas a la sesión remota.
ui-files-state-queued = En cola
ui-files-state-preparing = Preparando la transferencia...
ui-files-state-scanning = { $count ->
    [one] Analizando carpetas: { $count } entrada encontrada...
   *[other] Analizando carpetas: { $count } entradas encontradas...
}
ui-files-retry-button = Reintentar
ui-files-clear-finished-button = Borrar finalizadas
ui-files-error-interrupted = La transferencia se detuvo de forma inesperada.
ui-rdp-session-closed = La sesión de Escritorio remoto ha terminado.
ui-trusted-host-keys-export = Exportar known_hosts
ui-status-known-hosts-exported = { $count ->
    [one] Se exportó { $count } clave a { $path }.
   *[other] Se exportaron { $count } claves a { $path }.
}
ui-status-known-hosts-export-skipped = { $count ->
    [one] { $count } entrada omitida (sin clave pública capturada; vuelve a conectar para habilitar la exportación).
   *[other] { $count } entradas omitidas (sin clave pública capturada; vuelve a conectar para habilitar la exportación).
}
ui-status-known-hosts-export-failed = Falló la exportación de known_hosts: { $detail }
ui-startup-reading-known-hosts = Aún se está leyendo ~/.ssh/known_hosts. Las conexiones SSH comienzan cuando termina.
ui-status-revocations-lines = { $count ->
        [one] No se pudo leer { $count } línea @revoked de { $path }, que no se aplica: línea { $lines }.
       *[other] No se pudieron leer { $count } líneas @revoked de { $path }, que no se aplican, entre ellas las líneas { $lines }.
    }
ui-status-revocations-source-unreadable = { $path } existe pero no se puede leer, por lo que sus revocaciones solo se aplican tal como se leyeron la última vez, si es que llegaron a leerse.
ui-status-revocations-home-unknown = No se conoce la carpeta personal: ~/.ssh/known_hosts no se leyó en este inicio, así que una revocación nueva que contenga no se aplica.
ui-status-revocations-not-saved = Las revocaciones de su known_hosts de OpenSSH se respetan en esta sesión, pero no se pudieron guardar: { $detail }
ui-status-revocations-not-merged = No se pudieron aplicar las revocaciones de su known_hosts de OpenSSH, por lo que puede que no se respeten en esta sesión: { $detail }
ui-status-revocations-policy-unusable = El archivo de reglas de confianza no se puede usar, por lo que no se establece ninguna conexión SSH hasta que se repare: { $detail }. Si una línea no es válida, corríjala. Apartar el archivo quita también todas las autoridades y todas las claves revocadas que contiene.
ui-status-known-hosts-export-no-home = Falló la exportación de known_hosts: no se conoce la carpeta personal.
ui-tree-favorite-add = Añadir a favoritos
ui-tree-favorite-remove = Quitar de favoritos
ui-tree-favorite = Favorito
ui-tree-filter-favorites = Favoritos
ui-profile-toggle-favorite = Marcar como favorito
ui-status-favorite-save-failed = No se pudo guardar el favorito.
ui-selection-edit = Editar
ui-selection-edit-port = Puerto...
ui-selection-edit-username = Usuario... ({ $count })
ui-bulk-port-header = { $count ->
    [one] Editando puerto en { $count } elemento
   *[other] Editando puerto en { $count } elementos
}
ui-bulk-port-label = Puerto
ui-bulk-port-mixed = Valores mixtos
ui-bulk-port-invalid = El puerto debe estar entre 1 y 65535.
ui-bulk-username-header = { $count ->
    [one] Editando el usuario en { $count } servidor
   *[other] Editando el usuario en { $count } servidores
}
ui-bulk-username-label = Usuario:
ui-bulk-username-mixed = valores mixtos
ui-bulk-username-invalid = El usuario no puede estar vacío ni contener caracteres de control (incluidos saltos de línea y tabulaciones).
ui-status-bulk-port-updated = { $count ->
    [one] Se actualizó el puerto en { $count } elemento.
   *[other] Se actualizó el puerto en { $count } elementos.
}
ui-status-bulk-port-unchanged = No se aplicó ningún cambio de puerto.
ui-status-bulk-username-updated = { $count ->
    [one] Usuario actualizado en { $count } servidor.
   *[other] Usuario actualizado en { $count } servidores.
}
ui-status-bulk-username-unchanged = No se aplicó ningún cambio: todos los servidores seleccionados ya usan este usuario.
ui-selection-edit-password = Contraseña... ({ $count })
ui-bulk-password-header = { $count ->
    [one] Estableciendo la contraseña en { $count } servidor
   *[other] Estableciendo la contraseña en { $count } servidores
}
ui-bulk-password-label = Nueva contraseña:
ui-bulk-password-confirm-label = Confirmar contraseña:
ui-bulk-password-control = La contraseña no puede contener caracteres de control.
ui-bulk-password-mismatch = Las contraseñas no coinciden.
ui-bulk-password-skipped-winrm = { $count ->
    [one] Se omitió { $count } perfil WinRM porque no hay usuario configurado.
   *[other] Se omitieron { $count } perfiles WinRM porque no hay usuario configurado.
}
ui-bulk-password-skipped-no-account = { $count ->
    [one] Se omitió { $count } perfil porque no hay usuario configurado.
   *[other] Se omitieron { $count } perfiles porque no hay usuario configurado.
}
ui-bulk-password-skipped-other = { $count ->
    [one] Se omitió { $count } perfil cuyo protocolo no guarda contraseña.
   *[other] Se omitieron { $count } perfiles cuyo protocolo no guarda contraseña.
}
ui-status-bulk-password-updated = { $count ->
    [one] Contraseña actualizada en { $count } servidor.
   *[other] Contraseña actualizada en { $count } servidores.
}
ui-status-bulk-password-updated-with-skipped = { $updated } { $skipped }
ui-status-bulk-password-partial = Contraseña guardada en { $count } de { $total } servidores.
ui-desktop-disconnect = Desconectar
ui-desktop-disconnect-tooltip = Desconectar sesión
ui-desktop-disconnect-title = ¿Desconectar Escritorio remoto?
ui-desktop-disconnect-body = Estás a punto de desconectarte de { $name }. ¿Continuar?
ui-settings-rdp-auto-reconnect-attempts = Intentos máximos de reconexión automática
ui-files-type-pipe = Tubería con nombre (FIFO)
ui-files-type-socket = Socket
ui-files-type-device = Dispositivo
ui-files-bookmark-removed = Marcador eliminado: { $path }
ui-files-bookmark-remove-menu = Eliminar un marcador
ui-files-empty-no-match = Ninguna entrada coincide con "{ $filter }".
ui-files-empty-clear-filter = Borrar filtro
ui-files-empty-hidden-only = Esta carpeta solo contiene entradas ocultas.
ui-files-empty-show-hidden = Mostrar archivos ocultos
ui-tunnels-status-active = Activo
ui-tunnels-status-interrupted = Interrumpido
ui-tunnels-status-reconnecting = Reconectando { $attempt }/{ $max }...
ui-tunnels-status-reconnecting-wait = Reconectando { $attempt }/{ $max } en { $seconds } s
ui-tunnels-menu-reopen = Reabrir
ui-settings-behavior = Comportamiento
ui-settings-collapse-tunnels-panel = Contraer el panel de túneles de forma predeterminada
ui-settings-collapse-tunnels-panel-hint = Cómo empieza el panel de túneles. Abrirlo o cerrarlo después lo deja así hasta que se cierra la aplicación.
ui-settings-session-tree = Árbol de sesiones
ui-settings-show-properties-panel = Mostrar el panel de propiedades
ui-settings-show-properties-panel-hint = Acopla bajo el árbol un panel con los detalles de la sesión seleccionada. También en el menú de filtro del árbol y con Ctrl+Mayús+B.
ui-settings-show-gateway-badge = Mostrar insignia de pasarela
ui-settings-show-gateway-badge-hint = Muestra en cada fila de sesión la pasarela por la que pasa. También en el menú de filtro del árbol.
ui-settings-compact-session-tree = Árbol de sesiones compacto
ui-settings-compact-session-tree-hint = Filas más juntas en el árbol de sesiones, para que quepan más sesiones en pantalla. Desactivado de forma predeterminada.
ui-settings-click-shows-open-tab = Un clic en una sesión abierta muestra su pestaña
ui-settings-click-shows-open-tab-hint = Un solo clic en una sesión que ya tiene una pestaña abierta trae esa pestaña al frente. El doble clic e Intro siguen abriendo una pestaña nueva. Desactivado de forma predeterminada.
ui-settings-prevent-sleep = Evitar la suspensión del sistema durante sesiones activas
ui-settings-prevent-sleep-hint = Evita que Windows se suspenda mientras haya una sesión conectada; la pantalla puede seguir apagándose o bloqueándose.
ui-settings-max-sessions = Avisar a partir de este número de sesiones abiertas
ui-profile-session-logging = Registro de sesión
ui-profile-session-logging-inherit = Heredar
ui-profile-session-logging-on = Activado
ui-profile-session-logging-off = Desactivado
ui-profile-session-logging-hint = Heredar sigue el ajuste global de registro de sesión.
ui-hostkey-copy-fingerprint-button = Copiar
ui-certificate-already-trusted = { $count ->
    [one] Este perfil ya confía en { $count } certificado más para este nombre, lo que normalmente significa que más de una máquina responde a él.
   *[other] Este perfil ya confía en otros { $count } certificados para este nombre, lo que normalmente significa que varias máquinas responden a él.
}
ui-certificate-route = Alcanzado a través de: { $route }
ui-certificate-owner-tab = Esta pregunta pertenece a la pestaña "{ $tab }".
ui-settings-rdp-resolution-presets = Resoluciones predefinidas
ui-settings-rdp-resolution-presets-hint = Una resolución predefinida por línea, formato ANCHOxALTO (por ejemplo, 1920x1080). Deja el cuadro vacío para usar la lista integrada.
ui-settings-rdp-resolution-presets-reset = Restablecer valores predeterminados
ui-settings-rdp-resolution-presets-invalid = Resoluciones predefinidas: estas líneas no tienen el formato ANCHOxALTO con un ancho de { $min } a { $width } y un alto de { $min } a { $height } píxeles: { $lines }
ui-settings-rdp-reset-defaults = Restablecer valores predeterminados de RDP
ui-settings-rdp-reset-defaults-tooltip = Revierte solo los valores predeterminados de RDP a sus valores de fábrica. No se tocan otros ajustes.
ui-dialog-provider-preset-title = ¿Reemplazar el comando?
ui-dialog-provider-preset-body = El comando del proveedor es uno que escribiste, no un preajuste. Elegir este preajuste lo reemplaza. ¿Continuar?
ui-dialog-provider-preset-replace = Reemplazar
ui-dialog-reset-rdp-title = ¿Restablecer valores predeterminados de RDP?
ui-dialog-reset-rdp-body = ¿Restaurar todos los valores predeterminados relacionados con RDP a sus valores de fábrica? Los servidores existentes no se ven afectados.
ui-settings-reset-all = Restablecer valores predeterminados
ui-dialog-reset-all-title = ¿Restablecer todos los ajustes?
ui-dialog-reset-all-body = ¿Restaurar cada pestaña de Ajustes a los valores de fábrica? Se descarta el texto escrito y aún no aplicado. En la pestaña Seguridad esto desactiva el proveedor de credenciales externo, el requisito de Credential Guard y el requisito de Windows Hello al conectar, y restablece el periodo de gracia de Windows Hello, el retardo de bloqueo automático y la desconexión al bloquear. Se conservan tu idioma, tema, sesiones, pasarelas SSH, contraseña maestra, PIN e inscripción de Windows Hello. El cambio se guarda de inmediato.
ui-dialog-apply-ssh-mode-title = ¿Aplicar a todas las sesiones SSH guardadas?
ui-dialog-apply-ssh-mode-body = { $changes } de { $total } sesiones SSH guardadas pasarán al modo { $mode }, y { $mode } será el predeterminado para las sesiones nuevas. Esto no se puede deshacer.
ui-dialog-apply-rdp-mode-title = ¿Aplicar a todas las sesiones RDP guardadas?
ui-dialog-apply-rdp-mode-body = { $changes } de { $total } sesiones RDP guardadas pasarán al modo { $mode }, y { $mode } será el predeterminado para las sesiones nuevas. Esto no se puede deshacer.
ui-about-version = Versión { $version }
ui-about-section-system = Sistema
ui-about-platform = Plataforma
ui-about-iced = iced
ui-about-russh = russh
ui-about-ironrdp = IronRDP
ui-about-build-date = Fecha de compilación
ui-about-author = Autor
ui-about-license = Licencia
ui-about-section-data = Datos
ui-about-sessions = Sesiones
ui-about-gateways = Pasarelas
ui-about-config-path = Configuración
ui-about-log-path = Registros
ui-about-section-links = Acceso rápido
ui-about-open-config = Abrir carpeta de configuración
ui-about-open-logs = Abrir carpeta de registros
ui-about-repository = GitHub
ui-about-section-diagnostics = Diagnóstico
ui-about-diagnostics-log = Escribir el registro de diagnóstico de la aplicación (eventos y errores de Heimdall)
ui-about-diagnostics-log-hint = Se aplica de inmediato. Un informe de fallo se escribe en todo caso: es el único rastro de un fallo.
ui-settings-provider-timeout = Tiempo de espera del comando
ui-settings-provider-timeout-seconds = { $seconds } s
ui-settings-provider-timeout-hint = Cuánto tiempo puede ejecutarse el comando de contraseña antes de que Heimdall lo abandone. Auméntalo para un almacén que pide confirmación.
ui-folder-color = Color
ui-folder-color-none = Sin color
ui-folder-color-blue = Azul
ui-folder-color-green = Verde
ui-folder-color-red = Rojo
ui-folder-color-amber = Ámbar
ui-folder-color-purple = Morado
ui-folder-color-pink = Rosa
ui-folder-color-cyan = Cian
ui-folder-color-orange = Naranja
ui-folder-tab-name = Nombre en las pestañas...
ui-folder-tab-name-title = Nombre en las pestañas
ui-folder-tab-name-prompt = Nombre que se muestra para esta carpeta en las pestañas de sesión (vacío para usar el nombre de la carpeta):
ui-folder-tab-name-placeholder = Nombre en las pestañas
ui-folder-tab-name-invalid = El nombre no puede contener caracteres de control ni invisibles.
ui-folder-tab-name-too-long = El nombre no puede superar los { $max } caracteres.
ui-shortcuts-title = Atajos de teclado
ui-shortcuts-hint = F1 para atajos
ui-shortcuts-session-keys = En un terminal o un escritorio remoto, F1 y las teclas que usa la sesión van al servidor: abre esta lista desde la barra de estado.
ui-shortcuts-group-sessions = Sesiones
ui-shortcuts-group-tabs = Pestañas
ui-shortcuts-group-terminal = Terminal
ui-shortcuts-group-files = Archivos
ui-shortcuts-group-window = Ventana
ui-shortcuts-new-session = Añadir una sesión
ui-shortcuts-edit-session = Editar la sesión seleccionada
ui-shortcuts-quick-connect = Conexión rápida
ui-shortcuts-search = Buscar sesiones, o filtrar la lista de archivos
ui-shortcuts-next-tab = Pestaña siguiente
ui-shortcuts-previous-tab = Pestaña anterior
ui-shortcuts-close-tab = Cerrar la pestaña actual
ui-shortcuts-toggle-split = Alternar la orientación de la división
ui-shortcuts-next-pane = Panel siguiente de la pestaña dividida
ui-shortcuts-previous-pane = Panel anterior de la pestaña dividida
ui-shortcuts-find = Buscar en el terminal
ui-shortcuts-text-size = Texto más grande, más pequeño, tamaño original
ui-shortcuts-broadcast = Activar o desactivar la difusión de entrada
ui-shortcuts-terminal-copy = Copiar la selección
ui-shortcuts-terminal-paste = Pegar
ui-shortcuts-scroll-history = Desplazar el historial una página
ui-shortcuts-files-copy-cut = Copiar, cortar las entradas seleccionadas
ui-shortcuts-files-paste = Pegar entradas, o archivos copiados en el Explorador
ui-shortcuts-files-select-all = Seleccionar todo
ui-shortcuts-files-copy-path = Copiar la ruta completa
ui-shortcuts-files-download-upload = Descargar, subir la selección
ui-shortcuts-files-rename = Cambiar nombre
ui-shortcuts-files-new-folder = Nueva carpeta
ui-shortcuts-files-delete = Eliminar
ui-shortcuts-files-refresh = Actualizar
ui-shortcuts-files-back = Atrás, carpeta superior
ui-shortcuts-files-path = Escribir una ruta
ui-shortcuts-files-switch-pane = Otro panel
ui-shortcuts-full-screen = Alternar pantalla completa
ui-shortcuts-full-screen-over-sessions = Alternar pantalla completa sobre sesiones incrustadas
ui-shortcuts-settings = Abrir la configuración
ui-shortcuts-screenshot = Capturar la pantalla
ui-shortcuts-copy-status = Copiar el estado y sus mensajes recientes, para un lector de pantalla
ui-shortcuts-lock = Bloquear
ui-shortcuts-help = Mostrar esta ayuda
ui-shortcuts-close = Cerrar un diálogo o un menú; salir de pantalla completa fuera de un terminal o de un escritorio remoto
ui-resolution-match-aspect = Igualar a la ventana, { $wide }:{ $high }
ui-tab-menu-pin = Fijar pestaña
ui-tab-menu-unpin = Dejar de fijar pestaña
ui-tab-menu-save-as-profile = Guardar como perfil...
ui-tab-menu-reveal-in-tree = Mostrar en el árbol
ui-tab-pinned-badge = fijada
ui-selection-set-gateway = Establecer pasarela... ({ $count })
ui-selection-gateway-direct = Conexión directa (sin pasarela)
ui-status-bulk-gateway-updated = { $count ->
    [one] Ruta de conexión actualizada en { $count } servidor.
   *[other] Ruta de conexión actualizada en { $count } servidores.
}
ui-status-bulk-gateway-unchanged = No se aplicó ningún cambio de ruta.
ui-shortcuts-select-all-sessions = Seleccionar todas las sesiones mostradas
ui-shortcuts-session-menu = Menú de la sesión seleccionada
ui-shortcuts-find-by-name = Ir a la sesión cuyo nombre empieza por lo escrito
ui-shortcuts-toggle-sidebar = Mostrar u ocultar la barra lateral
ui-shortcuts-toggle-tools-panel = Mostrar/ocultar panel de herramientas
ui-restore-title = Restaurar sesiones anteriores
ui-restore-message = Heimdall encontró una instantánea de sesión guardada de la ejecución anterior. Selecciona las sesiones a restaurar.
ui-restore-saved-at = Guardado a las { $time }
ui-restore-select-all = Seleccionar todo
ui-restore-missing = Servidor no encontrado ({ $id })
ui-restore-files = Archivos { $protocol }
ui-restore-dont = No restaurar
ui-restore-selected = Restaurar seleccionadas
ui-recovered-title = Ediciones recuperadas
ui-recovered-message = Estos cambios no estaban guardados en el servidor cuando Heimdall se bloqueó o terminó. Se conservan cifrados en este equipo durante 7 días.
ui-recovered-external-stored = El último guardado de "{ $name }" no se envió al servidor. Se conservó, cifrado, en las modificaciones recuperadas durante aproximadamente una semana.
ui-recovered-external-maybe-sent = Puede que el último guardado de "{ $name }" ya se haya enviado al servidor. También se conservó, cifrado, en las modificaciones recuperadas durante aproximadamente una semana.
ui-recovered-external-full = Las modificaciones recuperadas están llenas: el último guardado de "{ $name }" no se conservó allí. Hay una copia temporal en este equipo, que puede eliminarse cuando se edite otro archivo.
ui-recovered-external-in-folder = Su modificación sin guardar no se pudo conservar cifrada. Se guardó una copia temporal en este equipo, que puede eliminarse cuando se edite otro archivo.
ui-recovered-external-several-kept = { $count ->
    [one] { $count } guardado sin enviar se conservó, cifrado, en las modificaciones recuperadas.
   *[other] { $count } guardados sin enviar se conservaron, cifrados, en las modificaciones recuperadas.
}
ui-recovered-external-several-maybe-sent = { $count ->
    [one] Puede que { $count } de ellos ya se haya enviado al servidor.
   *[other] Puede que { $count } de ellos ya se hayan enviado al servidor.
}
ui-recovered-external-several-not-kept = { $count ->
    [one] { $count } guardado sin enviar no se conservó allí: su copia temporal puede eliminarse cuando se edite otro archivo.
   *[other] { $count } guardados sin enviar no se conservaron allí: sus copias temporales pueden eliminarse cuando se edite otro archivo.
}
ui-recovered-saved-at = Conservado { $time }
ui-recovered-unreadable = { $count ->
    [one] { $count } copia conservada no se pudo leer y se eliminó.
   *[other] { $count } copias conservadas no se pudieron leer y se eliminaron.
}
ui-recovered-profile-missing = El servidor de origen de este archivo ya no está en tu lista: la copia solo se puede descartar.
ui-recovered-host-changed = La dirección de este servidor ya no es la de la que venía el archivo: la copia solo se puede descartar.
ui-recovered-needs-sudo = Esta copia se hizo en modo sudo: abre primero los archivos de este servidor en modo sudo para restaurarla.
ui-recovered-restore = Restaurar
ui-recovered-discard = Descartar
ui-recovered-discard-all = Descartar todo
ui-recovered-close = Decidir más tarde
ui-profile-field-environment = Entorno
ui-profile-environment-none = (Ninguno)
ui-profile-environment-production = Producción
ui-profile-environment-staging = Pruebas
ui-profile-environment-lab = Laboratorio
ui-profile-environment-personal = Personal
ui-profile-field-tags = Etiquetas
ui-profile-tags-placeholder = Palabras con las que la búsqueda encuentra esta sesión
ui-profile-field-mac-address = Dirección MAC
ui-profile-mac-address-placeholder = AA:BB:CC:DD:EE:FF, para Wake on LAN
ui-profile-error-mac-address = La dirección MAC debe tener doce dígitos hexadecimales, como AA:BB:CC:DD:EE:FF.
ui-tree-wake-on-lan = Activar por LAN
ui-status-wake-on-lan-sent = Paquete mágico de Wake-on-LAN enviado.
ui-status-wake-on-lan-failed = No se pudo enviar el paquete de Wake-on-LAN: { $reason }
ui-tree-tooltip-environment = Entorno: { $environment }
ui-tree-tooltip-tags = Etiquetas: { $tags }
ui-files-batch-deleting = Eliminando { $name } ({ $index }/{ $total })...
ui-files-batch-permissions = Cambiando los permisos de { $name } ({ $index }/{ $total })...
ui-files-batch-stop = Cancelar
ui-files-batch-stopping = Deteniendo después de este...
ui-status-files-delete-failed = No se pudo eliminar "{ $name }": { $reason }
ui-status-files-permissions-failed = No se pudieron cambiar los permisos de "{ $name }": { $reason }
ui-status-files-delete-partial = { $failed ->
    [one] No se pudo eliminar { $failed } elemento de { $total }. "{ $name }": { $reason }
   *[other] No se pudieron eliminar { $failed } elementos de { $total }. El primero, "{ $name }": { $reason }
}
ui-status-files-permissions-partial = { $failed ->
    [one] No se pudieron cambiar los permisos de { $failed } elemento de { $total }. "{ $name }": { $reason }
   *[other] No se pudieron cambiar los permisos de { $failed } elementos de { $total }. El primero, "{ $name }": { $reason }
}
ui-status-files-sudo-batch-stopped =
    { $summary } { $count ->
        [one] No se volvió a intentar como root con { $count } elemento restante que lo necesitaba.
       *[other] No se volvió a intentar como root con los { $count } elementos restantes que lo necesitaban.
    }
ui-status-files-delete-stopped = { $total ->
    [one] Eliminación cancelada: { $done } de { $total } elemento eliminado.
   *[other] Eliminación cancelada: { $done } de { $total } elementos eliminados.
}
ui-status-files-permissions-stopped = { $total ->
    [one] Cambio de permisos cancelado: { $done } de { $total } elemento cambiado.
   *[other] Cambio de permisos cancelado: { $done } de { $total } elementos cambiados.
}
ui-macros-menu = Macros
ui-macros-record = Grabar macro
ui-macros-stop-recording = { $count ->
    [one] Detener la grabación ({ $count } entrada)
   *[other] Detener la grabación ({ $count } entradas)
}
ui-macros-stop = Detener "{ $name }"
ui-macros-play = Reproducir "{ $name }"
ui-macros-none = Aún no hay macros grabadas
ui-macros-empty = Aún no hay macros. Graba una desde el menú de una pestaña de terminal: Macros, Grabar macro.
ui-macros-unusable-damaged-line = macros.toml está dañado en la línea { $line }: sus macros no se muestran. Se copia antes de que el próximo cambio lo sustituya.
ui-macros-unusable-damaged = macros.toml está dañado: sus macros no se muestran. Se copia antes de que el próximo cambio lo sustituya.
ui-macros-unusable-newer = macros.toml lo escribió una versión más reciente de Heimdall y se deja como está. Las macros grabadas mientras tanto duran hasta que Heimdall se cierre.
ui-macros-unusable-unreadable = No se pudo leer macros.toml: sus macros no se muestran, y no se escribe nada encima mientras no se pueda leer.
ui-macros-unusable-menu = No se pudo usar macros.toml
ui-macros-inputs = { $count ->
    [one] { $count } entrada
   *[other] { $count } entradas
}
ui-macros-delete = Eliminar
ui-tab-recording-badge = REC
ui-tab-macro-badge = macro
ui-dialog-save-macro-title = Guardar macro
ui-dialog-save-macro-prompt = { $count ->
    [one] { $count } entrada grabada. Nombra la macro:
   *[other] { $count } entradas grabadas. Nombra la macro:
}
ui-dialog-save-macro-confirm = Guardar
ui-dialog-macros-title = Macros
ui-dialog-macros-copied = Lo que contenía macros.toml se copió primero en { $copy }, en la misma carpeta. Una macro que falta en la lista, o sustituida por otra del mismo nombre, puede estar en esa copia.
ui-dialog-macros-copied-passwords = Esa copia puede contener contraseñas escritas en las macros: elimínala cuando ya no la necesites.
ui-dialog-macros-run = macros.toml lo escribió una versión más reciente de Heimdall y se deja como está. Este cambio dura hasta que Heimdall se cierre.
ui-status-macro-nothing = No se escribió nada: no se grabó ninguna macro.
ui-status-macro-saved = Macro "{ $name }" guardada.
ui-status-macro-deleted = Macro "{ $name }" eliminada.
ui-status-macro-completed = Macro "{ $name }" reproducida.
ui-status-macro-stopped = Macro "{ $name }" detenida.
ui-status-macro-timed-out = Macro "{ $name }" detenida: lo que espera la entrada { $entry } no llegó a tiempo.
ui-status-macro-closed = Macro "{ $name }" detenida: la sesión terminó.
ui-macros-edit = Editar
ui-dialog-save-macro-warning = Se grabó todo lo escrito, contraseñas incluidas: la macro lo guarda tal cual.
ui-dialog-delete-macro-body = ¿Eliminar la macro "{ $name }"? Esto no se puede deshacer.
ui-macro-editor-title = Editar macro
ui-macro-editor-name = Nombre
ui-macro-editor-input-hint = Los caracteres de control se escriben \r (Intro), \n, \t, \xNN, y una barra invertida \\.
ui-macro-editor-input = Entrada
ui-macro-editor-delay = Retraso (ms)
ui-macro-editor-move-up = Subir
ui-macro-editor-move-down = Bajar
ui-macro-editor-delete-entry = Eliminar entrada
ui-macro-editor-expects = Esperar un texto antes
ui-macro-editor-pattern = Patrón esperado
ui-macro-editor-regex = Regex
ui-macro-editor-timeout = Tiempo de espera (ms)
ui-macro-editor-timeout-abort = Cancelar
ui-macro-editor-timeout-continue = Continuar
ui-macro-editor-add-expect = Añadir paso de espera
ui-macro-editor-add-send = Añadir paso de envío
ui-macro-editor-delete-macro = Eliminar macro
ui-macro-editor-name-required = El nombre de la macro es obligatorio.
ui-macro-editor-entry-invalid = Entrada { $entry }: { $reason }
ui-macro-editor-input-trailing = la entrada termina con una barra invertida sola.
ui-macro-editor-input-hex = \x necesita dos dígitos hexadecimales.
ui-macro-editor-input-escape = \{ $escape } no es un escape que el editor conozca.
ui-macro-editor-delay-invalid = el retraso no es un número de milisegundos.
ui-macro-editor-timeout-range = Rango: { $min }-{ $max } ms
ui-macro-editor-regex-invalid = Expresión regular no válida: { $reason }
ui-macro-editor-not-saved = No guardada: { $detail }
ui-about-section-settings-file = Archivo de ajustes
ui-about-export-settings = Exportar ajustes...
ui-about-import-settings = Importar ajustes...
ui-about-settings-file-hint = Lleva tus preferencias a otro equipo. El archivo no contiene ningún secreto: ni contraseña maestra, ni PIN, ni contraseña guardada.
ui-settings-file-filter = Ajustes de Heimdall
ui-dialog-settings-export-title = Exportar ajustes
ui-dialog-settings-export-paths = { $count ->
    [one] { $count } ajuste indica una carpeta de tu perfil de usuario en este equipo (rutas de herramientas, carpeta de registros, archivos). ¿Incluirlo en el archivo?
   *[other] { $count } ajustes indican carpetas de tu perfil de usuario en este equipo (rutas de herramientas, carpeta de registros, archivos). ¿Incluirlos en el archivo?
}
ui-dialog-settings-export-without = Dejar fuera
ui-dialog-settings-export-with = Incluir
ui-dialog-settings-import-title = Importar ajustes
ui-dialog-settings-import-body = { $count ->
    [one] { $count } ajuste va a cambiar:
   *[other] { $count } ajustes van a cambiar:
}
ui-dialog-settings-import-line = { $key }: { $before } -> { $after }
ui-dialog-settings-import-sensitive = Revise estos primero: deciden lo que Heimdall ejecuta en este equipo.
ui-dialog-settings-import-weakens = Estos debilitan un control de seguridad:
ui-dialog-settings-import-more = y { $count } más
ui-dialog-settings-import-ignored = { $count ->
    [one] El archivo también contiene { $count } ajuste que esta versión no importa. Se deja fuera:
   *[other] El archivo también contiene { $count } ajustes que esta versión no importa. Se dejan fuera:
}
ui-dialog-settings-import-confirm = Importar
ui-settings-value-on = Activado
ui-settings-value-off = Desactivado
ui-settings-value-empty = (vacío)
ui-settings-value-items = { $count ->
    [one] { $count } elemento
   *[other] { $count } elementos
}
ui-status-settings-exported = Ajustes exportados. El archivo no contiene ningún secreto: ni contraseña maestra, ni PIN, ni contraseña guardada.
ui-status-settings-export-failed = No se pudieron exportar los ajustes: { $reason }
ui-status-settings-imported = { $count ->
    [one] { $count } ajuste importado.
   *[other] { $count } ajustes importados.
}
ui-status-settings-import-nothing = El archivo contiene los ajustes que ya tienes. No hay nada que cambiar.
ui-status-settings-import-invalid = Este archivo no es un archivo de ajustes de Heimdall, o procede de una versión que esta no sabe leer. No se ha cambiado nada.
ui-status-settings-import-failed = No se pudo leer el archivo de ajustes: { $reason }
ui-gateways-title = Pasarelas SSH
ui-gateways-description = Revisa qué sesiones usan cada pasarela SSH y encuentra referencias de pasarela sin resolver.
ui-gateways-summary = { $gateways ->
    [one] { $gateways } pasarela
   *[other] { $gateways } pasarelas
}, { $routed ->
    [one] { $routed } sesión enrutada
   *[other] { $routed } sesiones enrutadas
}, { $unresolved ->
    [one] { $unresolved } referencia sin resolver
   *[other] { $unresolved } referencias sin resolver
}
ui-gateways-configured = Pasarelas configuradas
ui-gateways-empty = No hay pasarelas SSH configuradas.
ui-gateways-parent = Principal: { $name }
ui-gateways-sessions = { $count ->
    [one] { $count } sesión
   *[other] { $count } sesiones
}
ui-gateways-no-sessions = Ninguna sesión usa esta pasarela.
ui-gateways-edit = Editar
ui-gateways-delete = Eliminar
ui-gateways-unresolved = Referencias sin resolver
ui-gateways-missing-description = Estas sesiones o pasarelas hijas hacen referencia a un id de pasarela que no está configurado.
ui-gateways-missing-header = Falta el id de pasarela: { $id }
ui-gateways-child = Pasarela hija: { $name }
ui-gateways-reassign-to = Pasarela
ui-gateways-reassign = Reasignar
ui-gateways-clear = Borrar
ui-dialog-delete-gateway-title = Eliminar pasarela
ui-dialog-delete-gateway-body = ¿Eliminar la pasarela "{ $name }"?

    Referencias a borrar:
    - Servidores: { $servers }
    - Pasarelas hijas: { $gateways }
    - Valores predeterminados de carpetas: { $folder_count ->
        [0] 0
       *[other] { $folder_count } ({ $folders })
      }
ui-status-gateway-deleted = Pasarela "{ $name }" eliminada.
ui-status-gateways-reassigned = { $count ->
    [one] Se reasignó { $count } sesión.
   *[other] Se reasignaron { $count } sesiones.
}
ui-status-gateways-cleared = { $count ->
    [one] Se borró la referencia de pasarela en { $count } sesión.
   *[other] Se borró la referencia de pasarela en { $count } sesiones.
}
ui-status-gateways-unchanged = Ninguna sesión necesitaba cambios.
ui-settings-reachability = Supervisor de estado de sesión
ui-settings-reachability-enabled = Activar sondeos de accesibilidad en segundo plano
ui-settings-reachability-hint = Cada servidor se llama desde este equipo, unos pocos a la vez, y su punto en la lista indica si respondió. Los servidores detrás de una pasarela no se llaman. No se envía nada salvo la conexión.
ui-settings-reachability-policy = Definido por su organización: las comprobaciones en segundo plano están desactivadas y no se pueden activar aquí.
ui-settings-reachability-policy-unreadable = No se ha podido leer la política de la organización: las comprobaciones en segundo plano siguen desactivadas. Reinicie Heimdall para volver a intentarlo.
ui-settings-reachability-interval = Intervalo de comprobación
ui-settings-reachability-timeout = Tiempo de espera del sondeo
ui-settings-reachability-probes = Máximo de sondeos simultáneos
ui-settings-milliseconds-unit = ms
ui-settings-reachability-interval-refused = El intervalo de comprobación debe estar entre { $min } y { $max } segundos.
ui-settings-reachability-timeout-refused = El tiempo de espera del sondeo debe estar entre { $min } y { $max } ms.
ui-settings-reachability-probes-refused = El máximo de sondeos simultáneos debe estar entre { $min } y { $max }.
ui-settings-updates = Actualizaciones
ui-settings-updates-enabled = Buscar actualizaciones automáticamente
ui-settings-updates-interval = Intervalo de comprobación
ui-settings-hours-unit = h
ui-settings-updates-interval-refused = El intervalo de comprobación de actualizaciones debe estar entre { $min } y { $max } horas.
ui-settings-updates-current-version = Versión actual
ui-settings-updates-development-build = { $version } (compilación de desarrollo)
ui-settings-updates-check-now = Comprobar ahora
ui-settings-updates-skipped-version = Versión omitida: { $version }
ui-settings-updates-clear-skipped = Volver a ofrecerla
ui-settings-updates-checking = Buscando actualizaciones...
ui-settings-updates-up-to-date = Tienes la última versión instalada.
ui-settings-updates-available = Actualización disponible: { $version }
ui-settings-updates-unknown-version = Se desconoce la versión actual; no se pueden buscar actualizaciones.
ui-settings-updates-failed-network = No se pudo contactar con el servidor de actualizaciones. Comprueba tu conexión a internet e inténtalo de nuevo.
ui-settings-updates-failed-secure-channel = No se pudo establecer una conexión segura con el servidor de actualizaciones. Un proxy, un certificado ausente o un reloj del sistema incorrecto pueden causar esto.
ui-settings-updates-failed-proxy = Un proxy rechazó la conexión al servidor de actualizaciones. Comprueba los ajustes del proxy, o si necesita credenciales.
ui-settings-updates-failed-rate-limited = El servidor de actualizaciones está rechazando temporalmente las solicitudes de esta red. Inténtalo más tarde.
ui-settings-updates-failed-rate-limited-minute = El servidor de actualizaciones está rechazando temporalmente las solicitudes de esta red. Inténtalo de nuevo en aproximadamente un minuto.
ui-settings-updates-failed-rate-limited-minutes = El servidor de actualizaciones está rechazando temporalmente las solicitudes de esta red. Inténtalo de nuevo en aproximadamente { $minutes } minutos.
ui-settings-updates-failed-access-denied = El servidor de actualizaciones rechazó la solicitud. Consulta el registro para más detalles.
ui-settings-updates-failed-unavailable = El servidor de actualizaciones no está disponible. Inténtalo más tarde.
ui-settings-updates-failed-malformed = El servidor de actualizaciones respondió con algo que Heimdall no pudo leer. Consulta el registro para más detalles.
ui-settings-updates-failed-timed-out = El servidor de actualizaciones no respondió a tiempo. Inténtalo más tarde.
ui-update-banner-text = Hay una nueva versión disponible: { $version }
ui-update-banner-view-release = Ver versión
ui-update-banner-later = Más tarde
ui-update-banner-skip = Omitir esta versión
ui-session-load-notice-text = { $open ->
    [one] Hay { $open } sesión integrada abierta
   *[other] Hay { $open } sesiones integradas abiertas
}, por encima del umbral de { $threshold } fijado en Configuración. Cada una consume memoria, sobre todo las RDP: cierra las que ya no necesites si Heimdall se ralentiza.
ui-session-load-notice-hide = Ocultar
ui-tree-reachability-checking = Comprobando...
ui-tree-reachability-up = Accesible ({ $millis } ms)
ui-tree-reachability-down = No accesible: { $reason }
ui-tree-reachability-unchecked = Desconocido: { $reason }
ui-reachability-reason-timeout = Se agotó el tiempo de espera de la conexión
ui-reachability-reason-refused = Conexión rechazada
ui-reachability-reason-unreachable = Host no accesible
ui-reachability-reason-dns = Falló la resolución DNS
ui-reachability-reason-behind-gateway = Detrás de una pasarela SSH: no se sondeó
ui-reachability-reason-behind-rd-gateway = Detrás de una pasarela RD: no se sondeó
ui-reachability-reason-through-proxy = Detrás de un proxy de salida: no se sondeó
ui-reachability-reason-no-port = No hay puerto de sondeo para este protocolo
ui-reachability-reason-no-host = No hay ningún host configurado
ui-status-dropped-profiles = { $count ->
    [one] { $count } sesión movida a { $folder }. Ctrl+Z lo deshace.
   *[other] { $count } sesiones movidas a { $folder }. Ctrl+Z lo deshace.
}
ui-status-dropped-profiles-none = { $count ->
    [one] { $count } sesión sacada de su carpeta. Ctrl+Z lo deshace.
   *[other] { $count } sesiones sacadas de sus carpetas. Ctrl+Z lo deshace.
}
ui-status-dropped-folder = Carpeta { $name } movida. Ctrl+Z lo deshace.
ui-status-drop-refused = Ya hay una carpeta con ese nombre: no se movió nada.
ui-status-move-undone = Movimiento deshecho.
ui-status-sort-undone = Orden deshecho.
ui-status-listing-cancelled = Carga cancelada.
ui-status-listing-in-progress = Listado en curso: espera a que se cargue la carpeta y vuelve a intentarlo.
ui-status-sftp-auto-open-failed = Falló la apertura automática de SFTP: { $reason }
ui-status-sftp-browser-disabled = El explorador SFTP integrado está desactivado en los ajustes.
ui-status-remote-forward-declined = El reenvío remoto de { $name } no se abrió: no se permitió.
ui-status-profile-forward-failed = Uno o más reenvíos de puertos SSH configurados no pudieron iniciarse: { $items }
ui-status-profile-forward-item = { $item } ({ $reason })
ui-status-reconnect-needs-remote-forward = Reconexión automática de { $name } detenida: su reenvío remoto necesita su confirmación. Use Reconectar para que se le pregunte.
ui-status-nothing-to-undo = Nada que deshacer.
ui-shortcuts-undo-move = Deshacer el último movimiento hecho arrastrando en el árbol
ui-vnc-scaling-tooltip = Modo de escalado
ui-vnc-scaling-remote-resize = Redimensionado remoto
ui-vnc-scaling-scale = Escalar
ui-vnc-scaling-none = Sin escalado
ui-detail-folder = Carpeta:
ui-detail-environment = Entorno:
ui-detail-username = Usuario:
ui-detail-gateway = Pasarela:
ui-detail-tags = Etiquetas:
ui-detail-favorite = Favorito:
ui-detail-connect = Conectar
ui-detail-hints = Ctrl+E editar · Supr eliminar · F1 todos los atajos
ui-detail-edit = Editar
## The properties panel under the tree, as the C# SessionPropertiesView docked there.
ui-properties-title = Propiedades
ui-properties-hide-tooltip = Ocultar el panel de propiedades (Ctrl+Shift+B lo vuelve a mostrar)
ui-properties-edit-here = Editar aquí
ui-properties-edit-here-tooltip = Editar el nombre, la dirección, el puerto, el usuario y la carpeta en este panel
ui-properties-edit-full-tooltip = Abrir la ventana completa de la sesión (Ctrl+E)
ui-properties-edit-connected-note = Esta sesión está abierta. El cambio se aplica en la próxima conexión y la pestaña abierta no se toca.
ui-properties-edit-discarded = Se descartaron los cambios de { $name }.
ui-properties-edit-protocol-changed = El protocolo de { $name } cambió desde que empezó la edición, así que los cambios no se guardaron.
ui-properties-edit-unsaved-title = Cambios sin guardar
ui-properties-edit-unsaved-message = ¿Guardar los cambios de { $name }?
ui-properties-edit-discarded-invalid = Los cambios de { $name } se descartaron porque no eran válidos.
ui-properties-edit-session-gone = Sesión no encontrada en el inventario.
ui-properties-empty = Seleccione una sesión para ver sus propiedades.
ui-properties-auth = Autenticación:
ui-properties-ssh-key = Clave SSH:
ui-properties-origin = Origen:
ui-properties-latency = Latencia:
ui-properties-latency-value = { $millis } ms
ui-properties-auth-username = Usuario
ui-properties-auth-ssh-key = Clave SSH
ui-properties-auth-password = Contraseña
ui-properties-auth-ssh-agent = Agente SSH
ui-properties-auth-current-user = Usuario actual
ui-properties-auth-provider = Proveedor de credenciales
ui-properties-auth-none-saved = No hay credenciales guardadas
ui-properties-copy-hint = Haga clic para copiar
ui-properties-summary-sessions = Sesiones:
ui-properties-summary-connected = Conectadas:
ui-tree-filter-properties-panel = Mostrar el panel de propiedades
ui-menu-keys-properties-panel = Ctrl+Shift+B
ui-shortcuts-properties-panel = Mostrar u ocultar el panel de propiedades
ui-tree-notes = Notas
ui-notes-new = Nueva
ui-notes-daily = Diaria
ui-notes-incident = Incidente
ui-notes-procedure = Procedimiento
ui-notes-tpl-working-note = Nota de trabajo
ui-notes-tpl-notes = Notas
ui-notes-tpl-commands = Comandos
ui-notes-tpl-next = Siguiente
ui-notes-tpl-daily-note = Nota diaria
ui-notes-tpl-focus = Enfoque
ui-notes-tpl-journal = Diario
ui-notes-tpl-follow-up = Seguimiento
ui-notes-tpl-incident = Incidente
ui-notes-tpl-incident-report = Informe de incidente
ui-notes-tpl-summary = Resumen
ui-notes-tpl-impact = Impacto
ui-notes-tpl-timeline = Cronología
ui-notes-tpl-incident-started = Incidente iniciado
ui-notes-tpl-investigation = Investigación
ui-notes-tpl-actions = Acciones
ui-notes-tpl-resolution = Resolución
ui-notes-tpl-procedure = Procedimiento
ui-notes-tpl-purpose = Propósito
ui-notes-tpl-scope = Alcance
ui-notes-tpl-preconditions = Condiciones previas
ui-notes-tpl-steps = Pasos
ui-notes-tpl-validation = Validación
ui-notes-tpl-rollback = Reversión
ui-notes-tpl-references = Referencias
ui-about-open-notes = Abrir la carpeta de notas
ui-status-note-opened = Nota { $name } abierta en el editor.
ui-status-note-failed = No se pudo abrir la nota: { $reason }
ui-file-dialog-no-session-bus = No hay diálogo de archivos: no se puede acceder al bus de sesión D-Bus ({ $reason }). Heimdall muestra sus diálogos de archivos a través del portal del escritorio, xdg-desktop-portal.
ui-file-dialog-no-portal = No hay diálogo de archivos: el portal del escritorio no responde ({ $reason }). Instala xdg-desktop-portal y el portal de tu escritorio (GNOME, KDE o GTK).
ui-file-dialog-failed = No se pudo abrir el diálogo de archivos: { $reason }
ui-file-dialog-closed = El diálogo de archivos se cerró: el bus de sesión desapareció antes de su respuesta.
ui-file-dialog-ended = El diálogo de archivos terminó sin respuesta (código { $code }).
ui-file-dialog-no-location = El diálogo de archivos respondió sin archivo.
ui-file-dialog-not-local = El lugar elegido no es un archivo de este equipo: { $uri }
ui-nav-sessions = Sesiones
ui-nav-tunnels = Túneles
ui-nav-tools = Herramientas
ui-nav-settings = Ajustes
ui-nav-about = Acerca de
ui-tools-filter-placeholder = Filtrar herramientas...
ui-tools-no-results = Ninguna herramienta coincidente
ui-tools-no-results-hint = Prueba otro término o un alias como ping, dns, json, o password.
ui-tools-context-with = Las herramientas de red usarán el destino seleccionado: { $host }
ui-tools-context-none = Las herramientas de red se abrirán sin un destino heredado.
# A tool tab opened on a host or an argument, as the C# PaletteTool*With keys.
ui-tools-tab-with = { $tool }: { $target }
ui-tools-favorites = Favoritos
ui-tools-recent = Usadas recientemente
ui-tools-all = Todas las herramientas
ui-tools-empty-favorites = Fija tus herramientas favoritas para acceso rápido
ui-tools-pin-tooltip = Fijar en favoritos
ui-tools-unpin-tooltip = Quitar de favoritos
ui-tools-page-title = Herramientas
ui-tools-search-placeholder = Buscar herramientas...
ui-tools-count =
    { $count ->
        [one] { $count } herramienta
       *[other] { $count } herramientas
    }
ui-tools-category-network = Red
ui-tools-category-security = Seguridad
ui-tools-category-encoding = Codificación y formato
ui-tools-category-system = Sistema
ui-tools-category-external = Externo
ui-tools-hidden-matches =
    { $count ->
        [one] { $count } herramienta coincidente está oculta porque su paquete está desactivado. Consulta Configuración, en Paquetes de herramientas.
       *[other] { $count } herramientas coincidentes están ocultas porque su paquete está desactivado. Consulta Configuración, en Paquetes de herramientas.
    }
ui-tool-help-tooltip = Mostrar ayuda
ui-tool-help-close = Cerrar
ui-tool-copy-tooltip = Copiar al portapapeles
ui-tool-export-tooltip = Guardar en un archivo
ui-tool-export-filter-csv = Archivos CSV
ui-tool-export-filter-html = Archivos HTML
ui-tool-export-failed = Falló la exportación: { $detail }
ui-tool-secret-copy-failed = No copiado: el portapapeles no pudo recibir el secreto con su protección. No se colocó nada en él.
ui-tool-file-failure-disk-full = El disco está lleno. Libera espacio e inténtalo de nuevo.
ui-tool-file-failure-access-denied = El sistema denegó el acceso al archivo o a la carpeta. Comprueba que no es de solo lectura y que tu cuenta tiene acceso.
ui-tool-file-failure-in-use = Otro programa está usando el archivo. Espera un momento o cierra ese programa e inténtalo de nuevo.
ui-tool-file-failure-not-found = El archivo o la carpeta ya no existe: puede que se haya movido o eliminado fuera de Heimdall.
ui-tool-file-failure-invalid-name = Este nombre no se acepta. Puede estar vacío, ser demasiado largo o contener un carácter no permitido.
ui-tool-file-failure-already-exists = Ya existe un archivo o una carpeta con este nombre.
ui-tool-file-failure-network = No se puede acceder a la ubicación de red. Comprueba la conexión e inténtalo de nuevo.
ui-tool-file-failure-other = La operación falló.
ui-tool-file-failure-other-code = La operación falló (error del sistema { $code }).
ui-tool-base64-name = Codificador / decodificador Base64
ui-tool-base64-description = Codificador y decodificador Base64 para texto y archivos
ui-tool-base64-title = Codificador / decodificador Base64
ui-tool-base64-input = Entrada
ui-tool-base64-output = Salida
ui-tool-base64-encode = Codificar →
ui-tool-base64-decode = ← Decodificar
ui-tool-base64-copy = Copiar salida
ui-tool-base64-browse = Examinar archivo...
ui-tool-base64-file-mode = Modo archivo
ui-tool-base64-url-safe = Seguro para URL (RFC 4648)
ui-tool-base64-placeholder = texto a codificar/decodificar
ui-tool-base64-empty = Introduce texto y pulsa Codificar o Decodificar.
ui-tool-base64-status-encoded =
    { $count ->
        [one] Codificado { $count } byte
       *[other] Codificados { $count } bytes
    }
ui-tool-base64-status-decoded =
    { $count ->
        [one] Decodificado { $count } byte
       *[other] Decodificados { $count } bytes
    }
ui-tool-base64-status-saved = Guardado en { $path }
ui-tool-base64-status-error = Error: { $error }
ui-tool-base64-status-invalid = Entrada Base64 no válida
ui-tool-base64-save-title = Guardar archivo decodificado
ui-tool-base64-open-title = Seleccionar archivo a codificar
ui-tool-base64-file-loaded =
    { $count ->
        [one] Archivo cargado: { $name } ({ $count } byte)
       *[other] Archivo cargado: { $name } ({ $count } bytes)
    }
ui-tool-base64-too-large = El archivo supera el límite de tamaño de 5 MB.
ui-tool-base64-help =
    Codificador/decodificador Base64

    Codifica texto a Base64 o decodifica Base64 de vuelta a texto.

    Uso:
    Pega el texto y haz clic en Codificar o Decodificar. Admite la variante Base64 segura para URL.
ui-tool-urlenc-name = Codificador / decodificador de URL
ui-tool-urlenc-description = Codificador y decodificador de URL para cadenas de consulta y rutas
ui-tool-urlenc-title = Codificador / decodificador de URL
ui-tool-urlenc-decoded = Decodificado
ui-tool-urlenc-encoded = Codificado
ui-tool-urlenc-copy = Copiar
ui-tool-urlenc-component = Codificación estricta de componentes (codificar todos los caracteres reservados)
ui-tool-urlenc-decoded-placeholder = URL o texto a codificar/decodificar
ui-tool-urlenc-encoded-placeholder = URL codificada
ui-tool-urlenc-help =
    Codificador/decodificador de URL

    Codifica o decodifica cadenas codificadas para URL (codificación por porcentaje).

    Uso:
    Pega una URL o texto y haz clic en Codificar o Decodificar.
ui-tool-uuid-name = Generador de UUID
ui-tool-uuid-description = Generador de UUID/GUID con múltiples opciones de formato
ui-tool-uuid-title = Generador de UUID
ui-tool-uuid-result-v4 = UUID generado (v4)
ui-tool-uuid-result-v7 = UUID generado (v7)
ui-tool-uuid-v4 = v4 (aleatorio)
ui-tool-uuid-v7 = v7 (marca de tiempo)
ui-tool-uuid-generate = Generar
ui-tool-uuid-copy = Copiar
ui-tool-uuid-uppercase = Mayúsculas
ui-tool-uuid-hyphens = Con guiones
ui-tool-uuid-batch = Generación por lotes
ui-tool-uuid-count = Cantidad
ui-tool-uuid-generate-batch = Generar lote
ui-tool-uuid-copy-batch = Copiar todo
ui-tool-uuid-help =
    Generador de UUID

    Genera identificadores únicos universales.

    Uso:
    Haz clic en Generar para crear UUID. Admite v4 (aleatorio) con varias opciones de formato (estándar, mayúsculas, sin guiones, URN).
ui-tool-hash-name = Generador de hash
ui-tool-hash-description = Generador de hash de archivos y texto (MD5, SHA-1, SHA-256, SHA-512)
ui-tool-hash-title = Generador de hash
ui-tool-hash-input = Texto de entrada
ui-tool-hash-placeholder = texto para calcular hash
ui-tool-hash-drop-zone = Suelta un archivo aquí o haz clic en Examinar para calcular su hash
ui-tool-hash-browse = Examinar archivo
ui-tool-hash-clear-file = Borrar archivo
ui-tool-hash-hashing = Calculando hash del archivo...
ui-tool-hash-empty = Introduce texto o busca un archivo para calcular hashes.
ui-tool-hash-results = Resultados del hash
ui-tool-hash-copy = Copiar
ui-tool-hash-save = Guardar
ui-tool-hash-verify = Hash esperado (verificar)
ui-tool-hash-verify-placeholder = pega el hash a verificar
ui-tool-hash-byte-length = { $count } bytes
ui-tool-hash-file-status = { $name } - { $size }
ui-tool-hash-too-large = El archivo supera el tamaño máximo ({ $size }).
ui-tool-hash-not-found = Archivo no encontrado.
ui-tool-hash-access-denied = Acceso denegado al archivo.
ui-tool-hash-error = No se pudo calcular el hash del archivo.
ui-tool-hash-match = ✓ Coincide ({ $algorithm })
ui-tool-hash-no-match = ✗ No coincide
ui-tool-hash-all-files = Todos los archivos (*.*)
ui-tool-hash-help =
    Generador de hash

    Calcula hashes criptográficos de un texto de entrada o de archivos.

    Uso:
    1. Escribe o pega texto en el campo de entrada, O
    2. Arrastra y suelta un archivo (o haz clic en Examinar)
    3. Todos los valores de hash se calculan simultáneamente

    Algoritmos admitidos:
    - MD5 (128 bits)
    - SHA-1 (160 bits)
    - SHA-256 (256 bits)
    - SHA-384 (384 bits)
    - SHA-512 (512 bits)
    - SHA3-256 (256 bits, si se admite)

    Modo de verificación:
    Pega un hash conocido en el campo Verificar para comprobar si coincide. El algoritmo coincidente se detecta automáticamente por la longitud del hash.

    Ejemplos:
    - Escribe "hello" - SHA-256: 2cf24dba...
    - Suelta un archivo - Verificar frente a una suma de comprobación conocida
ui-tool-hmac-name = Generador de HMAC
ui-tool-hmac-description = Generador de código de autenticación de mensajes HMAC
ui-tool-hmac-title = Generador de HMAC
ui-tool-hmac-algorithm = Algoritmo
ui-tool-hmac-key = Clave secreta
ui-tool-hmac-key-placeholder = clave secreta
ui-tool-hmac-toggle-key = Mostrar/ocultar clave
ui-tool-hmac-input = Texto del mensaje
ui-tool-hmac-input-placeholder = mensaje
ui-tool-hmac-format = Formato de salida
ui-tool-hmac-format-hex = Hex
ui-tool-hmac-format-base64 = Base64
ui-tool-hmac-empty = Introduce una clave y un mensaje para calcular el HMAC.
ui-tool-hmac-output = Salida HMAC
ui-tool-hmac-copy = Copiar
ui-tool-hmac-byte-length = { $bytes } bytes ({ $bits } bits)
ui-tool-hmac-verify = HMAC esperado (verificar)
ui-tool-hmac-verify-placeholder = pega el HMAC a verificar
ui-tool-hmac-match = Coincide
ui-tool-hmac-no-match = No coincide
ui-tool-hmac-help =
    Generador de HMAC

    Calcula códigos de autenticación de mensajes con clave (hash).

    Uso:
    Introduce un mensaje y una clave secreta, luego selecciona un algoritmo (SHA-256, SHA-512, etc.) para calcular el HMAC.
ui-tool-jwt-name = Analizador JWT
ui-tool-jwt-description = Decodificador y validador de JSON Web Tokens
ui-tool-jwt-title = Analizador JWT
ui-tool-jwt-input = Pega el token JWT
ui-tool-jwt-placeholder = pega el token JWT (encabezado.carga.firma)
ui-tool-jwt-empty = Pega un token JWT para decodificar su encabezado, carga útil y firma.
ui-tool-jwt-error-format = Formato JWT no válido. Un JWT debe contener exactamente 3 partes separadas por puntos.
ui-tool-jwt-error-decode = No se pudo decodificar el JWT. Comprueba que el token sea Base64Url válido.
ui-tool-jwt-expired = Caducado: { $date }
ui-tool-jwt-valid = Válido hasta: { $date }
ui-tool-jwt-no-expiry = No se encontró ninguna declaración de caducidad (exp)
ui-tool-jwt-header = Encabezado
ui-tool-jwt-payload = Carga útil
ui-tool-jwt-signature = Firma
ui-tool-jwt-copy = Copiar
ui-tool-jwt-verify-title = Verificación de firma
ui-tool-jwt-unsupported = La verificación RSA/ECDSA requiere una clave pública (no admitida)
ui-tool-jwt-secret = Secreto HMAC
ui-tool-jwt-verify = Verificar
ui-tool-jwt-signature-valid = La firma es válida
ui-tool-jwt-signature-invalid = La firma no es válida
ui-tool-jwt-help =
    Analizador JWT

    Decodifica e inspecciona JSON Web Tokens.

    Uso:
    Pega un JWT para ver su encabezado, carga útil y firma. La caducidad y las declaraciones se muestran en un formato legible.
ui-tool-totp-name = Generador de TOTP
ui-tool-totp-description = Generador de contraseñas de un solo uso basadas en tiempo (2FA/MFA)
ui-tool-totp-title = Generador de TOTP
ui-tool-totp-secret = Clave secreta (Base32)
ui-tool-totp-secret-placeholder = clave secreta Base32
ui-tool-totp-start = Iniciar
ui-tool-totp-code = Código actual
ui-tool-totp-copy = Copiar
ui-tool-totp-remaining = { $seconds }s restantes
ui-tool-totp-info = Introduce una clave secreta codificada en Base32 (como la que proporcionan Google Authenticator, Authy, etc.) para generar contraseñas de un solo uso basadas en tiempo (TOTP). Los códigos se renuevan cada 30 segundos.
ui-tool-totp-error-required = Introduce una clave secreta.
ui-tool-totp-error-base32 = Codificación Base32 no válida. Usa solo caracteres A-Z y 2-7.
ui-tool-totp-help =
    Generador de TOTP

    Genera contraseñas de un solo uso basadas en tiempo (RFC 6238).

    Uso:
    Introduce una clave secreta en Base32 para generar códigos TOTP que se renuevan cada 30 segundos.
ui-tool-copy-value = Copiar
ui-tool-number-group-separator = {"."}
ui-tool-number-decimal-separator = {","}
ui-tool-subnet-name = Calculadora de subredes
ui-tool-subnet-description = Calculadora de subredes con notación CIDR y desglose de rango de direcciones
ui-tool-subnet-title = Calculadora de subredes
ui-tool-subnet-input = Dirección IP / notación CIDR (por ejemplo, 192.168.1.0/24)
ui-tool-subnet-placeholder = 192.168.1.0/24
ui-tool-subnet-network = Dirección de red
ui-tool-subnet-broadcast = Dirección de difusión
ui-tool-subnet-mask = Máscara de subred
ui-tool-subnet-first-host = Primer host
ui-tool-subnet-last-host = Último host
ui-tool-subnet-total-hosts = Total de hosts
ui-tool-subnet-cidr = Notación CIDR
ui-tool-subnet-wildcard = Máscara comodín
ui-tool-subnet-too-many = Demasiados para listar
ui-tool-subnet-error-invalid = Dirección IP o notación CIDR no válida. Usa el formato: 192.168.1.0/24
ui-tool-subnet-empty = Introduce una notación CIDR para calcular los detalles de la subred
ui-tool-subnet-help =
    Calculadora de subredes

    Calcula información de red IPv4 e IPv6 a partir de la notación CIDR.

    Uso:
    1. Introduce una dirección IP con prefijo CIDR (por ejemplo, 192.168.1.0/24)
    2. Los resultados se actualizan automáticamente

    Información mostrada:
    - Dirección de red
    - Dirección de difusión
    - Máscara de subred y máscara comodín
    - Primer y último host utilizable
    - Número total de hosts utilizables
    - Notación CIDR

    Ejemplos:
    - 192.168.1.0/24 - 254 hosts (clase C)
    - 10.0.0.0/8 - 16.777.214 hosts (clase A)
    - 172.16.0.0/16 - 65.534 hosts (clase B)
    - 192.168.1.64/26 - 62 hosts (subred)
    - 2001:db8::/32 - prefijo IPv6
ui-tool-ipconv-name = Convertidor de direcciones IP
ui-tool-ipconv-description = Convertidor de formato de dirección IP (decimal, binario, hexadecimal)
ui-tool-ipconv-title = Convertidor de direcciones IP
ui-tool-ipconv-input = Introduce una dirección IPv4 (con puntos, entero, hex o binario)
ui-tool-ipconv-placeholder = dirección IP o entero
ui-tool-ipconv-dotted = Decimal con puntos
ui-tool-ipconv-integer = Entero
ui-tool-ipconv-hex = Hexadecimal
ui-tool-ipconv-binary = Binario
ui-tool-ipconv-mapped = IPv6 mapeada a IPv4
ui-tool-ipconv-error-invalid = Entrada no válida. Introduce una dirección IPv4 válida, un entero, hex (0x...), o binario con puntos.
ui-tool-ipconv-empty = Introduce una dirección IP, entero, hex, o binario con puntos para convertir.
ui-tool-ipconv-help =
    Convertidor de IP

    Convierte direcciones IP entre formatos decimal, hexadecimal, binario y entero.

    Uso:
    Introduce una dirección IP en cualquier formato admitido y todas las conversiones se muestran al instante.
ui-tool-netcalc-name = Calculadora de red
ui-tool-netcalc-description = Calculadora de red avanzada con soporte de VLAN y superredes
ui-tool-netcalc-title = Calculadora de red
ui-tool-netcalc-mode = Modo
ui-tool-netcalc-mode-supernet = Calculadora de superredes
ui-tool-netcalc-mode-range = Rango de IP a CIDR
ui-tool-netcalc-mode-vlan = Planificador de VLAN
ui-tool-netcalc-supernet-input = Rangos CIDR (uno por línea)
ui-tool-netcalc-compute = Calcular
ui-tool-netcalc-start-ip = IP inicial
ui-tool-netcalc-end-ip = IP final
ui-tool-netcalc-start-placeholder = por ejemplo, 192.168.1.0
ui-tool-netcalc-end-placeholder = por ejemplo, 192.168.1.255
ui-tool-netcalc-hosts-needed = Hosts necesarios
ui-tool-netcalc-hosts-placeholder = por ejemplo, 50
ui-tool-netcalc-base-network = Red base
ui-tool-netcalc-base-placeholder = por ejemplo, 10.0.0.0
ui-tool-netcalc-error-no-cidrs = Introduce al menos un rango CIDR.
ui-tool-netcalc-error-invalid-cidr = Notación CIDR no válida: { $line }
ui-tool-netcalc-error-invalid-range = Introduce direcciones IPv4 válidas para inicio y fin.
ui-tool-netcalc-error-start-after-end = La IP inicial debe ser menor o igual que la IP final.
ui-tool-netcalc-error-host-count = Introduce un número positivo de hosts.
ui-tool-netcalc-error-base-network = Introduce una dirección de red base IPv4 válida.
ui-tool-netcalc-supernet-result = Superred: { $network }/{ $prefix }
ui-tool-netcalc-supernet-range = Rango: { $first } - { $last }
ui-tool-netcalc-supernet-hosts = Total de hosts utilizables: { $hosts }
ui-tool-netcalc-range-result = Bloques CIDR que cubren el rango:
ui-tool-netcalc-vlan-network = Red: { $network }/{ $prefix }
ui-tool-netcalc-vlan-mask = Máscara de subred: { $mask }
ui-tool-netcalc-vlan-broadcast = Difusión: { $broadcast }
ui-tool-netcalc-vlan-usable-range = Rango utilizable: { $first } - { $last }
ui-tool-netcalc-vlan-usable-hosts = Hosts utilizables: { $hosts }
ui-tool-netcalc-vlan-requested = Solicitados: { $hosts }
ui-tool-netcalc-vlan-utilization = Utilización: { $percent }%
ui-tool-netcalc-empty = Introduce subredes o rangos de IP para calcular.
ui-tool-netcalc-help =
    Calculadora de red

    Cálculos de red avanzados que incluyen VLAN, superredes y división de subredes.

    Uso:
    Introduce los parámetros de red para realizar cálculos entre varias subredes.
ui-tool-chmod-name = Calculadora Chmod
ui-tool-chmod-description = Calculadora interactiva de permisos chmod para modos de archivo Unix
ui-tool-chmod-title = Calculadora Chmod
ui-tool-chmod-read = Lectura
ui-tool-chmod-write = Escritura
ui-tool-chmod-execute = Ejecución
ui-tool-chmod-owner = Propietario
ui-tool-chmod-group = Grupo
ui-tool-chmod-others = Otros
ui-tool-chmod-octal = Octal:
ui-tool-chmod-symbolic = Simbólico:
ui-tool-chmod-copy-octal = Copiar octal
ui-tool-chmod-copy-symbolic = Copiar simbólico
ui-tool-chmod-presets = Preajustes comunes
ui-tool-chmod-symbolic-input = Notación simbólica (por ejemplo, u+x,g-w,o=r):
ui-tool-chmod-symbolic-placeholder = u+x,g-w,o=r
ui-tool-chmod-error-symbolic = Notación simbólica no válida
ui-tool-chmod-command-preview = Vista previa del comando:
ui-tool-chmod-copy-command = Copiar comando
ui-tool-chmod-command = chmod { $mode } filename
ui-tool-chmod-help =
    Calculadora Chmod

    Calculadora interactiva de permisos de archivo Unix.

    Uso:
    Alterna los permisos de lectura/escritura/ejecución para propietario, grupo y otros. Los valores numéricos y simbólicos de chmod se actualizan en tiempo real.
ui-tool-datetime-name = Convertidor de fecha y hora
ui-tool-datetime-description = Convertidor de fecha/hora y época Unix con soporte de zona horaria
ui-tool-datetime-title = Convertidor de fecha y hora
ui-tool-datetime-input = Marca de tiempo Unix (segundos) o fecha y hora ISO 8601
ui-tool-datetime-placeholder = marca de tiempo, ISO 8601, o cadena de fecha
ui-tool-datetime-now = Ahora
ui-tool-datetime-copy = Copiar
ui-tool-datetime-unix = Marca de tiempo Unix (segundos)
ui-tool-datetime-iso-utc = ISO 8601 (UTC)
ui-tool-datetime-iso-local = ISO 8601 (local)
ui-tool-datetime-local-time = Hora local
ui-tool-datetime-timezone = Zona horaria
ui-tool-datetime-relative = Tiempo relativo
ui-tool-datetime-detected-unix = Detectado: marca de tiempo Unix
ui-tool-datetime-detected-ms = Detectado: marca de tiempo Unix (milisegundos)
ui-tool-datetime-detected-iso = Detectado: fecha y hora ISO 8601
ui-tool-datetime-error-invalid = Entrada no válida. Introduce una marca de tiempo Unix o una fecha y hora ISO 8601.
ui-tool-datetime-empty = Introduce una marca de tiempo Unix o una fecha ISO 8601 para convertir.
ui-tool-datetime-relative-seconds = { $count } segundos
ui-tool-datetime-relative-minutes = { $count } minutos
ui-tool-datetime-relative-hours = { $count } horas
ui-tool-datetime-relative-days = { $count } días
ui-tool-datetime-relative-months = { $count } meses
ui-tool-datetime-relative-years = { $count } años
ui-tool-datetime-relative-ago = hace { $duration }
ui-tool-datetime-relative-in = en { $duration }
ui-tool-datetime-long = { $weekday }, { $d } de { $month } de { $year } { $time }
ui-tool-datetime-weekday-0 = domingo
ui-tool-datetime-weekday-1 = lunes
ui-tool-datetime-weekday-2 = martes
ui-tool-datetime-weekday-3 = miércoles
ui-tool-datetime-weekday-4 = jueves
ui-tool-datetime-weekday-5 = viernes
ui-tool-datetime-weekday-6 = sábado
ui-tool-datetime-month-1 = enero
ui-tool-datetime-month-2 = febrero
ui-tool-datetime-month-3 = marzo
ui-tool-datetime-month-4 = abril
ui-tool-datetime-month-5 = mayo
ui-tool-datetime-month-6 = junio
ui-tool-datetime-month-7 = julio
ui-tool-datetime-month-8 = agosto
ui-tool-datetime-month-9 = septiembre
ui-tool-datetime-month-10 = octubre
ui-tool-datetime-month-11 = noviembre
ui-tool-datetime-month-12 = diciembre
ui-tool-datetime-help =
    Convertidor de fecha/hora

    Convierte entre fechas legibles y marcas de tiempo Unix.

    Uso:
    Introduce una fecha o un valor de época Unix. Admite varios formatos de fecha y conversión de zona horaria.
ui-tool-ulid-name = Generador de ULID
ui-tool-ulid-description = Generador de ULID: identificador ordenable lexicográficamente de 128 bits (Crockford base32)
ui-tool-ulid-title = Generador de ULID
ui-tool-ulid-result = ULID generado
ui-tool-ulid-generate = Generar
ui-tool-ulid-copy = Copiar
ui-tool-ulid-batch = Generación por lotes
ui-tool-ulid-count = Cantidad
ui-tool-ulid-generate-batch = Generar lote
ui-tool-ulid-copy-batch = Copiar todo
ui-tool-ulid-help =
    Generador de ULID

    Genera identificadores ordenables lexicográficamente de 128 bits.

    Formato: 26 caracteres en base32 de Crockford (sin I, L, O, U).

    Estructura:
    - Primeros 10 caracteres: marca de tiempo Unix de 48 bits en milisegundos
    - Últimos 16 caracteres: 80 bits de datos aleatorios criptográficamente seguros

    Los ULID generados en orden se ordenan en orden. Útiles como claves primarias en sistemas distribuidos.
ui-tool-crontab-name = Constructor de Crontab
ui-tool-crontab-description = Constructor de expresiones crontab con vista previa legible
ui-tool-crontab-title = Constructor de Crontab
ui-tool-crontab-presets = Preajustes rápidos
ui-tool-crontab-preset-every-minute = Cada minuto
ui-tool-crontab-preset-every-hour = Cada hora
ui-tool-crontab-preset-daily-midnight = Diario a medianoche
ui-tool-crontab-preset-weekdays-9am = Días laborables a las 9
ui-tool-crontab-preset-weekly-sunday = Domingo semanal
ui-tool-crontab-preset-monthly-1st = Día 1 mensual
ui-tool-crontab-minute = Minuto
ui-tool-crontab-hour = Hora
ui-tool-crontab-day-of-month = Día del mes
ui-tool-crontab-month = Mes
ui-tool-crontab-day-of-week = Día de la semana
ui-tool-crontab-every-minute = Cada minuto (*)
ui-tool-crontab-every-5-min = Cada 5 minutos (*/5)
ui-tool-crontab-every-15-min = Cada 15 minutos (*/15)
ui-tool-crontab-every-30-min = Cada 30 minutos (*/30)
ui-tool-crontab-every-hour = Cada hora (*)
ui-tool-crontab-every-day = Cada día (*)
ui-tool-crontab-every-month = Cada mes (*)
ui-tool-crontab-every-day-of-week = Cada día (*)
ui-tool-crontab-month-1 = Ene
ui-tool-crontab-month-2 = Feb
ui-tool-crontab-month-3 = Mar
ui-tool-crontab-month-4 = Abr
ui-tool-crontab-month-5 = May
ui-tool-crontab-month-6 = Jun
ui-tool-crontab-month-7 = Jul
ui-tool-crontab-month-8 = Ago
ui-tool-crontab-month-9 = Sep
ui-tool-crontab-month-10 = Oct
ui-tool-crontab-month-11 = Nov
ui-tool-crontab-month-12 = Dic
ui-tool-crontab-day-abbr-0 = Dom
ui-tool-crontab-day-abbr-1 = Lun
ui-tool-crontab-day-abbr-2 = Mar
ui-tool-crontab-day-abbr-3 = Mié
ui-tool-crontab-day-abbr-4 = Jue
ui-tool-crontab-day-abbr-5 = Vie
ui-tool-crontab-day-abbr-6 = Sáb
ui-tool-crontab-day-0 = Domingo
ui-tool-crontab-day-1 = Lunes
ui-tool-crontab-day-2 = Martes
ui-tool-crontab-day-3 = Miércoles
ui-tool-crontab-day-4 = Jueves
ui-tool-crontab-day-5 = Viernes
ui-tool-crontab-day-6 = Sábado
ui-tool-crontab-copy = Copiar
ui-tool-crontab-manual-edit = Edición manual (expresión cron de 5 campos)
ui-tool-crontab-placeholder = { "* * * * *" }
ui-tool-crontab-next-runs = Próximas 5 ejecuciones (hora local de este equipo)
ui-tool-crontab-desc-every-minute = Se ejecuta cada minuto
ui-tool-crontab-desc-every-hour = Se ejecuta al principio de cada hora
ui-tool-crontab-desc-every-day = Se ejecuta diariamente a medianoche
ui-tool-crontab-desc-every-n-min = Se ejecuta cada { $interval } minutos
ui-tool-crontab-desc-daily-at = Se ejecuta diariamente a las { $time }
ui-tool-crontab-desc-weekly-at = Se ejecuta cada { $day } a las { $time }
ui-tool-crontab-desc-monthly-at = Se ejecuta el { $day } de cada mes a las { $time }
ui-tool-crontab-desc-custom = Programación personalizada: { $expression }
ui-tool-crontab-error-field-count = Una expresión cron debe tener exactamente 5 campos separados por espacios
ui-tool-crontab-error-invalid-field = Caracteres no válidos en el campo "{ $field }": { $value }
ui-tool-crontab-error-out-of-range = Los valores del campo "{ $field }" deben estar entre { $min } y { $max }
ui-tool-crontab-error-malformed-field = El campo "{ $field }" no es un número, un rango ni un intervalo: { $value }
ui-tool-crontab-help =
    Constructor de Crontab

    Construye expresiones cron con una vista previa legible.

    Uso:
    Configura los campos de minuto, hora, día, mes y día de la semana. Se muestran las próximas horas de ejecución programadas.
ui-tool-sshconfig-name = Generador de configuración SSH
ui-tool-sshconfig-description = Generador de archivos de configuración de cliente SSH
ui-tool-sshconfig-title = Generador de configuración SSH
ui-tool-sshconfig-host-alias = Alias del host
ui-tool-sshconfig-host-name = HostName
ui-tool-sshconfig-user = User
ui-tool-sshconfig-port = Port
ui-tool-sshconfig-identity-file = IdentityFile
ui-tool-sshconfig-proxy-jump = ProxyJump
ui-tool-sshconfig-forward-agent = ForwardAgent
ui-tool-sshconfig-alive-interval = ServerAliveInterval
ui-tool-sshconfig-generate = Generar
ui-tool-sshconfig-generate-all = Generar todo desde Heimdall
ui-tool-sshconfig-copy = Copiar
ui-tool-sshconfig-error-host-required = HostName es obligatorio.
ui-tool-sshconfig-generate-all-hint =
    Abre esta herramienta desde el contexto de una sesión para rellenar los campos automáticamente.
    Usa el formulario de arriba para generar bloques de configuración manualmente para cada host.
ui-tool-sshconfig-empty = Configura las opciones de arriba para generar un bloque de configuración SSH
ui-tool-sshconfig-help =
    Generador de configuración SSH

    Genera archivos de configuración de cliente SSH.

    Uso:
    Configura entradas de host con nombre de host, usuario, puerto, archivo de clave y ajustes de proxy. Exporta al formato ~/.ssh/config.
ui-tool-json-name = Formateador JSON
ui-tool-json-description = Formateador, validador y minificador de JSON
ui-tool-json-title = Formateador JSON
ui-tool-json-input = JSON de entrada
ui-tool-json-output = Salida
ui-tool-json-prettify = Formatear
ui-tool-json-minify = Minificar
ui-tool-json-copy = Copiar salida
ui-tool-json-placeholder = pega el JSON aquí
ui-tool-json-empty = Pega JSON y pulsa Formatear o Minificar.
ui-tool-json-processing = Procesando...
ui-tool-json-status-prettified =
    { $count ->
        [one] Formateado ({ $count } carácter)
       *[other] Formateado ({ $count } caracteres)
    }
ui-tool-json-status-minified =
    { $count ->
        [one] Minificado ({ $count } carácter)
       *[other] Minificado ({ $count } caracteres)
    }
ui-tool-json-status-error = JSON no válido: { $error }
ui-tool-json-status-error-at = Error en la línea { $line }, posición { $column }: { $error }
ui-tool-json-too-large = La entrada supera el límite de tamaño de 5 MB.
ui-tool-json-help =
    Formateador JSON

    Formatea o minifica datos JSON.

    Uso:
    1. Pega o escribe JSON en el campo de entrada
    2. Haz clic en Formatear para dar formato con sangría
    3. Haz clic en Minificar para compactar en una sola línea
    4. Copia el resultado al portapapeles

    Características:
    - Validación de sintaxis con mensajes de error
    - Gestiona documentos JSON grandes (hasta 5 MB)
    - Conserva los caracteres Unicode

    Teclado:
    - Ctrl+Intro: Formatear
    - Ctrl+Mayús+Intro: Minificar

    Ejemplos:
    - { "{" }"nombre":"valor"{ "}" } → Formateado con sangría de 2 espacios
    - Pega respuestas de API para darles formato rápidamente
ui-tool-regex-name = Probador de expresiones regulares
ui-tool-regex-description = Probador de expresiones regulares con resaltado de coincidencias
ui-tool-regex-title = Probador de expresiones regulares
ui-tool-regex-pattern = Patrón
ui-tool-regex-pattern-placeholder = patrón de expresión regular
ui-tool-regex-ignore-case = Ignorar mayúsculas/minúsculas
ui-tool-regex-multiline = Multilínea
ui-tool-regex-singleline = Línea única
ui-tool-regex-test-text = Texto de prueba
ui-tool-regex-test-placeholder = cadena de prueba
ui-tool-regex-matches = Coincidencias
ui-tool-regex-copy = Copiar coincidencias
ui-tool-regex-count =
    { $count ->
        [one] { $count } coincidencia
       *[other] { $count } coincidencias
    }
ui-tool-regex-match-entry = { "[" }{ $number }] Índice { $index }: "{ $value }"
ui-tool-regex-group-entry = { "  " }Grupo { $number }: "{ $value }"
ui-tool-regex-status-valid = Expresión regular válida
ui-tool-regex-status-invalid = Expresión regular no válida: { $error }
ui-tool-regex-status-timeout = Se agotó el tiempo de evaluación de la expresión regular (protección ReDoS)
ui-tool-regex-unsupported-variable-lookbehind = Expresión regular no válida: este motor no admite búsquedas hacia atrás de longitud variable
ui-tool-regex-unsupported-balancing-group = Expresión regular no válida: este motor no admite grupos de equilibrio (?<abre-cierra>...)
ui-tool-regex-truncated = Mostrando las primeras { $shown } de { $total } coincidencias
ui-tool-regex-empty = Introduce un patrón de expresión regular y un texto de prueba arriba
ui-tool-regex-help =
    Probador de expresiones regulares

    Prueba expresiones regulares contra un texto de muestra con coincidencia en tiempo real.

    Uso:
    1. Introduce un patrón de expresión regular
    2. Introduce el texto de prueba
    3. Las coincidencias se resaltan y listan automáticamente

    Opciones:
    - Ignorar mayúsculas/minúsculas: coincidencia sin distinguir mayúsculas
    - Multilínea: ^ y $ coinciden con los límites de línea
    - Línea única: . coincide con caracteres de salto de línea

    Características:
    - Resaltado en tiempo real de las coincidencias en el texto de prueba
    - Lista numerada de coincidencias con detalles de grupos de captura
    - Muestra del número de coincidencias
    - Copiar todas las coincidencias al portapapeles

    Ejemplos:
    - \b\w+@\w+\.\w+\b - Coincidir con direcciones de correo
    - \d{ "{" }1,3{ "}" }\.\d{ "{" }1,3{ "}" }\.\d{ "{" }1,3{ "}" }\.\d{ "{" }1,3{ "}" } - Coincidir con direcciones IPv4
    - ^#.*$ (Multilínea) - Coincidir con líneas de comentario

    Motor:
    - Se admiten las búsquedas hacia delante y hacia atrás, las referencias inversas, los grupos atómicos y los condicionales.
    - No se admiten: búsquedas hacia atrás de longitud variable, grupos de equilibrio.
    - Una prueba que dura más de un segundo se detiene (protección ReDoS).
ui-tool-diff-name = Diferencias de texto
ui-tool-diff-description = Comparador y visor de diferencias de texto lado a lado
ui-tool-diff-title = Diferencias de texto
ui-tool-diff-original = Original
ui-tool-diff-modified = Modificado
ui-tool-diff-original-placeholder = texto original
ui-tool-diff-modified-placeholder = texto modificado
ui-tool-diff-output = Resultado de las diferencias
ui-tool-diff-compare = Comparar
ui-tool-diff-swap = Intercambiar
ui-tool-diff-clear = Borrar
ui-tool-diff-copy = Copiar diferencias
ui-tool-diff-ignore-whitespace = Ignorar espacios en blanco
ui-tool-diff-ignore-case = Ignorar mayúsculas/minúsculas
ui-tool-diff-auto-compare = Comparación automática
ui-tool-diff-stats = +{ $added } añadidos, -{ $removed } eliminados, { $unchanged } sin cambios
ui-tool-diff-status-done =
    { $count ->
        [one] Comparación completa: { $count } línea
       *[other] Comparación completa: { $count } líneas
    }
ui-tool-diff-status-too-large = La entrada supera { $max } líneas. Reduce el tamaño del texto.
ui-tool-diff-comparing = Comparando...
ui-tool-diff-original-header = --- original
ui-tool-diff-modified-header = +++ modificado
ui-tool-diff-empty = Introduce el texto original y el modificado, luego pulsa Comparar.
ui-tool-diff-help =
    Diferencias de texto

    Compara dos textos lado a lado y resalta las diferencias.

    Uso:
    Pega texto en ambos paneles. Las adiciones, eliminaciones y cambios tienen código de color.
ui-tool-textcase-name = Convertidor de mayúsculas/minúsculas
ui-tool-textcase-description = Convertidor de mayúsculas/minúsculas (mayúsculas, minúsculas, camel, snake, kebab)
ui-tool-textcase-title = Convertidor de mayúsculas/minúsculas
ui-tool-textcase-input = Texto de entrada
ui-tool-textcase-placeholder = texto a convertir
ui-tool-textcase-conversions = Conversiones
ui-tool-textcase-output = Salida
ui-tool-textcase-copy = Copiar
ui-tool-textcase-camel = camelCase
ui-tool-textcase-pascal = PascalCase
ui-tool-textcase-snake = snake_case
ui-tool-textcase-kebab = kebab-case
ui-tool-textcase-upper = MAYÚSCULAS
ui-tool-textcase-lower = minúsculas
ui-tool-textcase-title-case = Tipo Título
ui-tool-textcase-constant = CONSTANTE_CASE
ui-tool-textcase-empty = Introduce texto y selecciona una conversión de mayúsculas/minúsculas.
ui-tool-textcase-help =
    Convertidor de mayúsculas/minúsculas

    Convierte texto entre varios formatos.

    Formatos admitidos: MAYÚSCULAS, minúsculas, Tipo Título, camelCase, PascalCase, snake_case, kebab-case, CONSTANT_CASE, y más.
ui-tool-password-name = Generador de contraseñas
ui-tool-password-description = Generador de contraseñas aleatorias seguras con reglas personalizables
ui-tool-password-title = Generador de contraseñas
ui-tool-password-generate = Generar
ui-tool-password-generate-tooltip = Generar contraseña nueva
ui-tool-password-copy = Copiar
ui-tool-password-length = Longitud
ui-tool-password-total-length = Longitud total: { $count } caracteres
ui-tool-password-uppercase = Mayúsculas (A-Z)
ui-tool-password-lowercase = Minúsculas (a-z)
ui-tool-password-digits = Dígitos (0-9)
ui-tool-password-symbols = Especiales (!@#$...)
ui-tool-password-mode = Modo:
ui-tool-password-mode-random = Aleatorio
ui-tool-password-mode-syllable = Sílabas
ui-tool-password-mode-passphrase = Frase de contraseña
ui-tool-password-mode-leet = Leet
ui-tool-password-mode-random-desc = Caracteres aleatorios de los conjuntos de caracteres seleccionados
ui-tool-password-mode-syllable-desc = Pares consonante-vocal pronunciables (fáciles de recordar)
ui-tool-password-mode-passphrase-desc = Palabras de diccionario separadas por un delimitador
ui-tool-password-mode-leet-desc = Una palabra reescrita en leet, con dígitos y caracteres especiales añadidos
ui-tool-password-case = Mayúsculas/minúsculas
ui-tool-password-case-mixed = Mixto
ui-tool-password-case-lower = Minúsculas
ui-tool-password-case-upper = Mayúsculas
ui-tool-password-case-title = Tipo Título
ui-tool-password-case-alternating = Alternante
ui-tool-password-case-word = Por palabra
ui-tool-password-case-inverse = Inversa
ui-tool-password-case-blocks = Patrón
ui-tool-password-word-count = Número de palabras
ui-tool-password-separator = Separador
ui-tool-password-language = Idioma
ui-tool-password-word-list-size = { $words } palabras, { $bits } bits cada una
ui-tool-password-lang-english = Inglés
ui-tool-password-lang-french = Francés
ui-tool-password-lang-spanish = Español
ui-tool-password-lang-latin = Latín
ui-tool-password-strength-critical = Crítica
ui-tool-password-strength-weak = Débil
ui-tool-password-strength-fair = Aceptable
ui-tool-password-strength-good = Buena
ui-tool-password-strength-strong = Fuerte
ui-tool-password-bits = { $bits } bits
ui-tool-password-issue-too-short = Demasiado corta (< 8 caracteres)
ui-tool-password-issue-no-upper = Sin mayúsculas
ui-tool-password-issue-no-lower = Sin minúsculas
ui-tool-password-issue-no-digit = Sin dígitos
ui-tool-password-issue-no-special = Sin caracteres especiales
ui-tool-password-issue-chosen-word = Una palabra que usted mismo eligió no cuenta nada en la fuerza mostrada
ui-tool-password-issue-floor-unreachable = Estos ajustes no pueden garantizar { $floor } bits. Su máximo es { $ceiling }, así que no se cambió nada
ui-tool-password-classes-not-promised = Esta contraseña es un sorteo corriente: la longitud no puede llevar uno de cada tipo marcado.
ui-tool-password-counts-cut = Esta longitud deja sitio para { $digits } dígitos y { $specials } especiales.
ui-tool-password-floor-raised = Esta contraseña usó { $used } donde usted ajustó { $chosen }, para alcanzar el mínimo. Su ajuste no cambia.
ui-tool-password-floor-set-length = Longitud ajustada a { $length } para garantizar { $floor } bits.
ui-tool-password-floor-set-syllable = Ajustado a { $length } caracteres, { $digits } dígitos y { $specials } caracteres especiales, para garantizar { $floor } bits.
ui-tool-password-floor-set-passphrase = Ajustado a { $words } palabras, { $digits } dígitos y { $specials } caracteres especiales, para garantizar { $floor } bits.
ui-tool-password-floor-set-leet = Ajustado a { $digits } dígitos y { $specials } caracteres especiales, para garantizar { $floor } bits.
ui-tool-password-presets-unreadable = No se pudieron leer los preajustes guardados. Se dejan intactos, y los cambios de preajustes o de configuración no se guardarán.
ui-tool-password-exclude-ambiguous = Excluir ambiguos (0O, 1lI)
ui-tool-password-cli-safe = Seguro para CLI (excluir caracteres de shell)
ui-tool-password-layout-safe = Compatible con disposición de teclado (AZERTY/QWERTY)
ui-tool-password-custom-specials = Especiales personalizados:
ui-tool-password-specials-usable = De estos, el generador usará: { $specials }
ui-tool-password-specials-none-usable = Ninguno de estos se puede usar: un carácter especial debe ser puntuación ASCII, escribible en cualquier teclado
ui-tool-password-clipboard-auto-clear = Borrado automático del portapapeles
ui-tool-password-clipboard-clear-hint = El portapapeles se borra en { $seconds } s
ui-tool-password-clipboard-cleared = Portapapeles borrado
ui-tool-password-seconds = s
ui-tool-password-remember-settings = Recordar mis ajustes
ui-tool-password-advanced = Avanzado
ui-tool-password-advanced-tooltip = Abrir las opciones avanzadas
ui-tool-password-preset-label = Preajuste:
ui-tool-password-preset-tooltip = Elija un preajuste, o Guardar para conservar los ajustes actuales
ui-tool-password-preset-custom = Personalizado
ui-tool-password-presets-saved = Guardado: { $name }
ui-tool-password-preset-pin4 = PIN 4
ui-tool-password-preset-pin6 = PIN 6
ui-tool-password-preset-wifi = WiFi
ui-tool-password-preset-api-key = Clave API
ui-tool-password-preset-mysql = MySQL
ui-tool-password-preset-ssh = SSH
ui-tool-password-preset-syl-easy = Fácil 18
ui-tool-password-preset-syl-balanced = Equilibrado 24
ui-tool-password-preset-syl-strong = Fuerte 30
ui-tool-password-preset-passphrase4 = 4 palabras
ui-tool-password-preset-passphrase6 = 6 palabras
ui-tool-password-save-preset = Guardar preajuste
ui-tool-password-save-preset-tooltip = Guardar preajuste personalizado
ui-tool-password-save-preset-prompt = Introduce un nombre para este preajuste:
ui-tool-password-delete-preset = Eliminar
ui-tool-password-delete-preset-tooltip = Eliminar el preajuste guardado seleccionado
ui-tool-password-delete-preset-title = Eliminar preajuste
ui-tool-password-delete-preset-confirm = ¿Eliminar el preajuste "{ $name }"?
ui-tool-password-entropy-floor = Fuerza mínima:
ui-tool-password-entropy-floor-off = Sin mínimo
ui-tool-password-phonetic = Fonética:
ui-tool-password-copy-phonetic = Copiar fonética
ui-tool-password-keyboard-hint = Intro: regenerar - Escape: borrar
ui-tool-password-quick-length = Rápido:
ui-tool-password-history = Contraseñas recientes
ui-tool-password-clear-history = Borrar
ui-tool-password-clear-history-tooltip = Borrar historial
ui-tool-password-history-empty = Las contraseñas generadas aparecerán aquí
ui-tool-password-syl-step-note = Se incrementa de 2 en 2 (pares consonante-vocal)
ui-tool-password-syl-step-note-cvc = Mezcla de sílabas de 2 y 3 caracteres
ui-tool-password-syl-cvc = Sílabas cerradas (CVC)
ui-tool-password-syl-cvc-hint = bat, fen en vez de ba, fe: suena más natural
ui-tool-password-syl-structure = Estructura:
ui-tool-password-leet-word = Palabra base
ui-tool-password-leet-random-word = Sacar la palabra al azar
ui-tool-password-leet-full-substitution = Reescribir todas las letras de la tabla
ui-tool-password-leet-word-source = Palabra sacada:
ui-tool-password-blocks = Patrón de mayúsculas:
ui-tool-password-blocks-hint = Haga clic en un bloque para cambiarlo: U mayúsculas, l minúsculas, T inicial mayúscula
ui-tool-password-blocks-random = Mezclar
ui-tool-password-blocks-auto-sync = Un bloque por sílaba
ui-tool-password-blocks-auto-sync-words = Un bloque por palabra
ui-tool-password-blocks-add = Añadir un bloque
ui-tool-password-blocks-remove = Quitar un bloque
ui-tool-password-blocks-all-upper = Todos los bloques en mayúsculas
ui-tool-password-blocks-all-lower = Todos los bloques en minúsculas
ui-tool-password-blocks-all-title = Todos los bloques con inicial mayúscula
ui-tool-password-placement = Colocación
ui-tool-password-placement-random = Aleatoria
ui-tool-password-placement-start = Al inicio
ui-tool-password-placement-end = Al final
ui-tool-password-placement-middle = En medio
ui-tool-password-placement-positions = Por posición
ui-tool-password-placement-bar = Barra de colocación:
ui-tool-password-placement-bar-hint = Arrastre un cursor, o enfóquelo y use las flechas
ui-tool-password-placement-distribute = Repartir
ui-tool-password-batch-count = Cuántas:
ui-tool-password-batch = Lote generado:
ui-tool-password-batch-mask = Ocultar
ui-tool-password-batch-copy-all = Copiar todo
ui-tool-password-batch-export = Exportar
ui-tool-password-batch-export-failed = Fallo la exportación: { $error }
ui-tool-password-text-filter = Archivos de texto
ui-tool-password-crack-time = Tiempo de descifrado: { $time }
ui-tool-password-crack-assumption = caso medio, a { $rate } intentos por segundo contra un hash robado
ui-tool-password-crack-instant = instantáneo
ui-tool-password-crack-forever = miles de millones de años
ui-tool-password-help =
    Generador de contraseñas

    Genera contraseñas seguras usando cuatro modos.

    Modos:
    1. Aleatorio: caracteres totalmente aleatorios de un conjunto de caracteres configurable
    2. Sílabas: contraseñas pronunciables construidas con pares consonante-vocal
    3. Frase de contraseña: contraseñas basadas en palabras usando un diccionario
    4. Leet: una palabra reescrita en leet, con dígitos y caracteres especiales añadidos

    Características:
    - Indicador de fortaleza en tiempo real con cálculo de entropía
    - Muestra del tiempo estimado de descifrado
    - Lectura del alfabeto fonético de la OTAN
    - Modo seguro para disposición de teclado (evita diferencias QWERTY/AZERTY)
    - Modo seguro para CLI (evita metacaracteres de shell)
    - Preajustes rápidos (PIN, Wi-Fi, clave API, SSH, etc.)
    - Preajustes personalizados: guarda y recupera tus propias configuraciones
    - Historial de contraseñas (últimas 10)

    Teclado:
    - Intro: regenerar contraseña
    - Escape: borrar salida

ui-tool-sshkey-name = Generador de claves SSH
ui-tool-sshkey-description = Generador de pares de claves SSH (RSA, Ed25519, ECDSA)
ui-tool-sshkey-title = Generador de claves SSH
ui-tool-sshkey-algorithm = Algoritmo
ui-tool-sshkey-rsa-2048 = RSA (2048)
ui-tool-sshkey-rsa-4096 = RSA (4096)
ui-tool-sshkey-ed25519 = Ed25519
ui-tool-sshkey-comment = Comentario
ui-tool-sshkey-comment-placeholder = usuario@nombrehost
ui-tool-sshkey-passphrase = Frase de contraseña
ui-tool-sshkey-passphrase-hint = Opcional. Cifra la clave privada con AES-256-CBC.
ui-tool-sshkey-generate = Generar
ui-tool-sshkey-generating = Generando...
ui-tool-sshkey-copy = Copiar
ui-tool-sshkey-save = Guardar
ui-tool-sshkey-show = Mostrar
ui-tool-sshkey-hide = Ocultar
ui-tool-sshkey-fingerprint = Huella
ui-tool-sshkey-public-key = Clave pública
ui-tool-sshkey-private-key = Clave privada
ui-tool-sshkey-ed25519-notice = Las claves Ed25519 ofrecen una seguridad sólida con claves compactas de 256 bits.
ui-tool-sshkey-public-filter = Clave pública SSH
ui-tool-sshkey-private-filter = Clave privada PEM
ui-tool-sshkey-help =
    Generador de claves SSH

    Genera pares de claves SSH para autenticación segura.

    Uso:
    1. Selecciona el algoritmo: RSA 2048, RSA 4096, o Ed25519
    2. Introduce un comentario opcional (predeterminado: usuario@nombrehost)
    3. Introduce una frase de contraseña opcional para cifrar la clave privada
    4. Haz clic en Generar

    Salida:
    - Clave pública en formato OpenSSH (ssh-rsa / ssh-ed25519)
    - Clave privada en formato PEM PKCS#8
    - Huella SHA-256

    Nota:
    - Se recomienda RSA 4096 para máxima compatibilidad
    - Las claves con frase de contraseña se cifran usando AES-256-CBC

    Consejo: copia la clave pública y añádela a ~/.ssh/authorized_keys en el servidor remoto.
ui-tool-certgen-name = Generador de certificados
ui-tool-certgen-description = Generador de certificados autofirmados para desarrollo y pruebas
ui-tool-certgen-title = Generador de certificados
ui-tool-certgen-subject = Sujeto
ui-tool-certgen-cn = Nombre común (CN)
ui-tool-certgen-org = Organización (O)
ui-tool-certgen-country = País (C)
ui-tool-certgen-options = Opciones
ui-tool-certgen-key-size = Tamaño de clave
ui-tool-certgen-rsa-2048 = RSA 2048
ui-tool-certgen-rsa-4096 = RSA 4096
ui-tool-certgen-validity = Validez (días)
ui-tool-certgen-san = Nombres alternativos del sujeto
ui-tool-certgen-san-hint = Nombres de host o IP separados por comas (por ejemplo, servidor1.local, 10.0.0.1)
ui-tool-certgen-type = Tipo de certificado
ui-tool-certgen-type-self-signed = Hoja autofirmada
ui-tool-certgen-type-ca-leaf = Par CA + hoja
ui-tool-certgen-generate = Generar
ui-tool-certgen-generating = Generando...
ui-tool-certgen-fingerprint = Huella
ui-tool-certgen-copy = Copiar
ui-tool-certgen-show = Mostrar
ui-tool-certgen-hide = Ocultar
ui-tool-certgen-cert-pem = Certificado (PEM)
ui-tool-certgen-key-pem = Clave privada (PEM)
ui-tool-certgen-ca-cert-pem = Certificado de CA (PEM)
ui-tool-certgen-ca-key-pem = Clave privada de CA (PEM)
ui-tool-certgen-leaf-cert-pem = Certificado hoja (PEM)
ui-tool-certgen-leaf-key-pem = Clave privada hoja (PEM)
ui-tool-certgen-save-pem = Guardar .pem
ui-tool-certgen-save-pfx = Guardar .pfx
ui-tool-certgen-ok = Aceptar
ui-tool-certgen-cancel = Cancelar
ui-tool-certgen-pfx-password-title = Contraseña PFX
ui-tool-certgen-pfx-password-prompt = Introduce una contraseña para el archivo PFX (puede estar vacía):
ui-tool-certgen-error-cn-required = Introduce un nombre común (CN).
ui-tool-certgen-error-invalid-validity = Introduce un número de días válido (1 o más).
ui-tool-certgen-error-generation = Falló la generación del certificado: { $error }
ui-tool-certgen-error-export = Falló la exportación PFX: { $error }
ui-tool-certgen-pem-filter = Certificado PEM
ui-tool-certgen-pfx-filter = PFX/PKCS#12
ui-tool-certgen-help =
    Generador de certificados

    Genera certificados X.509 autofirmados para desarrollo y pruebas.

    Uso:
    Configura el sujeto, la validez, el tamaño de clave y los SAN, luego genera y exporta el certificado.
ui-tool-pwdaudit-name = Auditor de contraseñas
ui-tool-pwdaudit-description = Analizador de fortaleza de contraseñas con comprobaciones de cumplimiento de políticas
ui-tool-pwdaudit-title = Comprobador de política de contraseñas
ui-tool-pwdaudit-input = Contraseña
ui-tool-pwdaudit-placeholder = Introduce una contraseña
ui-tool-pwdaudit-show = Mostrar contraseña
ui-tool-pwdaudit-hide = Ocultar contraseña
ui-tool-pwdaudit-policy = Política
ui-tool-pwdaudit-policy-nist = NIST 800-63B
ui-tool-pwdaudit-policy-anssi = ANSSI
ui-tool-pwdaudit-policy-custom = Personalizada
ui-tool-pwdaudit-strength = Fortaleza
ui-tool-pwdaudit-length = Longitud
ui-tool-pwdaudit-uppercase = Mayúsculas
ui-tool-pwdaudit-lowercase = Minúsculas
ui-tool-pwdaudit-digits = Dígitos
ui-tool-pwdaudit-symbols = Símbolos
ui-tool-pwdaudit-entropy = Entropía
ui-tool-pwdaudit-common = Contraseña común
ui-tool-pwdaudit-patterns = Patrones detectados
ui-tool-pwdaudit-pass = Correcto
ui-tool-pwdaudit-fail = Fallo
ui-tool-pwdaudit-warn = Aviso
ui-tool-pwdaudit-score-weak = Débil
ui-tool-pwdaudit-score-fair = Aceptable
ui-tool-pwdaudit-score-good = Buena
ui-tool-pwdaudit-score-strong = Fuerte
ui-tool-pwdaudit-empty = Introduce una contraseña para analizar su fortaleza
ui-tool-pwdaudit-entropy-bits = { $bits } bits
ui-tool-pwdaudit-length-detail = { $length } caracteres (mínimo: { $minimum })
ui-tool-pwdaudit-pattern-repeat = Caracteres repetidos
ui-tool-pwdaudit-pattern-sequence = Caracteres secuenciales
ui-tool-pwdaudit-pattern-keyboard = Patrón de teclado
ui-tool-pwdaudit-not-in-common-list = No está en la lista de contraseñas comunes
ui-tool-pwdaudit-in-common-list = Encontrada en la lista de contraseñas comunes
ui-tool-pwdaudit-help =
    Comprobador de política de contraseñas

    Analiza la fortaleza de la contraseña frente a estándares de la industria.

    Políticas:
    - NIST 800-63B: se centra en la longitud sobre la complejidad. Mínimo 8 caracteres, comprueba frente a contraseñas comunes.
    - ANSSI: estándar francés que requiere 12+ caracteres con mayúsculas, minúsculas, dígitos y símbolos.
    - Personalizada: configura tus propias reglas.

    El análisis incluye:
    - Cobertura de clases de caracteres
    - Cálculo de entropía de Shannon
    - Comprobación en el diccionario de contraseñas comunes (top 100)
    - Detección de patrones (recorridos de teclado, secuencias, repeticiones)
    - Puntuación de fortaleza general (0-100)
ui-tool-password-saved-elsewhere =
    { $count ->
        [one] { $count } más guardado en otro modo.
       *[other] { $count } más guardados en otros modos.
    }
ui-tool-password-crack-seconds =
    { $count ->
        [one] { $count } segundo
       *[other] { $count } segundos
    }
ui-tool-password-crack-minutes =
    { $count ->
        [one] { $count } minuto
       *[other] { $count } minutos
    }
ui-tool-password-crack-hours =
    { $count ->
        [one] { $count } hora
       *[other] { $count } horas
    }
ui-tool-password-crack-days =
    { $count ->
        [one] { $count } día
       *[other] { $count } días
    }
ui-tool-password-crack-years =
    { $count ->
        [one] { $count } año
       *[other] { $count } años
    }
ui-tool-password-crack-centuries =
    { $count ->
        [one] { $count } siglo
       *[other] { $count } siglos
    }
ui-tool-password-remember-settings-note = Vuelve a abrir la herramienta donde la dejó. Se guarda en este equipo, en la carpeta de configuración de Heimdall, legible solo por su cuenta.
ui-tool-sshkey-error = No se pudo generar la clave: { $error }
ui-tool-sshkey-save-failed = No se pudo guardar: { $error }
ui-tool-certgen-save-failed = No se pudo guardar: { $error }
ui-tunnels-page-title = Túneles activos
ui-import-dropped-rd-gateway = a través de una puerta de enlace de Escritorio remoto
ui-error-rd-gateway = Este servidor se alcanza a través de la puerta de enlace de Escritorio remoto { $gateway }, que el cliente integrado todavía no sabe atravesar.
ui-error-credential-guard-required = Se requiere Credential Guard, pero no está activo en este equipo o no se pudo comprobar su estado
ui-profile-resolution-auto = Automático (recomendado)
ui-profile-resolution-auto-desc = Heimdall elige el mejor modo según el monitor del equipo y si la sesión está en pantalla completa o en ventana.
ui-profile-resolution-multi-monitor = Varios monitores
ui-profile-resolution-multi-monitor-unavailable = Varios monitores (requiere más de un monitor)
ui-resolution-mode-auto = Automático
ui-resolution-mode-multi-monitor = Varios monitores
ui-profile-aspect-ratio = Relación de aspecto
ui-profile-aspect-stretch = Ajustar (rellenar)
ui-profile-aspect-ratio-choice = { $wide }:{ $high }
ui-profile-rdp-session-mode = Modo de sesión
ui-profile-rdp-mode-embedded = Incrustado (integrado)
ui-profile-rdp-mode-external = Externo (mstsc.exe)
ui-profile-rdp-mode-external-desc = Iniciar RDP en una ventana separada de mstsc.exe. Conexión a Escritorio remoto pide la contraseña por sí misma.
ui-profile-field-rd-gateway = Servidor de puerta de enlace de RD
ui-profile-rd-gateway-placeholder = rdgateway.ejemplo.com (vacío = conexión directa)
ui-profile-rd-gateway-hint = Puerta de enlace de Escritorio remoto de Microsoft usada para llegar a este host por HTTPS. No es lo mismo que el host de salto SSH configurado arriba.
ui-profile-rd-gateway-mstsc = Con una puerta de enlace, este servidor se abre en Conexión a Escritorio remoto (mstsc.exe): el cliente integrado todavía no sabe atravesarla.
ui-profile-error-rd-gateway = La puerta de enlace de RD debe ser un nombre de host o dirección IP válido.
ui-dialog-import-dropped = Importado con ajustes que el cliente integrado todavía no usa:
ui-dialog-import-dropped-item = { $name }: { $settings }
ui-dialog-import-dropped-separator = {", "}
ui-import-dropped-external-client = abierto en un programa externo
ui-import-dropped-x11 = reenvío X11
ui-import-dropped-rdp-printers = impresoras
ui-import-dropped-rdp-com-ports = puertos serie
ui-import-dropped-rdp-smart-cards = tarjetas inteligentes
ui-import-dropped-rdp-webcam = cámara web
ui-import-dropped-rdp-usb = dispositivos USB
ui-import-dropped-rdp-microphone = micrófono
ui-import-dropped-rdp-multi-monitor = varios monitores
ui-import-dropped-rdp-resize-delay = un retraso de redimensionado de { $ms } ms, fuera de rango (se aplica el valor global)
ui-import-dropped-citrix-cache-launch = inicio desde la caché de Citrix Workspace, no importado
ui-import-dropped-local-post-connect = { $count ->
    [one] secuencia posterior a la conexión de { $count } paso, que un shell local nunca ejecuta
   *[other] secuencia posterior a la conexión de { $count } pasos, que un shell local nunca ejecuta
}
ui-import-dropped-command-library-links = { $count ->
    [one] { $count } paso posterior a la conexión vinculado a la biblioteca de comandos, importado sin su vínculo
   *[other] { $count } pasos posteriores a la conexión vinculados a la biblioteca de comandos, importados sin sus vínculos
}
ui-import-dropped-elevation = elevación "{ $mode }", ahora se ejecuta como administrador en su propia ventana
ui-import-dropped-scheduled-time = hora de conexión programada ilegible, ahora { $time }
ui-import-elevation-auto = Automática (gsudo, después recurre a ventana externa)
ui-import-elevation-gsudo = Solo gsudo (terminal incrustada)
ui-import-elevation-runas = Ventana externa (compatible con AdminByRequest)
ui-import-elevation-unknown = desconocida
ui-citrix-import-title = Aplicaciones de Citrix
ui-citrix-import-none = No se encontraron aplicaciones de Citrix en la caché local. Abre Citrix Workspace y conecta primero a una tienda.
ui-citrix-import-confirm = { $count ->
    [one] ¿Importar { $count } aplicación de Citrix desde la caché local de Workspace?
   *[other] ¿Importar { $count } aplicaciones de Citrix desde la caché local de Workspace?
}
ui-citrix-import-summary = Importación de Citrix terminada. Añadidas: { $added }, actualizadas: { $updated }, ya al día: { $unchanged }.
ui-citrix-import-no-launch-lines = El almacén está bloqueado o no disponible: no se guardaron las líneas de inicio de la caché de Workspace. Estas aplicaciones se inician a través de su StoreFront.
ui-citrix-cache-folder-missing = No se encontró la carpeta de caché de Citrix SelfService.
ui-citrix-cache-no-files = No se encontraron archivos de caché de Citrix. Abre Citrix Workspace y conecta primero a una tienda.
ui-citrix-cache-unreadable = { $file }: { $detail }
ui-fullscreen-exit = Salir de pantalla completa
ui-fullscreen-exit-tooltip = F11, Ctrl+Mayús+F11, o Escape fuera de un terminal o de un escritorio remoto
ui-files-selected-with-size = { $selection } ({ $size })
ui-files-special-mark = { $name } ({ $kind })
ui-files-tooltip-type = Tipo: { $kind }
ui-files-tooltip-size = Tamaño: { $size }
ui-files-tooltip-modified = Modificado: { $at }
ui-files-tooltip-permissions = Permisos: { $permissions }
ui-files-tooltip-owner = Propietario: { $owner }
ui-files-tooltip-time = { $day } { $time } UTC
ui-tree-expand-all = Expandir todo
ui-tree-collapse-all = Contraer todo
ui-sidebar-hide-tooltip = Ocultar barra lateral (Ctrl+B)
ui-sidebar-show-tooltip = Mostrar barra lateral (Ctrl+B)
ui-nav-quick-connect = Conexión rápida (Ctrl+K)
ui-nav-quick-connect-tooltip = Conexión rápida (Ctrl+K)
ui-hostkey-algorithm = Algoritmo: { $algorithm }
ui-tunnels-column-started = Iniciado
ui-tunnels-column-state = Estado
ui-tunnels-column-connections = Conexiones
ui-tunnels-manage-gateways = Gestionar pasarelas en Ajustes...
ui-settings-powershell-policy = Política de ejecución de PowerShell
ui-settings-powershell-policy-hint = Se aplica al iniciar sesiones locales de PowerShell/pwsh
ui-settings-powershell-policy-default = Predeterminada
ui-settings-ctrl-v = Ctrl+V en un terminal
ui-settings-ctrl-v-always = Pega
ui-settings-ctrl-v-outside = Pega, salvo en programas a pantalla completa (vim, less...)
ui-settings-ctrl-v-never = Se envía a la sesión (Ctrl+Mayús+V pega)
ui-settings-ctrl-k = Ctrl+K en un terminal
ui-settings-ctrl-k-quick-connect = Abre la conexión rápida
ui-settings-ctrl-k-send = Se envía a la sesión (Ctrl+Mayús+K abre la conexión rápida)
ui-connect-via = vía { $route }

## Translations of text written in English first.
ui-desktop-anti-idle = Anti-inactividad
ui-desktop-anti-idle-tooltip = La anti-inactividad mantiene viva esta sesión. Haga clic para desactivarla en esta sesión.
ui-desktop-stabilizing = Estabilizando la sesión... { $seconds }s
ui-desktop-stabilizing-tooltip = El cambio de tamaño automático se pausa mientras la sesión se estabiliza. Use el menú Resolución, Omitir estabilización, para reanudar ahora.
ui-desktop-keys-f11 = F11
ui-dialog-close-transfers-body = Hay una transferencia de archivos en curso en "{ $name }". Cerrar ahora la cancela. ¿Cerrar de todos modos?
ui-dialog-close-transfers-title = Transferencia en curso
ui-dialog-import-host-keys = Servidores SSH de confianza transferidos: { $keys ->
    [one] { $keys } clave
   *[other] { $keys } claves
} y { $pins ->
    [one] { $pins } huella
   *[other] { $pins } huellas
}.
ui-dialog-import-host-keys-failed = No se pudieron transferir los servidores SSH de confianza: { $detail }
ui-dialog-import-scheduled = Conexiones programadas transferidas: { $count }
ui-dialog-import-scheduled-failed = No se pudieron transferir las conexiones programadas: { $detail }
ui-dialog-paste-dangerous-body = El texto contiene { $command }, un comando que puede destruir datos o detener la máquina. Revíselo antes de que llegue al shell.
ui-dialog-paste-dangerous-confirm = Pegar de todos modos
ui-dialog-paste-truncated = La vista previa está truncada. Se pegará el contenido completo del portapapeles si continúas.
ui-dialog-paste-dangerous-title = ¿Pegar un comando peligroso?
ui-dialog-session-logging-body = Cada sesión de terminal se escribirá en un archivo: lo que escribe y lo que se muestra, incluidas las contraseñas o tokens que el terminal repita. ¿Activarlo?
ui-dialog-session-logging-confirm = Activar
ui-dialog-session-logging-title = ¿Grabar las transcripciones de las sesiones?
ui-error-winrm-https-gateway = WinRM a través de una puerta de enlace SSH no admite HTTPS. Use HTTP, o conéctese directamente.
ui-error-winrm-tls-failed = La conexión TLS de WinRM a '{ $host }' en el puerto { $port } falló (certificado no confiable o error de negociación).
ui-error-winrm-unreachable = El host WinRM '{ $host }' no es accesible en el puerto { $port } (conexión rechazada o tiempo agotado).
ui-error-winrm-unresolved = No se puede resolver el host WinRM '{ $host }'.
ui-files-back-tooltip = Navegar hacia atrás
ui-files-conflict-action = Acción
ui-files-conflict-apply = Aplicar
ui-files-conflict-apply-all = Aplicar a todos:
ui-files-conflict-destination = Destino
ui-files-conflict-folder-skip = Esta carpeta y todo su contenido previsto se omitirán.
ui-files-conflict-hint = Elija qué debe hacer Heimdall antes de que empiece la transferencia.
ui-files-conflict-rename = Renombrar automáticamente
ui-files-conflict-replace = Reemplazar
ui-files-conflict-skip = Omitir
ui-files-conflict-summary = { $count ->
    [one] { $count } destino en conflicto
   *[other] { $count } destinos en conflicto
}
ui-files-conflict-title = Conflictos de archivos
ui-files-error-destination-not-a-file = Envío rechazado: el destino ya existe y no es un archivo normal.
ui-files-error-is-link = No se pueden cambiar los permisos de un enlace simbólico: el servidor cambiaría los de su destino.
ui-files-error-replace-not-safe = Envío rechazado: el destino ya existe y el servidor no puede reemplazarlo de forma segura, así que se ha dejado como estaba.
ui-files-error-left-aside = El reemplazo se interrumpió. Si falta el archivo, su versión anterior está en el servidor como archivo oculto "{ $name }": muestre los archivos ocultos y cámbiele el nombre.
ui-files-set-aside-missing = Heimdall encontró "{ $name }" en el servidor: una copia guardada al reemplazar un archivo, cuyo reemplazo nunca llegó. El archivo del que se hizo no está en esta carpeta, así que esta copia contiene su único contenido. Heimdall la dejó donde estaba.
ui-files-set-aside-present = Heimdall encontró "{ $name }" en el servidor: una copia guardada al reemplazar un archivo, que debería haberse eliminado después. El archivo del que se hizo está en esta carpeta, así que no falta nada; esta copia contiene la versión anterior. Heimdall la dejó donde estaba.
ui-files-set-aside-unread = Heimdall encontró "{ $name }" en el servidor: una copia guardada al reemplazar un archivo. Algunas líneas de esta carpeta no se pudieron leer: compruebe si el original está.
ui-files-error-name-unreadable = Este servidor envió un nombre que Heimdall no puede leer. No se hizo nada con él.
ui-files-error-name-unreadable-started = Este servidor envió un nombre que Heimdall no puede leer. Es posible que algunos elementos ya se hayan eliminado.
ui-files-error-session-refused = El servidor rechazó otra sesión en esta conexión. Copiar en el servidor y sudo necesitan una.
ui-files-loss = Reemplazar este archivo hace perder: { $what }.
ui-files-loss-save = Guardar sobre "{ $name }" hace perder: { $what }.
ui-files-loss-owner = su propietario
ui-files-loss-acl = su lista de acceso (ACL)
ui-files-loss-capabilities = sus capacidades
ui-files-loss-attributes = sus atributos extendidos
ui-files-loss-label = su etiqueta de seguridad
ui-files-home-tooltip = Ir al directorio de inicio
ui-profile-experience = Experiencia visual
ui-profile-experience-composition = Activar la composición de escritorio
ui-profile-experience-font-smoothing = Activar el suavizado de fuentes (ClearType)
ui-profile-experience-no-animations = Desactivar las animaciones de menús
ui-profile-experience-no-cursor-shadow = Desactivar la sombra del cursor
ui-profile-experience-no-drag = Desactivar el arrastre de ventana completa
ui-profile-experience-no-themes = Desactivar los temas
ui-profile-experience-no-wallpaper = Desactivar el fondo de escritorio
ui-profile-field-passphrase = Frase de contraseña de la clave
ui-profile-legacy-algorithms-hint = Los intercambios de claves SHA-1, los cifrados CBC, HMAC-SHA1 y las claves de host RSA SHA-1 se ofrecen después de los actuales. Úselo solo para un dispositivo que no conozca nada más reciente.
ui-profile-passphrase-clear-tooltip = Quitar la frase de contraseña guardada para esta sesión
ui-profile-passphrase-hint = Solo sirve para descifrar la clave SSH elegida. Déjelo vacío si la clave no tiene frase de contraseña o la desbloquea un agente SSH.
ui-profile-passphrase-saved = Frase de contraseña guardada
ui-profile-skip-cert-hint = Desactiva la verificación del certificado TLS. Úselo solo para hosts internos de confianza con certificados autofirmados.
ui-profile-toggle-anti-idle = Activar el mantenimiento anti-inactividad
ui-profile-toggle-auto-reconnect = Reconectar automáticamente
ui-profile-toggle-legacy-algorithms = Permitir algoritmos antiguos para dispositivos viejos
ui-profile-toggle-several-servers = Varios servidores responden en esta dirección: preguntar por cada certificado nuevo
ui-profile-use-ssl-hint = Usa WinRM sobre HTTPS, normalmente el puerto 5986. HTTP usa normalmente el puerto 5985.
ui-profile-winrm-gateway-http = El SSL de WinRM se desactiva cuando se elige una puerta de enlace SSH. WinRM a través de una puerta de enlace usa HTTP dentro del túnel SSH local.
ui-profile-winrm-tls-on-http-port = TLS está activado pero el puerto es el predeterminado sin cifrar, { $http }; WinRM sobre TLS escucha en { $https }.
ui-settings-anti-idle-interval = Intervalo anti-inactividad (0 = desactivado)
ui-settings-anti-idle-refused = El intervalo anti-inactividad debe ser 0, o estar entre { $min } y { $max } segundos.
ui-settings-anti-idle-unit = s
ui-settings-rdp-auto-reconnect = Reconexión automática
ui-settings-rdp-multi-monitor = Multimonitor
ui-settings-rdp-audio-capture = Captura de audio (micrófono)
ui-settings-rdp-redirect-printers = Redirigir impresoras
ui-settings-rdp-redirect-com-ports = Redirigir puertos COM
ui-settings-rdp-redirect-smart-cards = Redirigir tarjetas inteligentes
ui-settings-rdp-redirect-webcam = Redirigir webcam
ui-settings-rdp-redirect-usb = Redirigir dispositivos USB
ui-settings-rdp-bitmap-cache = Mantener la caché de mapas de bits en disco
ui-settings-rdp-compression = Compresión
ui-settings-rdp-hardware-acceleration = Renderizado acelerado por hardware
ui-settings-rdp-strict-server-auth = Autenticación estricta del servidor
ui-settings-session-logging-record = Grabar las transcripciones de las sesiones (lo que muestra cada terminal, incluida la entrada)
ui-settings-session-logging-warning = Las transcripciones guardan lo que escribe y lo que se muestra, incluidas las contraseñas o tokens que el terminal repita. Mantenga privada la carpeta de registros.
ui-settings-ssh-keep-alive-hint = Con qué frecuencia Heimdall envía mantenimientos de conexión SSH en sesiones, SFTP, túneles y puertas de enlace, para que un cortafuegos o el servidor no corte una conexión inactiva. Se aplica a las conexiones abiertas después del cambio.
ui-settings-ssh-keep-alive-interval = Intervalo de mantenimiento SSH
ui-settings-ssh-keep-alive-refused = El intervalo de mantenimiento SSH debe estar entre { $min } y { $max } segundos.
ui-settings-ssh-session = Sesión
ui-settings-sftp = Navegador SFTP
ui-settings-sftp-browser-enabled = Activar el explorador SFTP integrado
ui-settings-sftp-auto-open = Abrir automáticamente el panel SFTP al conectar por SSH
ui-settings-sftp-follow = SFTP sigue el directorio de trabajo de SSH
ui-settings-dock-local-browser = Acoplar un explorador de archivos junto a los shells locales
ui-settings-local-follow = El explorador local sigue el directorio de trabajo del shell
ui-settings-sftp-companion-width = Ancho del panel SFTP
ui-settings-sftp-companion-width-hint = Parte del área de sesión que ocupa el panel SFTP junto a un shell SSH. Se aplica a los paneles abiertos después del cambio; editable cuando el explorador SFTP y su apertura automática están activados.
ui-settings-sftp-companion-width-refused = El ancho del panel SFTP debe estar entre { $min } y { $max } por ciento.
ui-settings-percent-unit = %
ui-settings-ssh-tmout-reset-interval = Intervalo de reinicio de TMOUT (0 = desactivado)
ui-settings-ssh-tmout-reset-refused = El intervalo de reinicio de TMOUT de SSH debe estar entre { $min } y { $max } segundos.
ui-status-link-not-a-folder = { $name } no apunta a una carpeta.
ui-status-winrm-certificate-skipped = Se omitió la validación del certificado TLS de WinRM para esta sesión.
ui-status-ftp-cleartext = La sesión FTP a { $host }:{ $port } está usando un canal en texto claro. Las credenciales y el contenido de los archivos se transmiten sin cifrar. Usa SFTP o FTPS cuando estén disponibles.
ui-status-citrix-launching = Iniciando sesión de Citrix...
ui-status-citrix-launched = Sesión de Citrix iniciada: { $name }
ui-status-citrix-workspace-not-found = No se encontró Citrix Workspace. Instala Citrix Workspace App.
ui-status-citrix-invalid-storefront = URL de StoreFront de Citrix no válida. Usa una URL absoluta HTTP o HTTPS.
ui-status-citrix-storefront-credentials = La URL de StoreFront de Citrix no puede contener credenciales.
ui-status-citrix-invalid-ica-file = El archivo ICA debe ser un archivo .ica de este equipo, no de un recurso compartido de red.
ui-status-citrix-not-configured = No hay ninguna URL de StoreFront ni archivo ICA de Citrix configurado.
ui-status-citrix-launch-failed = No se pudo iniciar la sesión de Citrix.
ui-status-citrix-not-started = No se pudo iniciar la sesión de Citrix: { $reason }
ui-status-citrix-command-rejected = El comando de inicio de Citrix contiene caracteres prohibidos (|, &, ;, `, $, saltos de línea).
ui-status-citrix-vault-locked = Desbloquea el almacén antes de iniciar esta sesión de Citrix.
ui-citrix-tab-storefront = StoreFront: { $url }
ui-citrix-tab-application = Aplicación: { $name }
ui-citrix-tab-mode-cache = Modo: caché de SelfService
ui-citrix-tab-mode-ica-file = Modo: archivo ICA
ui-citrix-tab-mode-storefront = Modo: StoreFront
ui-citrix-tab-launched-at = Inicio: { $time }
ui-citrix-tab-launcher-exit = Código de salida del iniciador: { $code }
ui-citrix-tab-launching = Iniciando sesión de Citrix...
ui-citrix-tab-running = Conectado. PID del cliente Citrix: { $pid }
ui-citrix-tab-not-found = Aún no se encontró el cliente Citrix. Puede que la sesión todavía se esté iniciando.
ui-citrix-tab-ended = Desconectado. El cliente Citrix (PID: { $pid }) terminó.
ui-citrix-tab-shared = La sesión usa un cliente Citrix que ya estaba en ejecución: no se puede distinguir de las demás sesiones.
ui-citrix-tab-launcher-failed = El iniciador de Citrix falló con el código de salida { $code }.
ui-citrix-tab-windows-only = El seguimiento del cliente Citrix solo está disponible en Windows.
ui-citrix-tab-unavailable = No se pudieron listar los clientes Citrix en ejecución: el cliente de esta sesión no se sigue.
ui-citrix-tab-timed-out = Los clientes Citrix en ejecución no se listaron a tiempo, varias veces seguidas: el cliente de esta sesión ya no se sigue.
ui-citrix-tab-terminate = Terminar
ui-citrix-tab-force-terminate = Forzar la terminación
ui-citrix-terminate-title = ¿Terminar la sesión de Citrix?
ui-citrix-terminate-body = Se perderá el trabajo sin guardar en la aplicación remota. ¿Seguro que quieres terminarla?
ui-citrix-force-terminate-title = ¿Forzar la terminación de la sesión de Citrix?
ui-citrix-force-terminate-body = El cliente Citrix no se cerró cuando se le pidió. Forzarlo lo detiene de inmediato, con todas las sesiones que ejecuta: se perderá el trabajo sin guardar en la aplicación remota. ¿Seguro que quieres forzarla?
ui-citrix-tab-terminating = Pidiendo al cliente Citrix que se cierre...
ui-citrix-tab-force-terminating = Forzando el cierre del cliente Citrix...
ui-citrix-tab-terminate-asked = Se pidió al cliente Citrix que se cerrara.
ui-citrix-tab-terminate-forced = Se forzó el cierre del cliente Citrix.
ui-citrix-tab-terminate-still-running = El cliente Citrix sigue en ejecución después de pedirle que se cerrara.
ui-citrix-tab-terminate-refused = La solicitud para terminar el cliente Citrix falló: taskkill terminó con el código de salida { $code }.
ui-citrix-tab-terminate-timed-out = La solicitud para terminar el cliente Citrix falló: taskkill no respondió a tiempo.
ui-citrix-tab-terminate-not-run = La solicitud para terminar el cliente Citrix falló: no se pudo iniciar taskkill.
ui-status-rdp-external-launched = Cliente externo iniciado: { $name } se abrió en Conexión a Escritorio remoto.
ui-status-rdp-external-launched-gateway = Cliente externo iniciado: { $name } pasa por la puerta de enlace de Escritorio remoto { $gateway }, que el cliente integrado todavía no sabe atravesar, así que se abrió en Conexión a Escritorio remoto.
ui-status-rdp-external-not-windows = Este perfil se abre en Conexión a Escritorio remoto (mstsc.exe), que solo tiene Windows: no se puede abrir en este sistema.
ui-status-rdp-external-launched-through = Cliente externo iniciado: { $name } se abrió en Conexión a Escritorio remoto a través de la puerta de enlace SSH { $gateway }.
ui-status-rdp-external-gateway = Conexión a Escritorio remoto no se abrió, no se alcanzó su puerta de enlace SSH: { $reason }
ui-status-rdp-external-forward = Conexión a Escritorio remoto no se abrió, no se pudo abrir ningún puerto local para su puerta de enlace SSH: { $reason }
ui-status-rdp-external-not-found = No se encontró mstsc.exe en este equipo.
ui-status-rdp-external-not-written = No se pudo escribir el archivo de conexión de Escritorio remoto: { $reason }
ui-status-rdp-external-not-started = mstsc.exe no se inició: { $reason }
ui-status-putty-launched = Cliente externo iniciado: { $name } se abrió en PuTTY.
ui-status-putty-launched-through = Cliente externo iniciado: { $name } se abrió en PuTTY a través de la puerta de enlace SSH { $gateway }.
ui-status-putty-invalid-host = Host de destino no válido (rechazado por la validación de entrada).
ui-status-putty-invalid-username = Usuario SSH no válido (rechazado por la validación de entrada).
ui-status-putty-proxy = Este perfil sale por un proxy de salida, que PuTTY no recibe. Ábralo en una pestaña o quite el proxy.
ui-status-putty-key-file = El archivo de clave { $path } no existe o no se indica con una ruta absoluta: PuTTY no se abrió.
ui-status-putty-host-key = PuTTY no se abrió: { $reason }
ui-status-putty-gateway = PuTTY no se abrió, no se alcanzó su puerta de enlace SSH: { $reason }
ui-status-putty-forward = PuTTY no se abrió, no se pudo abrir ningún puerto local para su puerta de enlace SSH: { $reason }
ui-status-putty-chosen-agent-key = No se abrió PuTTY: esta sesión usa una sola clave de agente elegida, y Heimdall no puede garantizar que PuTTY ofrezca solo esa. Ábrala en una pestaña o quite la clave elegida.
ui-status-agent-key-refused = Sesión abierta sin la clave de agente SSH elegida: el servidor la rechazó y se usó otro método.
ui-status-agent-key-not-signed = Sesión abierta sin la clave de agente SSH elegida: el agente no firmó con ella y se usó otro método.
ui-status-agent-key-not-accepted = Sesión abierta sin la clave de agente SSH elegida: este servidor no acepta claves y se usó otro método.
ui-status-agent-key-at-gateway = En la pasarela { $name }: { $reason }
ui-status-putty-not-found = No se encontró PuTTY. Establece la ruta en Ajustes o instala PuTTY en una carpeta del PATH.
ui-status-putty-not-started = PuTTY no se inició: { $reason }
ui-status-x11-server-not-found = No se encontró ningún servidor X11. Instala VcXsrv o Xming para el reenvío X11.
ui-status-winrm-gateway-ntlm = WinRM a través de una puerta de enlace: Kerberos no está disponible, la autenticación pasa a NTLM.
ui-winrm-diagnostic-ntlm-loopback = La autenticación WinRM falló para la identidad de Windows actual. Use una cuenta guardada para localhost o para hosts fuera del dominio.
ui-winrm-diagnostic-wsman-invalid = WinRM recibió una respuesta WSMan no válida. Si esta sesión pasa por una puerta de enlace, compruebe que WinRM usa HTTP dentro del túnel.
ui-tunnels-session-routes = Sesiones a través de una pasarela ({ $count })
ui-tunnels-session-route-local = -
ui-tunnels-session-route-local-tooltip = Transportado dentro de Heimdall: sin puerto local
ui-tunnels-close-all-tooltip = Cierra los túneles abiertos a mano; las sesiones a través de una pasarela siguen abiertas
ui-tab-route-badge = vía
ui-tab-route-badge-healthy = Túneles activos
ui-tab-route-badge-unhealthy = Túneles activos - al menos uno no está saludable
ui-tab-tooltip-endpoint = { $endpoint } ({ $protocol })
ui-tab-tooltip-user = Usuario: { $user }
ui-tab-tooltip-folder = Carpeta: { $folder }
ui-tab-tooltip-state = Estado: { $state }
ui-tab-close-named = Cerrar { $name }
ui-origin-rdp-file = Importado desde archivo RDP
ui-origin-openssh = Importado desde configuración de OpenSSH
ui-origin-putty = Importado desde el registro de PuTTY
ui-origin-mremoteng = Importado desde mRemoteNG
ui-origin-mobaxterm = Importado desde MobaXterm
ui-origin-rdcman = Importado desde RDCMan
ui-desktop-shortcuts = Atajos de teclado...
ui-desktop-shares-clipboard = Portapapeles
ui-desktop-shares-clipboard-tooltip = Redirección del portapapeles
ui-desktop-shares-drives = Unidades
ui-desktop-shares-drives-tooltip = Redirección de unidades
ui-desktop-shares-audio = Sonido
ui-desktop-shares-audio-tooltip = Redirección de audio
ui-desktop-shares-printers = Impresoras
ui-desktop-shares-printers-tooltip = Redirección de impresoras
ui-desktop-shares-com-ports = Puertos COM
ui-desktop-shares-com-ports-tooltip = Redirección de puertos COM
ui-desktop-shares-smart-cards = Tarjetas inteligentes
ui-desktop-shares-smart-cards-tooltip = Redirección de tarjetas inteligentes
ui-desktop-shares-usb = USB
ui-desktop-shares-usb-tooltip = Redirección USB
ui-desktop-shares-multi-monitor = Multimonitor
ui-desktop-shares-multi-monitor-tooltip = Multimonitor
ui-rdp-redirection-on = { $name }: activada
ui-rdp-redirection-off = { $name }: desactivada
ui-rdp-redirection-unsupported = { $name }: aún no compatible con el cliente integrado
ui-rdp-redirections-more = +{ $count }
ui-rdp-redirections-more-tooltip = Mostrar redirecciones desactivadas
ui-rdp-health-healthy = Conectado
ui-rdp-health-transitional = En transición
ui-rdp-health-faulted = Con error
ui-rdp-health-idle = Inactivo
ui-rdp-health-tooltip = Estado de la sesión: { $state }
ui-rdp-phase-preparing = Preparando la sesión de Escritorio remoto incrustada.
ui-rdp-phase-connecting = Conectando...
ui-rdp-phase-loading = Cargando la sesión de escritorio remoto...
ui-rdp-phase-connected = Conectado
ui-rdp-phase-progress = { $phase } ({ $step } de { $steps })
ui-rdp-reconnect-elapsed = { $seconds }s transcurridos
ui-rdp-letterbox-hint = Fija { $width }x{ $height }: cambia el tamaño de la ventana o la resolución para rellenar.
ui-settings-rdp-connect-timeout = Tiempo de espera del vigilante de conexión RDP (0 = desactivado)
ui-settings-rdp-resize-delay = Retraso de estabilización de resolución tras conectar (0 = desactivado)
ui-settings-rdp-resize-delay-refused = El retraso de redimensionado RDP debe ser cero o estar entre { $min } y { $max } ms.
ui-settings-rdp-keep-alive-interval = Intervalo de mantenimiento de la sesión
ui-settings-rdp-keep-alive-interval-refused = El intervalo de mantenimiento RDP debe estar entre { $min } y { $max } ms.
ui-settings-rdp-builtin-compression = Comprimir en el cliente integrado
ui-settings-rdp-builtin-compression-hint = Solo se aplica al cliente RDP integrado, para los perfiles con la compresión RDP activada. Conexión a Escritorio remoto sigue el perfil.
ui-settings-rdp-connect-timeout-off = Desactivado
ui-settings-rdp-connect-timeout-seconds = { $seconds } s
ui-shortcuts-release-desktop = Devolver el teclado desde un escritorio remoto
ui-profile-toggle-strict-server-auth = Requerir validación de identidad del servidor
ui-error-rdp-server-not-authenticated = No se pudo validar la identidad del servidor: las autoridades de certificación de este equipo no avalan su certificado. La autenticación estricta del servidor lo rechaza, aunque se haya aprobado antes.
ui-certificate-subject = Sujeto: { $subject }
ui-certificate-issuer = Emisor: { $issuer }
ui-certificate-validity = Válido desde / hasta: { $from } - { $until }{ $period ->
    [expired] {" "}(caducado)
    [future] {" "}(aún no válido)
   *[current] {""}
}
ui-certificate-validation-issue = Problema de validación: { $issue }
ui-certificate-renewed = Certificado renovado: misma clave, certificado nuevo. El servidor presenta otro certificado con la clave en la que confió. Una renovación es habitual, pero quien tenga la clave también podría haberlo creado: apruébelo solo si espera esta renovación.
ui-certificate-renewed-previous = Certificado registrado válido desde / hasta: { $from } - { $until }
ui-certificate-issue-self-signed = El certificado está autofirmado: ninguna autoridad de certificación lo respalda.
ui-certificate-issue-unknown-issuer = Lo emitió una autoridad de certificación en la que este equipo no confía.
ui-certificate-issue-expired = El certificado ha caducado.
ui-certificate-issue-not-yet-valid = El certificado aún no es válido.
ui-certificate-issue-name-mismatch = El certificado se emitió para otro nombre distinto del de este servidor.
ui-certificate-issue-wrong-purpose = El certificado no está destinado a un servidor: su uso de clave indica otros fines.
ui-certificate-issue-revoked = Su emisor revocó el certificado.
ui-certificate-issue-no-system-store = Este equipo no tiene ninguna autoridad de certificación con la que comprobarlo.
ui-certificate-issue-other = El certificado no superó la validación de este equipo.
ui-session-copy-anonymous-button = Copiar informe anonimizado
ui-error-report-anonymous-header = Informe de diagnóstico { $protocol } (anonimizado)
ui-error-report-kind = Fallo:
ui-error-report-anonymous-hint = Incluye la hora, el número de pasarelas, el tiempo de conexión, la versión de la aplicación y el tipo de fallo. Excluye direcciones de servidor, nombres de pasarela, nombres de cuenta y texto de mensajes de error.
ui-tree-changed-move = Sesiones movidas.
ui-tree-changed-reorder = Sesiones reordenadas.
ui-tree-changed-rename = Sesión renombrada.
ui-tree-changed-folder-move = Carpeta movida.
ui-tree-changed-folder-rename = Carpeta renombrada.
ui-tree-changed-folder-sort = Ordenado de la A a la Z.
ui-tree-undo = Deshacer
ui-status-reordered-one = Se movió { $name } dentro de { $folder }
ui-status-reordered = Se movieron { $count } sesiones dentro de { $folder }
ui-status-folder-sorted = Se ordenó { $folder } de la A a la Z
ui-status-top-level-sorted = Carpetas de primer nivel ordenadas de la A a la Z
ui-status-top-level-sort-failed = No se pudieron ordenar las carpetas de primer nivel.
ui-status-undo-conflict = No se puede deshacer: las sesiones o carpetas afectadas han cambiado desde esta acción.
ui-tree-no-folder-zone = Suelta aquí para sacarlo de su carpeta
ui-tree-no-folder-zone-tooltip = Suelta una sesión o una carpeta aquí para sacarla de su carpeta.
ui-tree-filter-chip-remove = ✕
ui-tree-filter-chip-tooltip = Quitar filtro: { $filter }
ui-tree-filter-result-count = { $shown } / { $total ->
    [one] { $total } sesión
   *[other] { $total } sesiones
}
ui-tree-selection-count = { $count } sesiones seleccionadas
ui-tree-selection-move = Mover
ui-tree-selection-more = Más acciones

## La migración desde el Heimdall PowerShell anterior, como la dice el C#.
ui-legacy-migration-title = Migración desde versión anterior
ui-legacy-migration-offer = Se detectó una instalación anterior de Heimdall en { $path }, con { $profiles ->
    [one] { $profiles } servidor
   *[other] { $profiles } servidores
} y { $gateways ->
    [one] { $gateways } pasarela SSH
   *[other] { $gateways } pasarelas SSH
}. ¿Quieres importar tus servidores y ajustes?
ui-legacy-migration-import = Importar
ui-legacy-migration-decline = No importar
ui-legacy-migration-success = { $count ->
    [one] { $count } servidor importado correctamente.
   *[other] { $count } servidores importados correctamente.
}
ui-legacy-migration-partial = Migración completada con perfiles omitidos: { $examined ->
    [one] { $examined } examinado
   *[other] { $examined } examinados
}, { $imported ->
    [one] { $imported } importado
   *[other] { $imported } importados
}, { $skipped ->
    [one] { $skipped } omitido
   *[other] { $skipped } omitidos
}.
ui-legacy-migration-partial-item = #{ $index } - { $name }: { $reason }
ui-legacy-migration-left-off = Ajustes sin cambiar, porque el cambio debilitaría la seguridad:
ui-legacy-migration-exposed = Perfiles que comparten unidades, USB, cámara web o puertos serie, o que tienen NLA desactivado: { $names }
ui-legacy-migration-review = Revisar ajustes
ui-legacy-migration-kept = Conservados por haberse cambiado aquí: { $names }
ui-legacy-migration-unnamed = Perfil sin nombre
ui-legacy-migration-invalid-field = valor de campo heredado no válido
ui-legacy-migration-omitted = { $count ->
    [one] { $count } perfil omitido adicional no mostrado.
   *[other] { $count } perfiles omitidos adicionales no mostrados.
}
ui-legacy-migration-projects = { $count ->
    [one] { $count } proyecto no se importó: Heimdall no tiene proyectos.
   *[other] { $count } proyectos no se importaron: Heimdall no tiene proyectos.
}
ui-legacy-migration-secrets = Las contraseñas, las frases de contraseña, el PIN y las rutas de programas de la versión anterior no se importan: Heimdall vuelve a pedir cada contraseña en la próxima conexión.
ui-legacy-migration-key-paths = { $count ->
    [one] Se omitió { $count } ruta de clave: no era un archivo en una unidad local (ruta de red, de dispositivo o relativa). Vuelve a elegir la clave en el perfil o la pasarela.
   *[other] Se omitieron { $count } rutas de clave: no eran archivos en una unidad local (rutas de red, de dispositivo o relativas). Vuelve a elegir las claves en los perfiles o las pasarelas.
}
ui-legacy-migration-settings-not-saved = No se pudieron guardar los ajustes de la versión anterior. Consulta el registro para más detalles.
ui-settings-legacy-migration = Migración desde versión anterior
ui-settings-legacy-migration-description = Permitir que la oferta de migración desde la versión anterior vuelva a aparecer en el próximo inicio si la fuente anterior sigue disponible y el inventario de servidores actual está vacío.
ui-settings-legacy-migration-reoffer = Ofrecer migración desde versión anterior en el próximo inicio
ui-settings-legacy-migration-unavailable = Esto solo está disponible después de rechazar una oferta de migración al inicio.
ui-status-legacy-migration-reoffered = La oferta de migración desde la versión anterior puede volver a aparecer en el próximo inicio. No se inició ninguna migración ahora.
ui-status-legacy-migration-reoffer-failed = No se pudo guardar la preferencia de migración desde la versión anterior. No se cambió el comportamiento de inicio existente.
ui-onboarding-sessions-title = Conectar a sesiones
ui-onboarding-sessions-body = Gestiona RDP, SSH, SFTP, VNC y más desde una sola interfaz. Añade tu primera sesión o importa desde MobaXterm, mRemoteNG o RDCMan.
ui-onboarding-add-title = Añade tu primera sesión
ui-onboarding-add-body = El botón + en la parte superior de la lista de sesiones crea una sesión, una herramienta, una carpeta o una pasarela SSH. También puedes importar desde MobaXterm, mRemoteNG o RDCMan.
ui-onboarding-search-title = Encuentra cualquier cosa rápidamente
ui-onboarding-search-body = Filtra sesiones y herramientas mientras escribes. Coincide con nombres, hosts y etiquetas.
ui-onboarding-tools-title = Herramientas integradas
ui-onboarding-tools-body = { $count } herramientas de red, seguridad, codificación y sistema al alcance de tu mano. Accede a ellas desde la pestaña Herramientas o pulsa Ctrl+K.
ui-onboarding-quick-connect-title = Conexión rápida
ui-onboarding-quick-connect-body = Pulsa Ctrl+K para abrir la paleta de comandos. Escribe un nombre de host, dirección IP o nombre de herramienta para conectar o iniciar al instante.
ui-onboarding-settings-title = Ajustes, y este recorrido
ui-onboarding-settings-body = Los valores predeterminados de protocolo, la apariencia y la seguridad están en la pestaña Ajustes. También el botón Volver a mostrar el recorrido, en Recorrido de bienvenida, cuando quieras.
ui-onboarding-skip = Omitir
ui-onboarding-next = Siguiente
ui-onboarding-get-started = Empezar
ui-onboarding-save-failed = Heimdall no pudo guardar la finalización de la configuración. Comprueba el acceso a la carpeta de configuración e inténtalo de nuevo.
ui-settings-onboarding = Recorrido de bienvenida
ui-settings-onboarding-replay = Volver a mostrar el recorrido
ui-settings-onboarding-hint = Repite la breve introducción que se muestra al iniciar por primera vez. Puedes salir en cualquier momento y volver aquí.
ui-profile-rdp-monitors-refresh = Actualizar
ui-profile-resolution-switch-auto = Cambiar a Automático
ui-macros-edit-named = Editar "{ $name }"
# The C# Network tab's connection path diagram.
ui-profile-path-title = Ruta de conexión
ui-profile-path-headline-tunnel = Heimdall creará un túnel SSH antes de abrir la sesión.
ui-profile-path-headline-direct = Heimdall conectará directamente con el host de destino.
ui-profile-path-your-pc = Tu equipo
ui-profile-path-gateway = Pasarela
ui-profile-path-destination = Destino
ui-profile-path-client-tunnel = Túnel local en localhost:{ $port }
ui-profile-path-client-direct = Conexión saliente directa
ui-profile-path-destination-server = Servidor de destino
ui-profile-path-ssh-tunnel = Túnel SSH
ui-profile-path-no-gateway = Ninguna pasarela seleccionada
ui-profile-path-no-ssh-gateway = Ninguna pasarela SSH seleccionada
ui-profile-path-arrow = →
ui-profile-path-session-rdp = Sesión RDP
ui-profile-path-session-ftp = Sesión FTP
ui-profile-path-session-sftp = Sesión SFTP
ui-profile-path-session-ssh = Sesión SSH
ui-profile-path-session-winrm = Sesión WinRM
ui-profile-path-session-vnc = Sesión VNC
ui-profile-path-session-telnet = Sesión Telnet
ui-profile-path-session-citrix = Sesión Citrix
ui-profile-path-session-local = Shell local

ui-tool-sshaudit-name = Auditor de claves SSH
ui-tool-sshaudit-description = Auditor de claves SSH con calificación de fortaleza del algoritmo
ui-tool-sshaudit-title = Auditor de claves SSH
ui-tool-sshaudit-input = Pega la clave SSH (pública o privada, formato OpenSSH o PEM)
ui-tool-sshaudit-browse = Examinar...
ui-tool-sshaudit-details = Detalles de la clave
ui-tool-sshaudit-findings = Resultados de seguridad
ui-tool-sshaudit-algorithm = Algoritmo
ui-tool-sshaudit-key-size = Tamaño de clave
ui-tool-sshaudit-fingerprint = Huella
ui-tool-sshaudit-format = Formato
ui-tool-sshaudit-type = Tipo
ui-tool-sshaudit-public = Clave pública
ui-tool-sshaudit-private = Clave privada
ui-tool-sshaudit-encrypted = Cifrada
ui-tool-sshaudit-yes = Sí
ui-tool-sshaudit-no = No
ui-tool-sshaudit-strong = Fuerte
ui-tool-sshaudit-acceptable = Aceptable
ui-tool-sshaudit-weak = Débil
ui-tool-sshaudit-deprecated = Obsoleto
ui-tool-sshaudit-not-evaluated = No evaluada
ui-tool-sshaudit-bits = { $bits } bits
ui-tool-sshaudit-copy-fingerprint = Copiar huella
ui-tool-sshaudit-empty-state = Pega una clave SSH o busca un archivo de clave para auditar su seguridad
ui-tool-sshaudit-parse-error = No se pudo interpretar la clave proporcionada. Asegúrate de que sea una clave SSH pública o privada válida.
ui-tool-sshaudit-file-too-large = El archivo supera los { $limit } bytes y no se puede auditar.
ui-tool-sshaudit-file-read-error = No se pudo leer el archivo de clave: { $error }
ui-tool-sshaudit-finding-ed25519 = Ed25519 es el algoritmo recomendado: rápido, seguro y compacto
ui-tool-sshaudit-finding-rsa-strong = El tamaño de clave RSA es fuerte ({ $bits } bits)
ui-tool-sshaudit-finding-rsa-ok = RSA de 2048 bits cumple el mínimo, pero se recomiendan 4096
ui-tool-sshaudit-finding-rsa-weak = La clave RSA es demasiado corta ({ $bits } bits); se requiere un mínimo de 2048
ui-tool-sshaudit-finding-dsa = DSA está obsoleto y no debería usarse; migra a Ed25519
ui-tool-sshaudit-finding-ecdsa-strong = ECDSA con curva de { $bits } bits es fuerte
ui-tool-sshaudit-finding-ecdsa-ok = ECDSA de 256 bits es aceptable; considera Ed25519 para mejor rendimiento
ui-tool-sshaudit-finding-unencrypted = La clave privada no está cifrada; añade una frase de contraseña para protegerla
ui-tool-sshaudit-finding-encrypted = La clave privada está cifrada con una frase de contraseña
ui-tool-sshaudit-finding-old-format = El formato PEM antiguo usa cifrado débil basado en MD5; convierte al formato OpenSSH
ui-tool-sshaudit-fleet-title = Cumplimiento de flota SSH (perfiles locales)
ui-tool-sshaudit-fleet-scan = Analizar flota
ui-tool-sshaudit-fleet-export = Exportar CSV
ui-tool-sshaudit-fleet-empty = Haz clic en Analizar flota para auditar sin conexión perfiles SSH locales, pasarelas, certificados y claves de host.
ui-tool-sshaudit-fleet-clean = No se encontraron problemas de cumplimiento en tu flota SSH local.
ui-tool-sshaudit-fleet-incomplete = No se encontró nada anómalo en lo comprobado; el resto no se comprobó.
ui-tool-sshaudit-fleet-error = Error al analizar la flota SSH: { $error }
ui-tool-sshaudit-fleet-target-profile = Perfil
ui-tool-sshaudit-fleet-target-gateway = Pasarela
ui-tool-sshaudit-fleet-target-host-key = Clave de host
ui-tool-sshaudit-fleet-line = [{ $kind }] { $name }: { $what }
ui-tool-sshaudit-fleet-finding-legacy = Permite algoritmos criptográficos heredados (SHA-1 / CBC / ssh-rsa).
ui-tool-sshaudit-fleet-finding-key-missing = El archivo de clave SSH configurado no existe o no se puede leer.
ui-tool-sshaudit-fleet-finding-key-unparseable = El archivo de clave SSH configurado está dañado o en un formato no reconocido.
ui-tool-sshaudit-fleet-finding-unencrypted = La clave privada SSH se guarda sin frase de contraseña.
ui-tool-sshaudit-fleet-finding-cert-missing = El certificado de usuario OpenSSH configurado no existe o no se puede leer.
ui-tool-sshaudit-fleet-finding-cert-invalid = No se pudo analizar el certificado de usuario OpenSSH.
ui-tool-sshaudit-fleet-finding-revoked = La clave de host fijada coincide con una regla local @revoked.
ui-tool-sshaudit-fleet-finding-weak-key = La clave SSH configurada usa un algoritmo o un tamaño débil ({ $algorithm }, { $bits } bits).
ui-tool-sshaudit-fleet-finding-weak-key-unsized = La clave SSH configurada usa un algoritmo o un tamaño débil ({ $algorithm }).
ui-tool-sshaudit-fleet-more =
    { $count ->
        [one] { $count } hallazgo más no se muestra; la exportación CSV los contiene todos.
       *[other] { $count } hallazgos más no se muestran; la exportación CSV los contiene todos.
    }
ui-tool-sshaudit-fleet-finding-cert-expired = El certificado de usuario OpenSSH caducó el { $date }.
ui-tool-sshaudit-fleet-finding-hostkey-algorithm = La clave de host fijada usa el algoritmo antiguo { $algorithm } (prefiera ssh-ed25519 o rsa-sha2-*).
ui-tool-sshaudit-fleet-finding-hostkey-short = La clave de host RSA fijada es demasiado corta ({ $bits } bits, mínimo { $minimum }).
ui-tool-sshaudit-fleet-profiles =
    { $count ->
        [one] { $count } perfil
       *[other] { $count } perfiles
    }
ui-tool-sshaudit-fleet-gateways =
    { $count ->
        [one] { $count } pasarela
       *[other] { $count } pasarelas
    }
ui-tool-sshaudit-fleet-host-keys =
    { $count ->
        [one] { $count } clave de host
       *[other] { $count } claves de host
    }
ui-tool-sshaudit-fleet-critical =
    { $count ->
        [one] { $count } crítico
       *[other] { $count } críticos
    }
ui-tool-sshaudit-fleet-warnings =
    { $count ->
        [one] { $count } advertencia
       *[other] { $count } advertencias
    }
ui-tool-sshaudit-fleet-not-checked =
    { $count ->
        [one] { $count } sin comprobar
       *[other] { $count } sin comprobar
    }
ui-tool-sshaudit-fleet-finding-cert-expiring =
    { $days ->
        [one] El certificado de usuario OpenSSH caduca en { $days } día ({ $date }).
       *[other] El certificado de usuario OpenSSH caduca en { $days } días ({ $date }).
    }
ui-tool-sshaudit-help =
    Auditor de claves SSH

    Analiza la seguridad de las claves SSH y proporciona recomendaciones.

    Uso:
    1. Pegue una clave SSH (pública o privada) en el área de texto, O
    2. Haga clic en Examinar para cargar un archivo de clave

    Formatos admitidos:
    - Claves públicas OpenSSH (ssh-rsa, ssh-ed25519, ecdsa-sha2-*)
    - Claves privadas OpenSSH
    - Formato PEM (PKCS#1, PKCS#8)

    Comprobaciones de seguridad:
    - Fortaleza del algoritmo (Ed25519 > ECDSA > RSA > DSA)
    - Adecuación del tamaño de clave (RSA: mín. 2048, recomendado 4096)
    - Estado de cifrado (se señalan las claves privadas sin cifrar)
    - Seguridad del formato (cifrado PEM antiguo vs OpenSSH moderno)

    El análisis de cumplimiento de la flota lee los archivos de clave y de certificado que indican sus perfiles y pasarelas locales, y las claves de host en las que confía, sin conectarse. No se incluyen los perfiles ni las pasarelas de las fuentes compartidas.

ui-tool-sshserveraudit-name = Auditoría de servidor SSH
ui-tool-sshserveraudit-description = Auditoría criptográfica de los algoritmos de intercambio de claves, clave de host, cifrado y MAC de un servidor SSH
ui-tool-sshserveraudit-title = Auditoría de servidor SSH
ui-tool-sshserveraudit-host = Host
ui-tool-sshserveraudit-host-watermark = Nombre de host o dirección IP
ui-tool-sshserveraudit-port = Puerto
ui-tool-sshserveraudit-audit = Auditar
ui-tool-sshserveraudit-cancel = Cancelar
ui-tool-sshserveraudit-progress = Leyendo los algoritmos del servidor...
ui-tool-sshserveraudit-empty-state = Introduzca un host y un puerto para auditar los algoritmos que ofrece su servidor SSH
ui-tool-sshserveraudit-grade = Nota
ui-tool-sshserveraudit-findings = Hallazgos
ui-tool-sshserveraudit-algorithms = Algoritmos anunciados
ui-tool-sshserveraudit-recommendation = Refuerzo de sshd_config recomendado
ui-tool-sshserveraudit-copy-report = Copiar informe
ui-tool-sshserveraudit-export-html = Exportar a HTML
ui-tool-sshserveraudit-export-csv = Exportar a CSV
ui-tool-sshserveraudit-copy-drop-in = Copiar archivo sshd_config.d
ui-tool-sshserveraudit-error-host = Introduzca un nombre de host o una dirección IP válidos
ui-tool-sshserveraudit-error-port = El puerto debe estar entre 1 y 65535
ui-tool-sshserveraudit-error-timeout = El servidor no respondió a tiempo
ui-tool-sshserveraudit-error-connect = No se pudo abrir la conexión
ui-tool-sshserveraudit-error-failed = El servidor no respondió como un servidor SSH, o cerró la conexión
ui-tool-sshserveraudit-badge-anssi-pass = ANSSI / SecNumCloud: CONFORME
ui-tool-sshserveraudit-badge-anssi-fail = ANSSI / SecNumCloud: NO CONFORME
ui-tool-sshserveraudit-badge-pq-yes = KEX poscuántico: sí
ui-tool-sshserveraudit-badge-pq-no = KEX poscuántico: no
ui-tool-sshserveraudit-badge-strict-yes = KEX estricto: sí
ui-tool-sshserveraudit-badge-strict-no = KEX estricto: no
ui-tool-sshserveraudit-finding-ssh1 = Se anuncia el protocolo SSH-1 obsoleto. Desactive el protocolo 1 de inmediato.
ui-tool-sshserveraudit-finding-pq-supported = Se anuncia un intercambio de claves híbrido poscuántico.
ui-tool-sshserveraudit-finding-pq-missing = No se anuncia ningún KEX híbrido poscuántico (mlkem768x25519-sha256 / sntrup761x25519-sha512).
ui-tool-sshserveraudit-finding-strict-kex = Se anuncia la extensión KEX estricto (mitigación de Terrapin, CVE-2023-48795).
ui-tool-sshserveraudit-finding-terrapin = Falta la extensión KEX estricto aunque se ofrece ChaCha20-Poly1305 o CBC+EtM (Terrapin, CVE-2023-48795).
ui-tool-sshserveraudit-finding-unknown = { $count ->
    [one] { $count } algoritmo fuera de las tablas de Heimdall: compruébelo a mano. Mientras Heimdall no lo califique, impide el A+ y la conformidad ANSSI.
   *[other] { $count } algoritmos fuera de las tablas de Heimdall: compruébelos a mano. Mientras Heimdall no los califique, impiden el A+ y la conformidad ANSSI.
}
ui-tool-sshserveraudit-finding-ed25519 = El algoritmo moderno de clave de host Ed25519 está disponible.
ui-tool-sshserveraudit-finding-ed25519-missing = El servidor no anuncia una clave de host ssh-ed25519.
ui-tool-sshserveraudit-finding-insecure = { $count ->
    [one] { $count } algoritmo inseguro anunciado (SHA-1, MD5, CBC antiguo, RC4, 3DES, Blowfish, o ssh-dss/ssh-rsa).
   *[other] { $count } algoritmos inseguros anunciados (SHA-1, MD5, CBC antiguo, RC4, 3DES, Blowfish, o ssh-dss/ssh-rsa).
}
ui-tool-sshserveraudit-finding-weak = { $count ->
    [one] { $count } algoritmo débil u obsoleto anunciado (cifrados CBC, MAC sin EtM o cortos, o zlib antes de la autenticación).
   *[other] { $count } algoritmos débiles u obsoletos anunciados (cifrados CBC, MAC sin EtM o cortos, o zlib antes de la autenticación).
}
ui-tool-sshserveraudit-finding-anssi = Los algoritmos anunciados cumplen la base ANSSI / SecNumCloud.
ui-tool-sshserveraudit-note-pq-hybrid = KEX híbrido poscuántico
ui-tool-sshserveraudit-note-sha1-dh = SHA-1 débil o grupo DH pequeño
ui-tool-sshserveraudit-note-dh2048 = Grupo DH de 2048 bits; prefiera Curve25519 o ML-KEM
ui-tool-sshserveraudit-note-legacy-host-key = Firma SHA-1 o DSA antigua
ui-tool-sshserveraudit-note-broken-cipher = Cifrado roto o antiguo
ui-tool-sshserveraudit-note-cbc = Modo CBC obsoleto; prefiera AEAD o CTR
ui-tool-sshserveraudit-note-non-etm = MAC sin EtM; prefiera -etm@openssh.com
ui-tool-sshserveraudit-note-weak-mac = MAC débil o truncado
ui-tool-sshserveraudit-note-zlib = zlib antes de la autenticación; prefiera zlib@openssh.com o none
ui-tool-sshserveraudit-note-unknown = No figura en las tablas de algoritmos de Heimdall; compruébelo a mano
ui-tool-sshserveraudit-category-kex = Intercambio de claves
ui-tool-sshserveraudit-category-host-key = Clave de host
ui-tool-sshserveraudit-category-encryption = Cifrado
ui-tool-sshserveraudit-category-mac = MAC
ui-tool-sshserveraudit-category-compression = Compresión
ui-tool-sshserveraudit-rating-post-quantum = Poscuántico
ui-tool-sshserveraudit-rating-strong = Sólido
ui-tool-sshserveraudit-rating-acceptable = Aceptable
ui-tool-sshserveraudit-rating-weak = Débil
ui-tool-sshserveraudit-rating-insecure = Inseguro
ui-tool-sshserveraudit-report-title = Auditoría de servidor SSH - { $host }:{ $port }
ui-tool-sshserveraudit-report-banner = Banner
ui-tool-sshserveraudit-report-anssi = ANSSI / SecNumCloud
ui-tool-sshserveraudit-report-pq = KEX poscuántico
ui-tool-sshserveraudit-report-strict = KEX estricto (Terrapin)
ui-tool-sshserveraudit-report-pass = CONFORME
ui-tool-sshserveraudit-report-fail = NO CONFORME
ui-tool-sshserveraudit-report-yes = SÍ
ui-tool-sshserveraudit-report-no = NO
ui-tool-sshserveraudit-column-category = Categoría
ui-tool-sshserveraudit-column-algorithm = Algoritmo
ui-tool-sshserveraudit-column-rating = Nota
ui-tool-sshserveraudit-column-notes = Observaciones
ui-tool-sshserveraudit-batch-title = Varios servidores
ui-tool-sshserveraudit-batch-choose = Elegir sesiones
ui-tool-sshserveraudit-batch-close = Ocultar la selección
ui-tool-sshserveraudit-batch-sessions = Sesiones SSH y SFTP guardadas
ui-tool-sshserveraudit-batch-no-sessions = No hay ninguna sesión SSH o SFTP guardada
ui-tool-sshserveraudit-batch-typed = Otros servidores, un host o host:puerto por línea
ui-tool-sshserveraudit-batch-review = Revisar destinos
ui-tool-sshserveraudit-batch-targets = { $count ->
    [one] { $count } servidor
   *[other] { $count } servidores
 }
ui-tool-sshserveraudit-batch-sign-in = Pasarelas en las que iniciar sesión: { $names }. Su agente SSH puede pedirle confirmación.
ui-tool-sshserveraudit-batch-start = Iniciar
ui-tool-sshserveraudit-batch-progress = { $total ->
    [one] { $done } de { $total } servidor terminado
   *[other] { $done } de { $total } servidores terminados
 }
ui-tool-sshserveraudit-batch-error-none = Marque una sesión o escriba un servidor
ui-tool-sshserveraudit-batch-error-too-many = { $count } servidores: como máximo se pueden auditar { $max } a la vez
ui-tool-sshserveraudit-batch-error-line = La línea { $line } no es un host ni un host:puerto
ui-tool-sshserveraudit-batch-error-changed = Las sesiones o las rutas cambiaron desde que se listaron: compruebe la lista e inicie
ui-tool-sshserveraudit-batch-waiting = En espera
ui-tool-sshserveraudit-batch-cancelled = Cancelado
ui-tool-sshserveraudit-batch-locked = Detenido por el bloqueo
ui-tool-sshserveraudit-batch-proxy = No compatible: la sesión usa un proxy
ui-tool-sshserveraudit-batch-missing = No se encuentra la pasarela de este servidor
ui-tool-sshserveraudit-batch-via = a través de { $gateway }
ui-tool-sshserveraudit-batch-verdict = Nota { $grade } - ANSSI { $anssi } - Poscuántico { $pq } - KEX estricto { $strict }
ui-tool-sshserveraudit-batch-drift-regressed = Empeorado
ui-tool-sshserveraudit-batch-drift-improved = Mejorado
ui-tool-sshserveraudit-batch-drift-changed = Cambiado
ui-tool-sshserveraudit-batch-drift-same = Igual
ui-tool-sshserveraudit-batch-drift-new = Nuevo
ui-tool-sshserveraudit-batch-drift-not-compared = Sin comparar
ui-tool-sshserveraudit-batch-use-reference = Usar como referencia
ui-tool-sshserveraudit-batch-reference-note = Las referencias solo se guardan en esta pestaña: se pierden al cerrarla
ui-tool-sshserveraudit-help =
    Auditoría de servidor SSH

    Lee el banner de identificación de un servidor SSH y los algoritmos que ofrece, sin iniciar sesión, y los califica.

    Uso:
    1. Introduzca un nombre de host o una dirección IP
    2. Introduzca el puerto SSH (por defecto: 22)
    3. Haga clic en Auditar

    Comprobaciones realizadas:
    - Algoritmos de intercambio de claves, clave de host, cifrado, MAC y compresión, cada uno calificado
    - Intercambio de claves poscuántico y KEX estricto (Terrapin, CVE-2023-48795)
    - Base ANSSI / SecNumCloud y nota global (de A+ a F)
    - Un archivo sshd_config.d reforzado, limitado a los algoritmos recomendados que el servidor ya ofrece

    "Pasar por" llega al servidor a través de una pasarela. "Varios servidores" audita a la vez las sesiones marcadas y los servidores escritos: la lista y cada ruta se muestran antes de iniciar, y cada resultado se compara con el primero de la pestaña.

ui-tool-tlsaudit-name = Auditor TLS
ui-tool-tlsaudit-description = Auditor de configuración TLS/SSL con análisis de conjuntos de cifrado
ui-tool-tlsaudit-title = Auditor SSL/TLS
ui-tool-tlsaudit-host = Host
ui-tool-tlsaudit-port = Puerto
ui-tool-tlsaudit-audit = Auditar
ui-tool-tlsaudit-cancel = Cancelar
ui-tool-tlsaudit-grade = Calificación
ui-tool-tlsaudit-protocols = Compatibilidad de protocolos
ui-tool-tlsaudit-ciphers = Conjuntos de cifrado (TLS 1.2)
ui-tool-tlsaudit-supported = Compatible
ui-tool-tlsaudit-not-supported = No compatible
ui-tool-tlsaudit-not-tested = No probado
ui-tool-tlsaudit-strong = Fuerte
ui-tool-tlsaudit-acceptable = Aceptable
ui-tool-tlsaudit-weak = Débil
ui-tool-tlsaudit-findings = Hallazgos
ui-tool-tlsaudit-finding-ssl3 = SSL 3.0 es compatible - vulnerable al ataque POODLE
ui-tool-tlsaudit-finding-tls10 = TLS 1.0 es compatible - obsoleto desde 2020
ui-tool-tlsaudit-finding-tls11 = TLS 1.1 es compatible - obsoleto desde 2020
ui-tool-tlsaudit-finding-no-tls13 = TLS 1.3 no es compatible - se recomienda para máxima seguridad
ui-tool-tlsaudit-finding-tls13-not-tested = No se pudo probar TLS 1.3 - no se dice nada al respecto
ui-tool-tlsaudit-finding-ciphers-not-tested = No se pudieron probar los conjuntos de cifrado - la nota se limita a A
ui-tool-tlsaudit-finding-weak-cipher = Se detectó un conjunto de cifrado débil: { $suite }
ui-tool-tlsaudit-finding-no-pfs = Se aceptan conjuntos de cifrado sin PFS (sin intercambio de claves ECDHE/DHE)
ui-tool-tlsaudit-finding-all-good = Configuración TLS fuerte - solo protocolos y cifrados modernos
ui-tool-tlsaudit-cert-section = Certificado
ui-tool-tlsaudit-cert-subject = Sujeto
ui-tool-tlsaudit-cert-issuer = Emisor
ui-tool-tlsaudit-cert-expires = Caduca
ui-tool-tlsaudit-cert-key-size = Tamaño de clave
ui-tool-tlsaudit-bits = { $bits } bits
ui-tool-tlsaudit-progress = Probando { $step }...
ui-tool-tlsaudit-progress-ciphers = Enumerando conjuntos de cifrado...
ui-tool-tlsaudit-copy-report = Copiar informe
ui-tool-tlsaudit-empty-state = Introduce un host y puerto para auditar su configuración TLS
ui-tool-tlsaudit-error-host-required = El host es obligatorio
ui-tool-tlsaudit-error-invalid-port = El puerto debe estar entre 1 y 65535
ui-tool-tlsaudit-error-connection = Falló la conexión: { $error }
ui-tool-tlsaudit-report-title = Informe de auditoría SSL/TLS: { $host }:{ $port }
ui-tool-tlsaudit-report-grade = Calificación: { $grade }
ui-tool-tlsaudit-report-protocols = === Compatibilidad de protocolos ===
ui-tool-tlsaudit-report-ciphers = === Conjuntos de cifrado (TLS 1.2) ===
ui-tool-tlsaudit-report-cert = === Certificado ===
ui-tool-tlsaudit-report-findings = === Hallazgos ===
ui-tool-tlsaudit-help =
    Auditor SSL/TLS

    Audita la configuración TLS de un servidor, sus conjuntos de cifrado y certificado.

    Uso:
    1. Introduce un nombre de host o dirección IP de destino
    2. Introduce el puerto de destino (predeterminado: 443)
    3. Haz clic en Auditar para iniciar la comprobación

    Comprobaciones realizadas:
    - Compatibilidad de protocolos (SSL 3.0, TLS 1.0, 1.1, 1.2, 1.3)
    - Enumeración de conjuntos TLS 1.2 (PFS, intercambio de claves, fortaleza del cifrado)
    - Inspección del certificado del servidor (sujeto, emisor, validez, longitud de clave)
    - Cálculo de calificación de seguridad (de A+ a F) y recomendaciones

ui-tool-dnssec-name = Comprobador de seguridad DNS
ui-tool-dnssec-description = Comprobador de seguridad DNS para registros SPF, DKIM y DMARC
ui-tool-dnssec-title = Verificador de seguridad DNS
ui-tool-dnssec-domain = Dominio
ui-tool-dnssec-domain-watermark = ejemplo.es
ui-tool-dnssec-check = Comprobar
ui-tool-dnssec-cancel = Cancelar
ui-tool-dnssec-copy-report = Copiar informe
ui-tool-dnssec-empty-state = Introduce un dominio para analizar sus registros de seguridad DNS
ui-tool-dnssec-summary-all-pass = Todas las comprobaciones superadas ({ $passed }/{ $total })
ui-tool-dnssec-summary-good = Buena postura de seguridad ({ $passed }/{ $total })
ui-tool-dnssec-summary-partial = Cobertura de seguridad parcial ({ $passed }/{ $total })
ui-tool-dnssec-summary-bad = Mala postura de seguridad ({ $passed }/{ $total })
ui-tool-dnssec-pass = Conforme
ui-tool-dnssec-warn = Advertencia
ui-tool-dnssec-fail = No conforme
ui-tool-dnssec-no-record = No se encontró ningún registro
ui-tool-dnssec-progress = Consultando { $record } para { $domain }...
ui-tool-dnssec-error-domain-required = El dominio es obligatorio
ui-tool-dnssec-error-invalid-domain = Formato de nombre de dominio no válido
ui-tool-dnssec-finding-missing = Registro ausente o no configurado
ui-tool-dnssec-finding-spf-permissive = La política SPF utiliza +all (permisivo: cualquier servidor puede enviar correo)
ui-tool-dnssec-finding-spf-neutral = La política SPF utiliza ?all (neutral: sin aplicación)
ui-tool-dnssec-finding-spf-no-all = El registro SPF carece de un mecanismo all
ui-tool-dnssec-finding-spf-good = El registro SPF restringe los remitentes no autorizados
ui-tool-dnssec-finding-dmarc-none = La política DMARC es none (solo supervisión, sin rechazo)
ui-tool-dnssec-finding-dmarc-enforced = La política DMARC aplica { $policy }
ui-tool-dnssec-finding-dmarc-pct-zero = Política DMARC configurada en { $policy } pero pct=0 (no aplicada)
ui-tool-dnssec-finding-dkim-found = Clave pública DKIM configurada para el selector { $selector }
ui-tool-dnssec-finding-dkim-revoked = La clave DKIM para el selector { $selector } tiene una clave pública vacía (revocada)
ui-tool-dnssec-finding-dkim-none = No se encontraron registros DKIM para los selectores comunes
ui-tool-dnssec-finding-caa-missing = Falta el registro CAA (cualquier autoridad de certificación puede emitir certificados)
ui-tool-dnssec-finding-caa-present = CAA autoriza: { $issuers }
ui-tool-dnssec-finding-dnssec-present = DNSSEC habilitado con firmas criptográficas
ui-tool-dnssec-finding-dnssec-missing = DNSSEC no está habilitado
ui-tool-dnssec-finding-mx-servers = Servidores de correo: { $servers }
ui-tool-dnssec-finding-no-mx = No se encontraron registros MX
ui-tool-dnssec-finding-error = Error: { $error }
ui-tool-dnssec-report-title = === Informe de seguridad DNS para { $domain } ===
ui-tool-dnssec-report-summary = Resumen: { $passed } / { $total } comprobaciones superadas
ui-tool-dnssec-help =
    Verificador de seguridad DNS

    Audita la postura de seguridad de un dominio en seis controles DNS clave.

    Uso:
    1. Introduce un nombre de dominio (p. ej. ejemplo.es)
    2. Haz clic en Comprobar para consultar los registros DNS

    Controles evaluados:
    - SPF: Valida los servidores autorizados para enviar correo
    - DKIM: Comprueba las firmas criptográficas para el correo saliente
    - DMARC: Verifica la alineación y políticas de rechazo (none, quarantine, reject)
    - CAA: Verifica las autoridades de certificación autorizadas para emitir TLS
    - DNSSEC: Comprueba la autenticidad criptográfica de las respuestas DNS
    - MX: Identifica los puntos de entrega de correo

## La herramienta de búsqueda de CVE sin conexión, como CveLookupView en C#.
ui-tool-cve-name = Búsqueda CVE
ui-tool-cve-description = Busca en una base de datos sin conexión de vulnerabilidades conocidas para software de infraestructura común
ui-tool-cve-title = Búsqueda CVE
ui-tool-cve-input-placeholder = Software y versión (o pega el banner)
ui-tool-cve-btn-search = Buscar
ui-tool-cve-summary = { $count ->
    [one] Se encontró { $count } CVE para { $query }
   *[other] Se encontraron { $count } CVE para { $query }
}
ui-tool-cve-no-results = No se encontraron CVE conocidas para esta versión de software.
ui-tool-cve-empty-state = Introduce un nombre de software y versión para buscar vulnerabilidades conocidas
ui-tool-cve-db-info = Base de datos sin conexión: { $cves } CVE que cubren { $products } productos
ui-tool-cve-col-affected = Versiones afectadas
ui-tool-cve-severity-critical = Crítica
ui-tool-cve-severity-high = Alta
ui-tool-cve-severity-medium = Media
ui-tool-cve-severity-low = Baja
ui-tool-cve-btn-copy = Copiar informe
ui-tool-cve-help =
    Búsqueda CVE

    Busca en una base de datos sin conexión de vulnerabilidades conocidas para software de infraestructura común.

    Uso:
    1. Introduce un nombre de software y versión (por ejemplo, "OpenSSH 8.9")
    2. O pega un banner de servicio (por ejemplo, "SSH-2.0-OpenSSH_8.9p1")
    3. Haz clic en Buscar

    La herramienta detecta automáticamente nombres y versiones de software a partir de formatos de banner comunes (encabezados HTTP Server, banners SSH, saludos FTP, etc.).

    Puntuación CVSS:
    - Crítica (9.0-10.0): parcheo inmediato requerido
    - Alta (7.0-8.9): parchear en la próxima oportunidad
    - Media (4.0-6.9): programar el parcheo
    - Baja (0.1-3.9): solo supervisar

    Base de datos:
    Base de datos curada sin conexión que cubre OpenSSH, Apache, nginx, MySQL, PostgreSQL, Redis, ProFTPD, y más. No requiere conexión a internet.



## La herramienta de credenciales predeterminadas, para el catálogo de
## DefaultCredentialView en C#, nunca para los intentos de inicio de sesión que
## realiza: solo lista, decisión del propietario (2026-10-17, punto 10).
ui-tool-defaultcreds-name = Escáner de credenciales predeterminadas
ui-tool-defaultcreds-description = Lista las credenciales predeterminadas conocidas de los proveedores para un producto o servicio
ui-tool-defaultcreds-title = Credenciales predeterminadas
ui-tool-defaultcreds-note = Esta herramienta lista las credenciales predeterminadas conocidas de los proveedores. Nunca intenta iniciar sesión con ellas, para evitar bloqueos de cuentas e intentos de inicio de sesión no autorizados.
ui-tool-defaultcreds-filter-label = Servicio
ui-tool-defaultcreds-filter-placeholder = Filtrar por nombre de servicio (por ejemplo SSH, HTTP, MySQL)
ui-tool-defaultcreds-col-service = Servicio
ui-tool-defaultcreds-col-port = Puerto
ui-tool-defaultcreds-col-user = Usuario
ui-tool-defaultcreds-col-pass = Contraseña
ui-tool-defaultcreds-btn-copy = Copiar informe
ui-tool-defaultcreds-btn-export = Exportar CSV
ui-tool-defaultcreds-empty-state = Ningún servicio del catálogo coincide con este filtro
ui-tool-defaultcreds-empty = (vacío)
ui-tool-defaultcreds-count = { $count ->
    [one] { $count } credencial predeterminada listada
   *[other] { $count } credenciales predeterminadas listadas
}
ui-tool-defaultcreds-help =
    Credenciales predeterminadas

    Lista las credenciales predeterminadas conocidas de los proveedores para un
    producto o servicio, a partir de un catálogo incluido (SSH, Telnet, FTP, HTTP,
    SNMP, MySQL, PostgreSQL, Redis, MSSQL, VNC).

    Uso:
    1. Filtra opcionalmente por nombre de servicio
    2. Copia el informe, o expórtalo como CSV

    Esta herramienta nunca intenta iniciar sesión: a diferencia de la herramienta C#
    original, solo lista el catálogo, para evitar bloqueos de cuentas e intentos de
    inicio de sesión no autorizados.
ui-tool-secnumcloud-name = Auditoría SecNumCloud
ui-tool-secnumcloud-description = Auditoría de cumplimiento SecNumCloud v3.2 en red, criptografía, acceso y operaciones
ui-tool-secnumcloud-title = Auditoría de cumplimiento SecNumCloud v3.2
ui-tool-secnumcloud-scope-label = Ámbito de la auditoría
ui-tool-secnumcloud-scope-placeholder = Un host o IP por línea, o una subred IPv4
ui-tool-secnumcloud-depth-label = Profundidad
ui-tool-secnumcloud-depth-quick = Rápida
ui-tool-secnumcloud-depth-standard = Estándar
ui-tool-secnumcloud-depth-deep = Profunda
ui-tool-secnumcloud-chk-network = Red (cap. 9)
ui-tool-secnumcloud-chk-crypto = Criptografía (cap. 10)
ui-tool-secnumcloud-chk-access = Control de acceso (cap. 11)
ui-tool-secnumcloud-chk-operations = Operaciones (cap. 12)
ui-tool-secnumcloud-btn-start = Iniciar auditoría
ui-tool-secnumcloud-btn-stop = Detener
ui-tool-secnumcloud-stopped = Auditoría detenida.
ui-tool-secnumcloud-compliance = Cumplimiento
ui-tool-secnumcloud-status-pass = Correcto
ui-tool-secnumcloud-status-warn = Aviso
ui-tool-secnumcloud-status-fail = Fallo
ui-tool-secnumcloud-status-error = Error
ui-tool-secnumcloud-status-skipped = Omitido
ui-tool-secnumcloud-badge-pass = CORRECTO
ui-tool-secnumcloud-badge-warn = AVISO
ui-tool-secnumcloud-badge-fail = FALLO
ui-tool-secnumcloud-badge-error = ERROR
ui-tool-secnumcloud-badge-skip = OMITIDO
ui-tool-secnumcloud-ch-network = Seguridad de red
ui-tool-secnumcloud-ch-crypto = Criptografía
ui-tool-secnumcloud-ch-access = Control de acceso
ui-tool-secnumcloud-ch-operations = Seguridad operativa
ui-tool-secnumcloud-net01-name = Inventario de puertos abiertos
ui-tool-secnumcloud-net02-name = Servicios innecesarios
ui-tool-secnumcloud-net03-name = Cabeceras de seguridad HTTP
ui-tool-secnumcloud-net04-name = Segmentación de red
ui-tool-secnumcloud-cry01-name = Versiones de protocolos TLS
ui-tool-secnumcloud-cry02-name = Conjuntos de cifrado débiles
ui-tool-secnumcloud-cry03-name = Validez de certificados
ui-tool-secnumcloud-cry04-name = Fortaleza de claves SSH
ui-tool-secnumcloud-acc01-name = Credenciales por defecto
ui-tool-secnumcloud-acc02-name = Firma SMB
ui-tool-secnumcloud-acc03-name = Cadenas de comunidad SNMP
ui-tool-secnumcloud-ops01-name = Registros SPF/DKIM/DMARC
ui-tool-secnumcloud-ops02-name = Registros CAA
ui-tool-secnumcloud-ops03-name = Detección de CVE conocidas
ui-tool-secnumcloud-ops04-name = Inventario de servicios
ui-tool-secnumcloud-btn-export-csv = Exportar CSV
ui-tool-secnumcloud-btn-export-html = Exportar HTML
ui-tool-secnumcloud-empty-state = Introduce una subred o lista de hosts para iniciar una auditoría de cumplimiento SecNumCloud
ui-tool-secnumcloud-error-scope = Introduce al menos un host de destino.
ui-tool-secnumcloud-phase-discovery = Fase 1/5: Descubrimiento de red...
ui-tool-secnumcloud-phase-network = Fase 2/5: Comprobaciones de seguridad de red...
ui-tool-secnumcloud-phase-crypto = Fase 3/5: Comprobaciones de criptografía...
ui-tool-secnumcloud-phase-access = Fase 4/5: Comprobaciones de control de acceso...
ui-tool-secnumcloud-phase-operations = Fase 5/5: Comprobaciones de seguridad operativa...
ui-tool-secnumcloud-phase-complete = Auditoría completada.
ui-tool-secnumcloud-summary = Cumplimiento: { $compliance } ({ $pass } correcto, { $warn } aviso, { $fail } fallo, { $error } error)
ui-tool-secnumcloud-help =
    Auditoría de cumplimiento SecNumCloud v3.2

    Auditoría de seguridad automatizada según los requisitos de ANSSI SecNumCloud v3.2.

    Ámbito:
    Introduce un nombre de host o dirección IP por línea, o una sola subred IPv4 de /16 a /32.

    Capítulos auditados:
    - Seguridad de red (cap. 9): Inventario de puertos, cabeceras HTTP, segmentación
    - Criptografía (cap. 10): Versiones TLS, suites de cifrado, certificados, claves SSH
    - Control de acceso (cap. 11): Servicios SMB y SNMP encontrados. No se prueban las credenciales por defecto, la firma SMB ni las comunidades SNMP
    - Operaciones (cap. 12): Búsqueda de CVE, inventario de servicios. No se prueban SPF/DKIM/DMARC ni CAA

    Profundidad (puertos sondeados en cada host):
    - Rápida: Los puertos más comunes
    - Estándar: Rápida, más los puertos TLS de correo, directorio, FTP y administración web
    - Profunda: Estándar, más otros puertos empresariales comunes (más lenta)

    Exportaciones:
    - HTML: Informe independiente para auditores
    - CSV: Datos de evidencia para herramientas GRC

ui-tool-smb-name = Enumerador SMB
ui-tool-smb-description = Enumerador del protocolo SMB con detección de firma y versión
ui-tool-smb-title = Enumerador SMB
ui-tool-smb-host-label = Host
ui-tool-smb-host-placeholder = 192.168.1.100 o nombre de host
ui-tool-smb-btn-enum = Enumerar
ui-tool-smb-btn-stop = Detener
ui-tool-smb-btn-copy = Copiar informe
ui-tool-smb-empty-state = Introduce un nombre de host o IP para enumerar información SMB
ui-tool-smb-card-identity = Identidad del host
ui-tool-smb-card-protocol = Protocolo SMB
ui-tool-smb-card-findings = Hallazgos de seguridad
ui-tool-smb-computer-name = Nombre del equipo
ui-tool-smb-domain = Dominio
ui-tool-smb-dns-name = Nombre DNS
ui-tool-smb-dns-domain = Dominio DNS
ui-tool-smb-forest = Bosque
ui-tool-smb-os-build = Compilación del SO
ui-tool-smb-mac = Dirección MAC
ui-tool-smb-dialect = Dialecto SMB
ui-tool-smb-signing = Firma requerida
ui-tool-smb-server-guid = GUID del servidor
ui-tool-smb-system-time = Hora del sistema
ui-tool-smb-boot-time = Hora de arranque
ui-tool-smb-yes = Sí
ui-tool-smb-no = No
ui-tool-smb-not-available = N/D
ui-tool-smb-signing-disabled = La firma SMB no es obligatoria: vulnerable a ataques de retransmisión
ui-tool-smb-signing-enabled = La firma SMB es obligatoria
ui-tool-smb-v1-detected = Se detectó el dialecto SMBv1: obsoleto y vulnerable (EternalBlue)
ui-tool-smb-modern-dialect = Usando el dialecto SMB moderno: { $dialect }
ui-tool-smb-netbios-failed = Se agotó el tiempo de espera de la consulta NetBIOS (UDP 137 podría estar bloqueado)
ui-tool-smb-error-connection = No se pudo conectar al puerto 445: { $error }
ui-tool-smb-error-ntlm = Falló el sondeo NTLM: { $error }
ui-tool-smb-error-host-required = Introduce un host para enumerar.
ui-tool-smb-report-identity = === Identidad del host ===
ui-tool-smb-report-protocol = === Protocolo SMB ===
ui-tool-smb-report-findings = === Hallazgos de seguridad ===
ui-tool-smb-help =
    Enumerador SMB

    Extrae la identidad del host e información del protocolo SMB sin credenciales.

    Uso:
    1. Introduce un nombre de host o dirección IP
    2. Haz clic en Enumerar

    Información extraída:
    - Nombre del equipo, dominio, nombres DNS (mediante negociación NTLM)
    - Número de compilación del SO
    - Dirección MAC (mediante NetBIOS)
    - Versión del dialecto SMB, requisitos de firma
    - GUID del servidor, hora del sistema, hora de arranque

    Comprobaciones de seguridad:
    - Firma SMB desactivada (riesgo de ataque de retransmisión)
    - Dialecto SMB2/SMB3 negociado

# --- Review follow-ups (#402): security tools ---
ui-tool-dnssec-report-record = Registro
ui-tool-dnssec-report-detail = Detalle
ui-tool-dnssec-error-nslookup-missing = No se encontró nslookup. Instálelo (bind-utils / dnsutils en Linux) o asegúrese de que esté en el PATH.
ui-tool-secnumcloud-error-cidr = No se puede leer la subred. Introduzca una sola subred IPv4 con un prefijo de /16 a /32, por ejemplo 192.168.1.0/24.
ui-tool-secnumcloud-error-cidr-prefix = El prefijo de la subred no se acepta. Use un prefijo de /16 a /32, por ejemplo 192.168.1.0/24.
ui-tool-secnumcloud-error-cidr-reserved = Esta subred no se puede auditar: se rechazan las direcciones de este equipo (127.x.x.x), 0.0.0.0, multidifusión y difusión. Introduzca la subred de una red que auditar.
ui-tool-secnumcloud-error-url = Una URL no es un host. Introduce un nombre de host o una dirección IP, uno por línea, sin http:// ni ruta.
ui-tool-secnumcloud-error-zone = No se acepta una dirección con identificador de zona (%). Introduce la dirección sin la parte posterior al signo de porcentaje.
ui-tool-secnumcloud-error-port = No se acepta un host con puerto: la auditoría sondea sus propios puertos. Introduce solo un nombre de host o una dirección IP.
ui-tool-secnumcloud-error-mixed = Un alcance es o bien líneas de hosts, o bien una sola subred. Elimine las entradas sobrantes.
ui-tool-secnumcloud-no-score = Sin puntuación
ui-tool-secnumcloud-percent = { $percent } %
ui-tool-secnumcloud-informational = Informativo, no cuenta en la puntuación
ui-tool-secnumcloud-no-answer = Ningún destino respondió: no se probó nada.
ui-tool-secnumcloud-not-read = { $total ->
    [one] { $total } extremo no devolvió nada legible
   *[other] { $total } extremos no devolvieron nada legible
}: no probado.
ui-tool-secnumcloud-partial = Sin hallazgos en { $tested ->
    [one] { $tested } extremo leído
   *[other] { $tested } extremos leídos
}, pero { $unread ->
    [one] { $unread } de { $total } no se pudo leer
   *[other] { $unread } de { $total } no se pudieron leer
}.
ui-tool-secnumcloud-net01-unreachable = Sin respuesta en ningún puerto sondeado.
ui-tool-secnumcloud-net01-partial = { $hosts ->
    [one] { $reached } de { $hosts } destino respondió
   *[other] { $reached } de { $hosts } destinos respondieron
}, { $open ->
    [one] { $open } puerto abierto inventariado
   *[other] { $open } puertos abiertos inventariados
}. Los demás no se probaron.
ui-tool-secnumcloud-net03-unread = Puerto { $port }: no se leyó ninguna respuesta HTTP.
ui-tool-secnumcloud-cry01-fail = { $count ->
    [one] { $count } extremo TLS aún acepta
   *[other] { $count } extremos TLS aún aceptan
} SSL 3.0, TLS 1.0 o TLS 1.1.
ui-tool-secnumcloud-cry01-evidence = Puerto { $port }: acepta { $versions }
ui-tool-secnumcloud-cry02-skipped = No se encontraron servicios TLS para comprobar.
ui-tool-secnumcloud-cry02-ok = Ningún conjunto de cifrado débil aceptado en { $count ->
    [one] { $count } extremo TLS
   *[other] { $count } extremos TLS
}.
ui-tool-secnumcloud-cry02-fail = { $count ->
    [one] { $count } extremo TLS acepta
   *[other] { $count } extremos TLS aceptan
} conjuntos de cifrado débiles (export, DES, 3DES, RC4, NULL o anónimos).
ui-tool-secnumcloud-cry02-evidence = Puerto { $port }: acepta { $suites }
ui-tool-secnumcloud-cry03-fail = { $count ->
    [one] { $count } problema de certificado
   *[other] { $count } problemas de certificado
}: caducado, o firmado con MD2, MD5 o SHA-1.
ui-tool-secnumcloud-cry03-warn-soon = { $count ->
    [one] { $count } certificado caduca
   *[other] { $count } certificados caducan
} { $days ->
    [one] en { $days } día
   *[other] en { $days } días
}.
ui-tool-secnumcloud-cry03-evidence-signature = Puerto { $port }: certificado firmado con { $algorithm }
ui-tool-secnumcloud-cry03-evidence-expired = Puerto { $port }: certificado caducado el { $date }
ui-tool-secnumcloud-cry03-evidence-soon = Puerto { $port }: el certificado caduca el { $date }
ui-tool-secnumcloud-tls-unread = Puerto { $port }: no se leyó ninguna respuesta TLS.
ui-tool-secnumcloud-acc01-skipped = Nunca se prueba por diseño: ninguna herramienta de Heimdall inicia sesión con credenciales predeterminadas. El escáner de credenciales predeterminadas solo lista las conocidas.
ui-tool-secnumcloud-acc02-not-tested = { $count ->
    [one] { $count } servicio SMB encontrado
   *[other] { $count } servicios SMB encontrados
}, ninguno probado: aquí no se negocia la firma SMB.
ui-tool-secnumcloud-acc03-not-tested = { $count ->
    [one] { $count } servicio SNMP encontrado
   *[other] { $count } servicios SNMP encontrados
}, ninguno probado: aquí no se envía ninguna cadena de comunidad.
ui-tool-secnumcloud-clause = Cláusula { $clause }
ui-tool-secnumcloud-unknown = desconocido
ui-tool-secnumcloud-net01-summary = { $open ->
    [one] { $open } puerto abierto inventariado
   *[other] { $open } puertos abiertos inventariados
} en { $hosts ->
    [one] { $hosts } host
   *[other] { $hosts } hosts
}.
ui-tool-secnumcloud-net01-evidence = { $count ->
    [one] { $count } puerto abierto
   *[other] { $count } puertos abiertos
}: { $ports }
ui-tool-secnumcloud-net02-pass = No se detectaron servicios innecesarios o no estándar.
ui-tool-secnumcloud-net02-warn = { $count ->
    [one] { $count } puerto no estándar encontrado
   *[other] { $count } puertos no estándar encontrados
} - revise la necesidad operativa.
ui-tool-secnumcloud-net02-evidence = Puertos no estándar: { $ports }
ui-tool-secnumcloud-net03-skipped = No se encontraron servicios HTTP/HTTPS para comprobar.
ui-tool-secnumcloud-net03-pass = { $count ->
    [one] { $count } servicio web tiene
   *[other] { $count } servicios web tienen
} las cabeceras de seguridad requeridas.
ui-tool-secnumcloud-net03-fail = { $missing ->
    [one] { $missing } servicio web de { $checked } carece
   *[other] { $missing } servicios web de { $checked } carecen
} de cabeceras de seguridad requeridas (HSTS, CSP, XFO, XCTO).
ui-tool-secnumcloud-net03-evidence = Puerto { $port }: cabeceras ausentes: { $headers }
ui-tool-secnumcloud-net04-summary = { $count ->
    [one] { $count } subred detectada
   *[other] { $count } subredes detectadas
}. Verifique la segmentación de red según las directrices de la ANSSI.
ui-tool-secnumcloud-cry01-skipped = No se encontraron servicios TLS para comprobar.
ui-tool-secnumcloud-cry01-pass = { $count ->
    [one] { $count } extremo TLS verificado
   *[other] { $count } extremos TLS verificados
} para protocolos aceptables.
ui-tool-secnumcloud-cry03-pass = { $count ->
    [one] { $count } certificado leído es válido y está firmado
   *[other] { $count } certificados leídos son válidos y están firmados
} con un algoritmo aceptable.
ui-tool-secnumcloud-phase-sweep = Fase 1/5: descubrimiento de red, { $total ->
    [one] { $done } de { $total } dirección barrida
   *[other] { $done } de { $total } direcciones barridas
}...
ui-tool-secnumcloud-subnet-mostly-alive = { $total ->
    [one] { $alive } de { $total } dirección respondió
   *[other] { $alive } de { $total } direcciones respondieron
}. Rara vez es una red real: un cortafuegos puede responder por hosts que no existen, así que el inventario puede estar inflado.
ui-tool-secnumcloud-cry04-skipped = No se encontraron servicios SSH que comprobar.
ui-tool-secnumcloud-cry04-pass = Ningún algoritmo de clave de host débil ni clave RSA corta en { $count ->
    [one] { $count } extremo SSH
   *[other] { $count } extremos SSH
}.
ui-tool-secnumcloud-cry04-fail = { $count ->
    [one] { $count } extremo SSH anuncia
   *[other] { $count } extremos SSH anuncian
} un algoritmo de clave de host débil (DSA o RSA SHA-1), una clave de host RSA de menos de { $min } bits, o solo el protocolo SSH 1.
ui-tool-secnumcloud-cry04-evidence-weak = Puerto { $port }: algoritmos de clave de host débiles: { $algorithms }
ui-tool-secnumcloud-cry04-evidence-short-rsa = Puerto { $port }: clave de host RSA de { $bits } bits, por debajo de los { $min } bits exigidos
ui-tool-secnumcloud-cry04-evidence-algorithms = Puerto { $port }: algoritmos de clave de host: { $algorithms }
ui-tool-secnumcloud-cry04-evidence-rsa-unread = Puerto { $port }: no se pudo leer el tamaño de la clave de host RSA.
ui-tool-secnumcloud-cry04-evidence-unread = Puerto { $port }: no se leyó ninguna oferta de intercambio de claves SSH.
ui-tool-secnumcloud-cry04-evidence-ssh1 = Puerto { $port }: el servidor solo habla el protocolo SSH 1.
ui-tool-secnumcloud-cry04-raw-banner = Banner: { $banner }
ui-tool-secnumcloud-acc02-skipped = No se encontraron servicios SMB para comprobar.
ui-tool-secnumcloud-acc03-skipped = No se encontraron servicios SNMP para comprobar.
ui-tool-secnumcloud-ops01-skipped = No hay dominios públicos configurados en el alcance para comprobaciones DNS.
ui-tool-secnumcloud-ops02-skipped = No hay dominios públicos configurados en el alcance para comprobaciones CAA.
ui-tool-secnumcloud-ops03-pass = No se encontraron CVE conocidas de gravedad alta en los banners de servicio analizados.
ui-tool-secnumcloud-ops03-warn = { $count ->
    [one] { $count } CVE conocida encontrada
   *[other] { $count } CVE conocidas encontradas
} en los servicios analizados: verifique las versiones reales, un banner puede estar desactualizado.
ui-tool-secnumcloud-ops03-not-tested = No se leyó ningún banner de servicio: no se comparó nada con las CVE conocidas.
ui-tool-secnumcloud-ops03-evidence = Puerto { $port }: { $software } { $version } afectado por { $cve } ({ $severity })
ui-tool-secnumcloud-ops04-summary = { $count ->
    [one] { $count } servicio inventariado
   *[other] { $count } servicios inventariados
} en { $hosts ->
    [one] { $hosts } host
   *[other] { $hosts } hosts
}.
ui-tool-secnumcloud-ops04-evidence = Puerto { $port }: { $service }
ui-tool-secnumcloud-html-doc-title = Informe de auditoría SecNumCloud
ui-tool-secnumcloud-html-heading = SecNumCloud v3.2 - Informe de auditoría de conformidad
ui-tool-secnumcloud-html-clause = Cláusula
ui-tool-secnumcloud-html-generated-by = Generado por Heimdall
    - SMBv1 detectado (vulnerabilidad EternalBlue)

ui-tool-http-name = Códigos de estado HTTP
ui-tool-http-description = Referencia de códigos de estado HTTP con descripciones y categorías
ui-tool-http-filter-placeholder = Buscar por código o descripción...
ui-tool-http-copy-hint = Clic para copiar
ui-tool-http-no-results = No hay códigos coincidentes
ui-tool-http-cat-1xx = 1xx Informativo
ui-tool-http-cat-2xx = 2xx Éxito
ui-tool-http-cat-3xx = 3xx Redirección
ui-tool-http-cat-4xx = 4xx Error del cliente
ui-tool-http-cat-5xx = 5xx Error del servidor
ui-tool-http-help =
    Códigos de estado HTTP

    Guía de referencia rápida para códigos de estado HTTP estándar.

    Categorías:
    - 1xx: Informativo (solicitud recibida, continuando proceso)
    - 2xx: Éxito (acción recibida, comprendida y aceptada)
    - 3xx: Redirección (se deben tomar medidas adicionales)
    - 4xx: Error del cliente (sintaxis errónea o no se puede cumplir)
    - 5xx: Error del servidor (el servidor no pudo cumplir una solicitud válida)

    Uso:
    - Escriba en el cuadro de búsqueda para filtrar por código numérico o nombre.
    - Haga clic en cualquier entrada para copiar su código y nombre al portapapeles.

ui-tool-net-error-host-required = Introduce un nombre de host o dirección IP.
ui-tool-net-error-invalid-host = Nombre de host o dirección IP no válido. Solo se permiten letras, dígitos, puntos y guiones.
ui-tool-net-error-port = El puerto debe ser un número entre 1 y 65535.
ui-tool-net-error-port-range = Introduce un puerto o rango de puertos.
ui-tool-net-reason-other = Error de conexión: { $detail }
ui-tool-net-no-value = -
ui-tool-net-millis = { $ms } ms

ui-tool-tcpping-name = Ping TCP
ui-tool-tcpping-description = Mide la latencia del intercambio TCP a un host:puerto con estadísticas
ui-tool-tcpping-host-label = Host
ui-tool-tcpping-host-placeholder = example.com o 192.168.1.1
ui-tool-tcpping-port-label = Puerto
ui-tool-tcpping-count-label = Cantidad
ui-tool-tcpping-btn-start = Iniciar
ui-tool-tcpping-btn-stop = Detener
ui-tool-tcpping-btn-copy = Copiar resultados
ui-tool-tcpping-summary = Mín: { $min } ms, Prom: { $avg } ms, Máx: { $max } ms, Perdidos: { $lost }/{ $total } ({ $pct }%)
ui-tool-tcpping-summary-all-lost = Mín: -, Prom: -, Máx: -, Perdidos: { $lost }/{ $total } ({ $pct }%)
ui-tool-tcpping-probe-ok = [{ $seq }/{ $total }] { $target } - { $ms } ms
ui-tool-tcpping-probe-failed = [{ $seq }/{ $total }] { $target } - FALLO: { $reason }
ui-tool-tcpping-empty-state = Introduzca un host y puerto, luego haga clic en Iniciar para medir la latencia TCP
ui-tool-tcpping-error-count = La cantidad debe ser un número entre 1 y 10000.
ui-tool-tcpping-help =
    Herramienta Ping TCP

    Mide la latencia del protocolo de enlace de conexión TCP a un host y puerto de destino.
    A diferencia del ping ICMP, el ping TCP atraviesa cortafuegos que bloquean solicitudes echo ICMP.

    Uso:
    1. Introduzca el nombre de host o dirección IP.
    2. Introduzca el número de puerto (predeterminado: 443).
    3. Especifique el número de sondeos a enviar (predeterminado: 10, como máximo 10000).
    4. Haga clic en Iniciar para comenzar la medición; Detener la termina al instante.

    El nombre de host se resuelve una sola vez, antes del primer sondeo: los tiempos
    mostrados son solo los del protocolo de enlace. Los sondeos se envían con un segundo
    de intervalo, y cada uno dispone de cinco segundos para obtener respuesta.

ui-tool-wol-name = Wake-on-LAN
ui-tool-wol-description = Envía un paquete mágico para activar una máquina remota desde suspensión o espera
ui-tool-wol-mac-label = Dirección MAC
ui-tool-wol-mac-placeholder = AA:BB:CC:DD:EE:FF
ui-tool-wol-broadcast-label = Dirección de difusión
ui-tool-wol-port-label = Puerto UDP
ui-tool-wol-btn-send = Enviar Wake-on-LAN
ui-tool-wol-status-sending = Enviando paquete mágico...
ui-tool-wol-status-sent = Paquete mágico enviado a { $mac } vía { $dest }
ui-tool-wol-status-error = Error al enviar el paquete: { $error }
ui-tool-wol-error-invalid-mac = Dirección MAC no válida. Use el formato AA:BB:CC:DD:EE:FF o AABBCCDDEEFF.
ui-tool-wol-error-invalid-broadcast = Dirección de difusión no válida. Introduzca una dirección IPv4 o IPv6.
ui-tool-wol-help =
    Wake-on-LAN

    Transmite paquetes mágicos de difusión UDP para encender equipos suspendidos en la red.

    Requisitos:
    - La máquina de destino debe tener Wake-on-LAN habilitado en su BIOS/UEFI.
    - La tarjeta de red debe soportar WOL y recibir alimentación en reposo.
    - El conmutador o router debe permitir paquetes de difusión UDP.

    Uso:
    1. Introduzca la dirección MAC del equipo de destino.
    2. Ajuste la dirección de difusión, una dirección IP, si es necesario (predeterminado: 255.255.255.255).
    3. Ajuste el puerto UDP, de 1 a 65535, si es necesario (predeterminado: 9).
    4. Haga clic en Enviar Wake-on-LAN.

ui-tool-whois-name = Consulta WHOIS
ui-tool-whois-description = Consulta de registro de dominio e IP WHOIS
ui-tool-whois-domain-placeholder = example.com o 1.1.1.1
ui-tool-whois-btn-lookup = Consultar
ui-tool-whois-btn-copy = Copiar informe
ui-tool-whois-empty-state = Introduzca un dominio o dirección IP para consultar los datos de registro WHOIS
ui-tool-whois-status-querying = Consultando servidor WHOIS...
ui-tool-whois-status-complete = Consulta completada en { $elapsed } ms
ui-tool-whois-result-header = Resultados WHOIS para { $domain }
ui-tool-whois-truncated = La respuesta superaba { $kib } KiB: solo se muestra su comienzo.
ui-tool-whois-error-required = Introduce un nombre de dominio o dirección IP.
ui-tool-whois-error-invalid = Nombre de dominio o dirección IP no válidos.
ui-tool-whois-error-timeout = Se agotó el tiempo de espera de la consulta WHOIS. El servidor WHOIS podría ser inaccesible o estar limitando las solicitudes.
ui-tool-whois-error-failed = Falló la consulta WHOIS: { $reason }. Inténtalo de nuevo o usa otro dominio/IP.
ui-tool-whois-help =
    Consulta WHOIS

    Consulta directamente un servidor WHOIS por el puerto TCP 43 para obtener los datos
    de registro de un dominio: registrador, fechas, servidores de nombres.

    Funcionamiento:
    - El servidor se elige según el TLD del dominio en una lista integrada (com, net, org,
      fr, io, dev y otros); se consulta whois.iana.org para cualquier otro TLD y para una
      dirección IP.
    - La respuesta se muestra tal como la envía el servidor: no se sigue una remisión
      a otro servidor.
    - La consulta completa dispone de 10 segundos, y se conservan como máximo 64 KiB de la respuesta.

ui-tool-banner-name = Captura de banners
ui-tool-banner-description = Captura de banners TCP para identificación de servicios
ui-tool-banner-host-label = Host de destino
ui-tool-banner-host-placeholder = example.com o 192.168.1.1
ui-tool-banner-ports-label = Puertos
ui-tool-banner-ports-placeholder = 21,22,25,80,443,3306,8080
ui-tool-banner-btn-grab = Capturar
ui-tool-banner-btn-stop = Detener
ui-tool-banner-btn-copy = Copiar resultados
ui-tool-banner-btn-export = Exportar CSV
ui-tool-banner-col-port = Puerto
ui-tool-banner-col-service = Servicio
ui-tool-banner-col-time = Tiempo
ui-tool-banner-col-banner = Banner
ui-tool-banner-preset-common = Común
ui-tool-banner-preset-web = Web
ui-tool-banner-preset-mail = Correo
ui-tool-banner-preset-database = Base de datos
ui-tool-banner-empty-state = Introduzca un host y lista de puertos para capturar los banners de servicio
ui-tool-banner-progress = { $completed } / { $total } puertos sondeados
ui-tool-banner-help =
    Captura de banners

    Sondea puertos de red abiertos y lee los banners de saludo iniciales para identificar
    software en ejecución, demonios de servidor y números de versión exactos.

    Características:
    - Lista y rangos de puertos personalizados (p. ej. 80,443,8000-8005)
    - Ajustes predefinidos para puertos Comunes, Web, Correo y Bases de datos
    - 20 puertos sondeados a la vez, cada resultado mostrado al llegar; Detener termina el sondeo al instante
    - Detección automática de huellas (OpenSSH, Apache, nginx, MySQL, Redis, etc.)
    - Exportación de resultados a CSV o texto formateado

ui-tool-ping-name = Monitor de ping
ui-tool-ping-description = Monitor de ping continuo con gráfico de latencia y estadísticas
ui-tool-ping-host = Host de destino
ui-tool-ping-host-watermark = example.com o 192.168.1.1
ui-tool-ping-timeout = Tiempo de espera (ms)
ui-tool-ping-timeout-watermark = 2000
ui-tool-ping-count = Recuento
ui-tool-ping-count-watermark = 4
ui-tool-ping-start = Iniciar Ping
ui-tool-ping-stop = Detener
ui-tool-ping-min = Mín
ui-tool-ping-avg = Med
ui-tool-ping-max = Máx
ui-tool-ping-jitter = Jitter
ui-tool-ping-loss = Pérdida de paquetes
ui-tool-ping-sent = Enviados/Recibidos
ui-tool-ping-results-title = Historial de sondeos
ui-tool-ping-copy-results = Copiar resultados
ui-tool-ping-export-csv = Exportar CSV
ui-tool-ping-status-timeout = Tiempo agotado
ui-tool-ping-error-host-required = Por favor introduzca un host o dirección IP de destino.
ui-tool-ping-error-timeout-invalid = El tiempo de espera debe estar entre 100 ms y 30000 ms.
ui-tool-ping-error-count-invalid = El recuento debe estar entre 0 y 100000.
ui-tool-ping-help =
    Monitor Ping

    Envía paquetes ICMP Echo Request a un host de destino para comprobar la latencia de ida y vuelta,
    la pérdida de paquetes y la estabilidad de la red.

    Características:
    - Tiempo de espera y recuento de paquetes configurables (0 para monitoreo continuo)
    - Estadísticas en tiempo real: mínimo, promedio, máximo, jitter y porcentaje de pérdida
    - Tabla de historial con número de secuencia, marcas de tiempo, TTL y distintivos de estado
    - Exportación de resultados a texto formateado o planilla CSV

ui-tool-dns-name = Consulta DNS
ui-tool-dns-description = Consulta de registros DNS con selección de servidor personalizado
ui-tool-dns-host = Dominio o nombre de host
ui-tool-dns-host-watermark = example.com
ui-tool-dns-type = Tipo de registro
ui-tool-dns-server = Servidor DNS
ui-tool-dns-lookup = Consultar DNS
ui-tool-dns-searching = Consultando...
ui-tool-dns-copy = Copiar salida
ui-tool-dns-results-title = Resultados DNS para { $host } ({ $record_type }, { $time } ms)
ui-tool-dns-no-records = No se devolvieron registros.
ui-tool-dns-error-host-required = Por favor introduzca un nombre de dominio.
ui-tool-dns-help =
    Consulta DNS

    Consulta servidores DNS (Domain Name System) para inspeccionar registros de cualquier dominio o IP.

    Características:
    - Tipos de registros estándar: A, AAAA, MX, CNAME, TXT, NS, PTR, SOA, SRV, ANY
    - Ajustes predefinidos de servidores públicos (Cloudflare, Google, Quad9, OpenDNS)
    - Tiempo de respuesta y seguimiento de la cadena de alias
    - Salida formateada y clara con copia al portapapeles con un clic

ui-tool-dnsbatch-name = Resolutor DNS por lotes
ui-tool-dnsbatch-description = Resuelve varios nombres de host a direcciones IP simultáneamente
ui-tool-dnsbatch-hostnames-label = Nombres de host a resolver (uno por línea o separados por comas)
ui-tool-dnsbatch-resolve = Resolver lote
ui-tool-dnsbatch-copy-csv = Exportar CSV
ui-tool-dnsbatch-total = Total
ui-tool-dnsbatch-resolved = Resuelto
ui-tool-dnsbatch-failed = Fallido
ui-tool-dnsbatch-results-title = Resultados del lote
ui-tool-dnsbatch-status-resolved = Resuelto
ui-tool-dnsbatch-status-failed = Fallido
ui-tool-dnsbatch-status-pending = Pendiente
ui-tool-dnsbatch-error-required = Por favor introduzca al menos un nombre de host para resolver.
ui-tool-dnsbatch-help =
    Resolución DNS por lotes

    Resuelve grandes lotes de nombres de host y dominios en paralelo hacia sus direcciones IPv4 e IPv6.

    Características:
    - Entrada flexible multilínea o separada por comas
    - Resolución asíncrona concurrente
    - Resumen desglosado de consultas resueltas y fallidas
    - Exportación a planilla CSV con estado y duración de respuesta

ui-tool-portscan-name = Escáner de puertos
ui-tool-portscan-description = Escáner de puertos con detección de servicios y compatibilidad con rangos
ui-tool-portscan-host = Host de destino
ui-tool-portscan-host-watermark = example.com o 192.168.1.1
ui-tool-portscan-ports = Rango de puertos
ui-tool-portscan-ports-watermark = 20-80,443
ui-tool-portscan-timeout = Tiempo de espera (ms)
ui-tool-portscan-timeout-watermark = 2000
ui-tool-portscan-start = Iniciar escaneo
ui-tool-portscan-stop = Detener
ui-tool-portscan-export-csv = Exportar CSV
ui-tool-portscan-total = Total
ui-tool-portscan-open = Abierto
ui-tool-portscan-closed = Cerrado
ui-tool-portscan-filtered = Filtrado
ui-tool-portscan-results-title = Resultados del escaneo de puertos
ui-tool-portscan-status-open = Abierto
ui-tool-portscan-status-closed = Cerrado
ui-tool-portscan-status-filtered = Filtrado
ui-tool-portscan-error-host-required = Por favor introduzca un host de destino.
ui-tool-portscan-error-ports-invalid = Por favor introduzca un número o rango de puertos válido (p. ej. 80,443,8000-8080).
ui-tool-portscan-help =
    Escáner de puertos

    Sondea puertos TCP en hosts de destino para mapear servicios de red abiertos, reglas de firewall
    y puertos filtrados.

    Características:
    - Ajustes predefinidos para servicios comunes (SSH, HTTP, HTTPS, RDP, MySQL, etc.)
    - Soporte para números, listas y rangos de puertos personalizados (p. ej. 1-1024)
    - Clasificación en tiempo real en Abierto, Cerrado y Filtrado
    - Resumen de métricas y exportación CSV

ui-tool-headers-name = Analizador de encabezados HTTP
ui-tool-headers-description = Analizador de encabezados de seguridad HTTP con calificación y recomendaciones
ui-tool-headers-url = URL de destino
ui-tool-headers-url-watermark = https://example.com
ui-tool-headers-analyze = Analizar cabeceras
ui-tool-headers-analyzing = Analizando...
ui-tool-headers-copy-report = Copiar informe completo
ui-tool-headers-sec-headers-title = Evaluación de cabeceras de seguridad
ui-tool-headers-disclosure-title = Divulgación de información
ui-tool-headers-raw-title = Cabeceras de respuesta sin procesar
ui-tool-headers-status-pass = CORRECTO
ui-tool-headers-status-warn = ADVERTENCIA
ui-tool-headers-status-fail = FALLIDO
ui-tool-headers-status-clean = LIMPIO
ui-tool-headers-status-exposed = EXPUESTO
ui-tool-headers-missing = (ausente)
ui-tool-headers-not-exposed = (no expuesto)
ui-tool-headers-grade-aplus = Sobresaliente: todas las cabeceras de seguridad clave aplicadas con las mejores prácticas.
ui-tool-headers-grade-a = Excelente: cabeceras de seguridad modernas y robustas presentes.
ui-tool-headers-grade-b = Bueno: omisiones menores en cabeceras de defensa del navegador moderno.
ui-tool-headers-grade-c = Moderado: faltan varias cabeceras de seguridad fundamentales.
ui-tool-headers-grade-d = Deficiente: faltan la mayoría de las protecciones de seguridad estándar.
ui-tool-headers-grade-f = Crítico: no se detectaron cabeceras de seguridad modernas.
ui-tool-headers-rec-hsts = Recomendación: habilitar Strict-Transport-Security con max-age=31536000 e includeSubDomains.
ui-tool-headers-rec-csp = Recomendación: definir una Content-Security-Policy restrictiva para prevenir XSS e inyección de código.
ui-tool-headers-rec-xfo = Recomendación: establecer X-Frame-Options en DENY o SAMEORIGIN para evitar clickjacking.
ui-tool-headers-rec-xcto = Recomendación: establecer X-Content-Type-Options en nosniff para prevenir ataques de rastreo MIME.
ui-tool-headers-rec-referrer = Recomendación: configurar Referrer-Policy en strict-origin-when-cross-origin.
ui-tool-headers-rec-permissions = Recomendación: configurar Permissions-Policy para restringir API sensibles del navegador.
ui-tool-headers-rec-xxss = Recomendación: establecer X-XSS-Protection en 0 o confiar en Content-Security-Policy.
ui-tool-headers-rec-cookie = Recomendación: establecer Secure, HttpOnly y SameSite=Lax/Strict en las cookies.
ui-tool-headers-rec-disclosure = Recomendación: deshabilitar o sanitizar la cabecera del servidor para ocultar versiones internas de software.
ui-tool-headers-reason-hsts-http = Los navegadores ignoran esta cabecera en HTTP sin cifrar: analice la dirección HTTPS.
ui-tool-headers-reason-hsts-max-age-invalid = max-age falta, se repite o no es un número: los navegadores ignoran esta cabecera.
ui-tool-headers-reason-hsts-max-age-zero = max-age=0 indica a los navegadores que olviden la política de solo HTTPS.
ui-tool-headers-reason-hsts-max-age-short = max-age es inferior a { $seconds } segundos (seis meses).
ui-tool-headers-reason-csp-empty = La política está vacía y no restringe nada.
ui-tool-headers-reason-csp-no-script = Ni script-src ni default-src: los scripts no están restringidos.
ui-tool-headers-reason-csp-unsafe = Los scripts permiten 'unsafe-inline' sin nonce ni hash, o 'unsafe-eval'.
ui-tool-headers-reason-xfo-allow-from = Los navegadores actuales ignoran ALLOW-FROM: use la directiva frame-ancestors de la CSP.
ui-tool-headers-reason-xfo-invalid = El valor no es DENY ni SAMEORIGIN: los navegadores ignoran esta cabecera.
ui-tool-headers-reason-xcto-invalid = El valor no es nosniff: los navegadores ignoran esta cabecera.
ui-tool-headers-reason-referrer-invalid = Ninguna política conocida: los navegadores ignoran esta cabecera.
ui-tool-headers-reason-referrer-unsafe = Esta política envía la URL completa a otros sitios.
ui-tool-headers-reason-permissions-empty = La política está vacía y no restringe nada.
ui-tool-headers-error-url-required = Por favor introduzca una URL de destino.
ui-tool-headers-error-invalid-url = Por favor introduzca una URL HTTP o HTTPS válida.
ui-tool-headers-help =
    Analizador de cabeceras HTTP

    Obtiene cabeceras de respuesta HTTP y evalúa la postura de seguridad, las políticas de defensa
    del navegador y la divulgación de información del servidor.

    Cabeceras evaluadas:
    - Strict-Transport-Security (HSTS)
    - Content-Security-Policy (CSP)
    - X-Frame-Options (Defensa contra clickjacking)
    - X-Content-Type-Options (nosniff)
    - Referrer-Policy
    - Permissions-Policy
    - Indicadores de seguridad en cookies (Secure, HttpOnly, SameSite)
    - Divulgación de información del servidor (Server, X-Powered-By, X-AspNet-Version)

## Inspector de certificados SSL/TLS
ui-tool-cert-name = Inspector de certificados
ui-tool-cert-description = Inspector de certificados SSL/TLS con validación de cadena
ui-tool-cert-host = Host
ui-tool-cert-host-watermark = example.com o IP
ui-tool-cert-ports = Puertos
ui-tool-cert-ports-watermark = 443, 8443
ui-tool-cert-profiles = Perfil de análisis
ui-tool-cert-profile-quick = Rápido ({ $count } puertos)
ui-tool-cert-profile-extended = Extendido ({ $count } puertos)
ui-tool-cert-inspect = Inspeccionar
ui-tool-cert-copy-details = Copiar detalles
ui-tool-cert-export-csv = Exportar CSV
ui-tool-cert-subject = Sujeto
ui-tool-cert-issuer = Emisor
ui-tool-cert-valid-from = Válido desde
ui-tool-cert-valid-to = Válido hasta
ui-tool-cert-days-remaining = Días restantes
ui-tool-cert-tls-version = Versión TLS
ui-tool-cert-key-size = Tamaño de clave
ui-tool-cert-hostname-match = Coincidencia del nombre de host
ui-tool-cert-sans = SAN
ui-tool-cert-match-yes = Coincide
ui-tool-cert-match-no = No coincide
ui-tool-cert-status-valid = Válido
ui-tool-cert-status-warning = Caduca pronto
ui-tool-cert-status-expired = Caducado
ui-tool-cert-error-host-required = Introduzca el nombre del host de destino.

## Traceroute TCP
ui-tool-tcptrace-name = Traceroute
ui-tool-tcptrace-description = Traceroute TCP con latencia por salto y resolución de nombre de host
ui-tool-tcptrace-host = Host de destino
ui-tool-tcptrace-host-watermark = example.com o IP
ui-tool-tcptrace-max-hops = Saltos máximos
ui-tool-tcptrace-start = Iniciar el trazado
ui-tool-tcptrace-stop = Detener
ui-tool-tcptrace-export-csv = Exportar CSV
ui-tool-tcptrace-col-hop = Salto
ui-tool-tcptrace-col-address = Dirección
ui-tool-tcptrace-col-hostname = Nombre de host
ui-tool-tcptrace-col-latency = Latencia
ui-tool-tcptrace-col-status = Estado
ui-tool-tcptrace-status-reply = Respuesta
ui-tool-tcptrace-status-timeout = Tiempo agotado
ui-tool-tcptrace-status-destination = Destino
ui-tool-tcptrace-error-host-required = Introduzca un host de destino.

## Explorador MIB SNMP
ui-tool-snmpwalk-name = Explorador SNMP
ui-tool-snmpwalk-description = Explorador del árbol SNMP con pruebas de cadena de comunidad
ui-tool-snmpwalk-host = Host de destino
ui-tool-snmpwalk-host-watermark = 192.168.1.1
ui-tool-snmpwalk-community = Comunidad
ui-tool-snmpwalk-oid = OID raíz
ui-tool-snmpwalk-start = Iniciar el recorrido
ui-tool-snmpwalk-stop = Detener
ui-tool-snmpwalk-export-csv = Exportar CSV
ui-tool-snmpwalk-col-oid = OID
ui-tool-snmpwalk-col-name = Nombre
ui-tool-snmpwalk-col-type = Tipo
ui-tool-snmpwalk-col-value = Valor
ui-tool-snmpwalk-error-host-required = Introduzca el host SNMP de destino.

## Monitor de tabla ARP
ui-tool-arpmon-name = Monitor ARP
ui-tool-arpmon-description = Monitor de tabla ARP en tiempo real con detección de suplantación
ui-tool-arpmon-scan = Analizar ahora
ui-tool-arpmon-scanning = Analizando...
ui-tool-arpmon-copy-csv = Exportar CSV
ui-tool-arpmon-col-ip = Dirección IP
ui-tool-arpmon-col-mac = Dirección MAC
ui-tool-arpmon-col-vendor = Fabricante
ui-tool-arpmon-col-status = Estado
ui-tool-arpmon-col-first-seen = Primera detección
ui-tool-arpmon-col-last-seen = Última detección
ui-tool-arpmon-status-new = Nuevo
ui-tool-arpmon-status-stable = Estable
ui-tool-arpmon-status-changed = Modificado
ui-tool-arpmon-status-conflict = Conflicto

## Probador de salida del cortafuegos
ui-tool-fwtest-name = Probador de cortafuegos
ui-tool-fwtest-description = Probador de reglas de cortafuegos para comprobaciones masivas de accesibilidad de puertos
ui-tool-fwtest-hosts = Hosts de destino
ui-tool-fwtest-hosts-watermark = Un host por línea, o separados por comas (p. ej. 1.1.1.1, 8.8.8.8)
ui-tool-fwtest-ports = Puertos a probar
ui-tool-fwtest-ports-watermark = 80,443,8080
ui-tool-fwtest-start = Probar la salida
ui-tool-fwtest-stop = Detener
ui-tool-fwtest-export-csv = Exportar la matriz CSV
ui-tool-fwtest-total = Sondeos en total
ui-tool-fwtest-open = Abierto
ui-tool-fwtest-closed = Cerrado
ui-tool-fwtest-timeout = Filtrado
ui-tool-fwtest-error-hosts-required = Introduzca al menos un host de destino.

## Cartografía de red
ui-tool-netmap-name = Cartografía de red
ui-tool-netmap-description = Mapeador de descubrimiento y topología de red con identificación de dispositivos
ui-tool-netmap-subnet = Subred (CIDR)
ui-tool-netmap-subnet-watermark = 192.168.1.0/24
ui-tool-netmap-discover = Descubrir la red
ui-tool-netmap-export-csv = Exportar CSV
ui-tool-netmap-hosts-scanned = Hosts analizados
ui-tool-netmap-hosts-up = Hosts activos
ui-tool-netmap-ports-open = Puertos abiertos
ui-tool-netmap-col-ip = Dirección IP
ui-tool-netmap-col-hostname = Nombre de host
ui-tool-netmap-col-mac = MAC
ui-tool-netmap-col-vendor = Fabricante
ui-tool-netmap-col-role = Rol
ui-tool-netmap-col-ports = Puertos abiertos
ui-tool-netmap-col-latency = Latencia
ui-tool-netmap-error-cidr-required = Introduzca una subred válida en notación CIDR (p. ej. 192.168.1.0/24).

## Puertos abiertos
ui-tool-openports-name = Puertos abiertos
ui-tool-openports-description = Lista todos los puertos TCP/UDP abiertos con información de proceso (alternativa nativa a netstat)
ui-tool-openports-title = Puertos abiertos
ui-tool-openports-help =
    Lista los puertos TCP y UDP abiertos de este equipo con el proceso propietario de cada uno.

    En Windows, las tablas proceden de Windows PowerShell (Get-NetTCPConnection, Get-NetUDPEndpoint, Get-Process); en Linux, de ss, que solo muestra los procesos de otros usuarios a root.

    Use el filtro para buscar por proceso, dirección, puerto o estado.
ui-tool-openports-refresh = Actualizar
ui-tool-openports-scanning = Actualizando...
ui-tool-openports-copy-csv = Exportar CSV
ui-tool-openports-filter-placeholder = Filtrar por proceso, dirección, puerto, estado...
ui-tool-openports-status = { $count ->
    [one] { $count } conexión a las { $time }
   *[other] { $count } conexiones a las { $time }
}
ui-tool-openports-empty-state = Haga clic en Actualizar para listar los puertos abiertos y las conexiones.
ui-tool-openports-col-proto = Protocolo
ui-tool-openports-col-local-addr = Dirección local
ui-tool-openports-col-local-port = Puerto local
ui-tool-openports-col-remote-addr = Dirección remota
ui-tool-openports-col-remote-port = Puerto remoto
ui-tool-openports-col-state = Estado
ui-tool-openports-col-pid = PID
ui-tool-openports-col-process = Proceso

## Interfaces de red
ui-tool-netif-name = Interfaces de red
ui-tool-netif-description = Lista todos los adaptadores de red con IP, MAC, velocidad, estado e información DHCP
ui-tool-netif-title = Interfaces de red
ui-tool-netif-help =
    Lista las interfaces de red de este equipo tal como las describe el sistema: tipo, estado operativo, velocidad del enlace, dirección MAC, dirección IPv4, máscara, puerta de enlace y DHCP.

    Una velocidad que el sistema no conoce se muestra como desconocida, nunca se adivina. En Linux, los datos proceden de ip y de /sys/class/net.
ui-tool-netif-refresh = Actualizar
ui-tool-netif-scanning = Actualizando...
ui-tool-netif-copy-csv = Exportar CSV
ui-tool-netif-status = { $count ->
    [one] { $count } interfaz a las { $time }
   *[other] { $count } interfaces a las { $time }
}
ui-tool-netif-empty-state = Haga clic en Actualizar para inspeccionar las interfaces de red.
ui-tool-netif-col-name = Nombre
ui-tool-netif-col-type = Tipo
ui-tool-netif-col-status = Estado
ui-tool-netif-col-speed = Velocidad
ui-tool-netif-col-mac = MAC
ui-tool-netif-col-ipv4 = IPv4
ui-tool-netif-col-subnet = Subred
ui-tool-netif-col-gateway = Puerta de enlace
ui-tool-netif-col-dhcp = DHCP

## Tabla de rutas
ui-tool-routes-name = Tabla de rutas
ui-tool-routes-description = Muestra la tabla de enrutamiento IPv4 con destino, máscara, pasarela, interfaz y métrica
ui-tool-routes-title = Tabla de rutas
ui-tool-routes-help =
    Muestra la tabla de enrutamiento IPv4 activa: destino, máscara de red, puerta de enlace, dirección de la interfaz y métrica de cada ruta.

    En Windows, la tabla procede de Get-NetRoute, con la métrica de la interfaz incluida como la muestra route print; en Linux, de ip route.
ui-tool-routes-refresh = Actualizar
ui-tool-routes-scanning = Actualizando...
ui-tool-routes-copy-csv = Exportar CSV
ui-tool-routes-status = { $count ->
    [one] { $count } ruta a las { $time }
   *[other] { $count } rutas a las { $time }
}
ui-tool-routes-empty-state = Haga clic en Actualizar para inspeccionar las rutas IPv4.
ui-tool-routes-col-dest = Destino
ui-tool-routes-col-mask = Máscara de red
ui-tool-routes-col-gateway = Puerta de enlace
ui-tool-routes-col-interface = Interfaz
ui-tool-routes-col-metric = Métrica

## Redes Wi-Fi
ui-tool-wifi-name = Redes WiFi
ui-tool-wifi-description = Escanea redes WiFi cercanas con SSID, intensidad de señal, canal y cifrado
ui-tool-wifi-title = Redes Wi-Fi
ui-tool-wifi-help =
    Escanea las redes Wi-Fi cercanas mediante netsh wlan show networks mode=bssid, o nmcli en Linux.

    Muestra SSID, BSSID (MAC), intensidad de señal, canal, autenticación, cifrado y tipo de radio. Windows puede requerir el permiso de ubicación para listar los puntos de acceso.
ui-tool-wifi-scan = Escanear
ui-tool-wifi-scanning = Escaneando...
ui-tool-wifi-copy-csv = Exportar CSV
ui-tool-wifi-status = { $count ->
    [one] { $count } red a las { $time }
   *[other] { $count } redes a las { $time }
}
ui-tool-wifi-empty-state = Haga clic en Escanear para descubrir las redes Wi-Fi al alcance.
ui-tool-wifi-col-ssid = SSID
ui-tool-wifi-col-bssid = BSSID
ui-tool-wifi-col-signal = Señal
ui-tool-wifi-col-channel = Canal
ui-tool-wifi-col-auth = Autenticación
ui-tool-wifi-col-encryption = Cifrado
ui-tool-wifi-col-radio = Tipo de radio

## Editor del archivo hosts
ui-tool-hosts-name = Editor del archivo hosts
ui-tool-hosts-description = Ver, alternar y editar las asignaciones de dominios en el archivo hosts
ui-tool-hosts-title = Editor del archivo hosts
ui-tool-hosts-help =
    Edita el archivo hosts del sistema con validación de sintaxis.

    El archivo se lee al abrir la herramienta. Las entradas se pueden activar, desactivar, eliminar o añadir; los comentarios, los alias y los finales de línea se conservan tal cual. Guardar requiere privilegios de administrador, deja una copia de seguridad fechada junto al archivo y se rechaza si otro programa modificó el archivo desde que se leyó.
ui-tool-hosts-reload = Recargar
ui-tool-hosts-save = Guardar cambios
ui-tool-hosts-copy-all = Copiar hosts
ui-tool-hosts-btn-add = Añadir
ui-tool-hosts-btn-delete = Eliminar
ui-tool-hosts-invalid-ip = Formato de dirección IP no válido.
ui-tool-hosts-missing-host = El nombre de host no puede estar vacío.
ui-tool-hosts-invalid-host = Nombre de host no válido: use letras, dígitos, puntos, guiones o guiones bajos, sin espacios ni '#'.
ui-tool-hosts-invalid-comment = Un comentario no puede contener un salto de línea ni un carácter de control.
ui-tool-hosts-loaded = { $count } entradas cargadas desde { $path }
ui-tool-hosts-save-success = Archivo hosts guardado. Copia de seguridad de la versión anterior: { $backup }
ui-tool-hosts-unchanged = No hay cambios que guardar: el archivo hosts se dejó tal cual.
ui-tool-hosts-save-failed = No se pudo guardar el archivo hosts.
ui-tool-hosts-error-not-found = No se encontró el archivo hosts.
ui-tool-hosts-error-read-denied = Acceso denegado (lectura). Ejecute como administrador.
ui-tool-hosts-error-read = No se pudo leer el archivo hosts.
ui-tool-hosts-error-admin-required = No se puede escribir el archivo hosts. Ejecute Heimdall como administrador para guardar los cambios.
ui-tool-hosts-error-changed = Otro programa modificó el archivo hosts desde que se leyó. No se escribió nada: recárguelo y vuelva a hacer los cambios.
ui-tool-hosts-error-backup = No se pudo escribir la copia de seguridad, por lo que el archivo hosts no se modificó.
ui-tool-hosts-empty-state = No se encontraron entradas en el archivo hosts.
ui-tool-hosts-loading-hint = Leyendo el archivo hosts...
ui-tool-hosts-col-enabled = Activo
ui-tool-hosts-col-ip = Dirección IP
ui-tool-hosts-col-hostname = Nombre de host
ui-tool-hosts-col-comment = Comentario
ui-tool-hosts-col-action = Acción
ui-tool-hosts-col-names = Nombres de host (separados por espacios)
ui-tool-hosts-btn-edit = Editar
ui-tool-hosts-btn-apply = Aplicar
ui-tool-hosts-btn-cancel = Cancelar
ui-tool-hosts-btn-delete-selected = Eliminar seleccionadas
ui-tool-hosts-select-all = Seleccionar todas las entradas
ui-tool-hosts-selected-count = { $count ->
    [one] { $count } entrada seleccionada
   *[other] { $count } entradas seleccionadas
}
ui-tool-hosts-copy-ip = Copiar dirección IP
ui-tool-hosts-copy-hostname = Copiar nombre de host
ui-tool-hosts-last-modified = Última modificación: { $time }

## Panel de estado de servicios
ui-tool-services-name = Panel de estado de servicios
ui-tool-services-description = Panel de estado de servicios de Windows con controles de inicio/detención
ui-tool-services-title = Panel de estado de servicios
ui-tool-services-help =
    Supervisa el estado de los servicios de Windows con controles de inicio y detención.

    Vea los servicios en ejecución, su estado y el tipo de inicio. Inicie, detenga o reinicie un servicio: Windows pide primero los derechos de administrador, y la acción solo se aplica a un servicio de la lista recién leída.
ui-tool-services-refresh = Actualizar
ui-tool-services-scanning = Actualizando...
ui-tool-services-copy-csv = Exportar CSV
ui-tool-services-filter-placeholder = Filtrar por nombre de servicio o nombre para mostrar...
ui-tool-services-running-only = Solo en ejecución
ui-tool-services-total = Total:
ui-tool-services-running-label = En ejecución:
ui-tool-services-stopped-label = Detenidos:
ui-tool-services-col-name = Nombre del servicio
ui-tool-services-col-display-name = Nombre para mostrar
ui-tool-services-col-status = Estado
ui-tool-services-col-start-type = Tipo de inicio
ui-tool-services-col-actions = Acciones
ui-tool-services-act-start = Iniciar
ui-tool-services-act-stop = Detener
ui-tool-services-act-restart = Reiniciar
ui-tool-services-empty-state = Haga clic en Actualizar para inspeccionar los servicios de Windows.
ui-tool-services-action-success = Acción de servicio completada con éxito.
ui-tool-services-error-invalid-name = Este nombre de servicio contiene caracteres que no se pueden pasar al sistema de forma segura: no se ejecutó ninguna acción.
ui-tool-services-error-unknown-name = Este servicio no está en la lista recién leída: actualice la lista y vuelva a intentarlo.
ui-tool-services-error-no-powershell = No se encontró Windows PowerShell en la carpeta del sistema.
ui-tool-services-error-no-systemctl = No se encontró systemctl en /usr/bin ni en /bin.
ui-tool-services-error-not-started = No se pudo iniciar el comando: { $error }
ui-tool-services-error-timeout = El comando no terminó a tiempo y se detuvo. Una acción aún puede completarse: actualice la lista para comprobarlo.
ui-tool-services-error-not-elevated = La acción no se ejecutó: se rechazó la solicitud de derechos de administrador, o Windows no pudo iniciarla.
ui-tool-services-error-action-failed = La acción sobre el servicio falló (código de salida { $code }).
ui-tool-services-error-action-failed-detail = La acción sobre el servicio falló: { $error }
ui-tool-services-error-list-failed = No se pudieron cargar los servicios: { $error }
ui-tool-services-exit-code-none = ninguno

## Herramientas de red, tercer lote: seguimiento de la revisión
ui-tool-cert-stop = Detener
ui-tool-cert-col-port = Puerto
ui-tool-cert-sig-alg = Algoritmo de firma
ui-tool-cert-serial = Número de serie
ui-tool-cert-sha256 = Huella SHA-256
ui-tool-cert-chain = Cadena
ui-tool-cert-chain-element = { $subject } (caduca el { $expiry })
ui-tool-cert-port-title = Puerto { $port }: { $name }
ui-tool-cert-port-header = === Puerto { $port } ===
ui-tool-cert-detail-host = Host
ui-tool-cert-key-bits = { $bits } bits
ui-tool-cert-days-left =
    { $count ->
        [one] queda { $count } día
       *[other] quedan { $count } días
    }
ui-tool-cert-days-expired =
    { $count ->
        [one] caducado hace { $count } día
       *[other] caducado hace { $count } días
    }
ui-tool-cert-progress = Puertos sondeados: { $done } de { $total }
ui-tool-cert-scan-found =
    { $certificates ->
        [one] { $certificates } certificado encontrado
       *[other] { $certificates } certificados encontrados
    } en { $ports ->
        [one] { $ports } puerto sondeado.
       *[other] { $ports } puertos sondeados.
    }
ui-tool-cert-stopped = Inspección detenida: { $found }
ui-tool-cert-error-invalid-host = Introduzca una dirección IP o un nombre de host.
ui-tool-cert-error-invalid-port = Introduzca puertos de 1 a 65535, separados por comas, o rangos como 8000-8010.
ui-tool-cert-error-too-many-ports = { $count } puertos introducidos: se inspeccionan { $max } como máximo a la vez.
ui-tool-cert-error-connection = La conexión con { $host }:{ $port } ha fallado: { $detail }
ui-tool-cert-error-handshake = La negociación TLS con { $host }:{ $port } ha fallado: { $detail }
ui-tool-cert-error-legacy = { $host }:{ $port } solo ofrece una versión obsoleta de TLS, y no se ha podido leer su certificado en su respuesta: { $detail }
ui-tool-cert-error-legacy-version = { $host }:{ $port } solo ofrece { $version }, anterior a TLS 1.0: su certificado no se lee.
ui-tool-cert-legacy-alert = el servidor ha rechazado la conexión (alerta TLS { $code }).
ui-tool-cert-legacy-not-tls = la respuesta no es TLS.
ui-tool-cert-legacy-too-large = la respuesta supera el tamaño de cualquier cadena de certificados.
ui-tool-cert-legacy-malformed = la respuesta está mal formada.
ui-tool-cert-legacy-no-certificate = el servidor no ha presentado ningún certificado.
ui-tool-cert-legacy-closed = el servidor ha cerrado la conexión antes de presentar su certificado.
ui-tool-cert-legacy-title = TLS obsoleto: { $version }, { $cipher }
ui-tool-cert-legacy-warning = Este servidor ha respondido con una versión de TLS o un conjunto de cifrado obsoletos, que Heimdall no negocia. Su certificado se ha leído en claro en una negociación que nunca se completó, por lo que nada prueba que el servidor posea la clave privada correspondiente: se muestra solo a título informativo y nunca se considera de confianza.
ui-tool-cert-legacy-audit = Auditar con el Auditor TLS
ui-tool-cert-cipher-suite = Conjunto de cifrado
ui-tool-cert-col-read = Lectura
ui-tool-cert-read-verified = Negociación TLS verificada
ui-tool-cert-read-unverified = En claro en una respuesta TLS obsoleta, no verificado ({ $cipher })
ui-tool-cert-error-no-certificate = El servidor no ha presentado ningún certificado.
ui-tool-cert-error-unreadable = El certificado presentado no se puede leer.
ui-tool-cert-error-timeout = El servidor no ha respondido a tiempo.
ui-tool-tcptrace-error-invalid-host = Introduzca una dirección IP o un nombre de host.
ui-tool-tcptrace-error-not-found = No se encuentra el programa traceroute del sistema.
ui-tool-tcptrace-error-failed = El trazado no se ha podido ejecutar.
ui-tool-tcptrace-stopped = Trazado detenido.
ui-tool-tcptrace-timed-out = El trazado ha tardado demasiado y se ha interrumpido.
ui-tool-tcptrace-no-hops = Ningún salto ha respondido.
ui-tool-tcptrace-hop-count =
    { $count ->
        [one] { $count } salto
       *[other] { $count } saltos
    }
ui-tool-snmpwalk-community-watermark = Vacía: { $community }
ui-tool-snmpwalk-stopped = Recorrido detenido.
ui-tool-snmpwalk-agent-silent = El agente ha dejado de responder: se conservan las entradas leídas.
ui-tool-snmpwalk-entry-count =
    { $count ->
        [one] { $count } entrada
       *[other] { $count } entradas
    }
ui-tool-snmpwalk-error-invalid-host = Introduzca una dirección IP o un nombre de host.
ui-tool-snmpwalk-error-invalid-oid = Introduzca un OID numérico como 1.3.6.1.2.1.1.
ui-tool-snmpwalk-error-community-too-long = La comunidad está limitada a { $max } bytes.
ui-tool-snmpwalk-error-unresolved = No se ha podido resolver el nombre de host.
ui-tool-snmpwalk-error-socket = No se ha podido enviar la solicitud SNMP.
ui-tool-snmpwalk-error-no-response = El agente no ha respondido: compruebe el host, la comunidad y que SNMP v2c esté activado.
ui-tool-snmpwalk-error-failed = El recorrido no se ha podido ejecutar.
ui-tool-arpmon-error-read = No se ha podido leer la tabla ARP.
ui-tool-arpmon-vendor-unknown = Desconocido
ui-tool-fwtest-stopped = Prueba detenida.
ui-tool-fwtest-error-invalid-host = Ninguno de los hosts introducidos es una dirección IP o un nombre de host.
ui-tool-fwtest-error-no-ports = Introduzca al menos un puerto de 1 a 65535.
ui-tool-fwtest-error-failed = La prueba no se ha podido ejecutar.
ui-tool-fwtest-limited = Los hosts no válidos se descartan, y una prueba sondea como máximo { $max_hosts } hosts y { $max_ports } puertos.
ui-tool-fwtest-progress = Sondeos realizados: { $done } de { $total }
ui-tool-fwtest-unresolved = No resuelto
ui-tool-fwtest-unresolved-count =
    { $count ->
        [one] { $count } sondeo no ha podido resolver su nombre de host.
       *[other] { $count } sondeos no han podido resolver su nombre de host.
    }
ui-tool-fwtest-col-host = Host
ui-tool-fwtest-col-port = Puerto
ui-tool-fwtest-col-status = Estado
ui-tool-fwtest-col-latency = Latencia
ui-tool-fwtest-latency-ms = { $ms } ms
ui-tool-fwtest-cell-open-ms = { $label } ({ $ms } ms)
ui-tool-fwtest-not-tested = No probado
ui-tool-netmap-stop = Detener
ui-tool-netmap-stopped = Descubrimiento detenido.
ui-tool-netmap-error-failed = El descubrimiento no se ha podido ejecutar.
ui-tool-netmap-error-prefix = Introduzca una subred de /{ $min } a /{ $max }.
ui-tool-netmap-warning-large = { $count } hosts por sondear: puede tardar mucho tiempo.
ui-tool-netmap-scan-anyway = Analizar de todos modos
ui-tool-netmap-progress = Hosts sondeados: { $done } de { $total }
ui-tool-netmap-latency-ms = { $ms } ms
ui-tool-netmap-role-directory = Controlador de dominio / directorio
ui-tool-netmap-role-database = Servidor de bases de datos
ui-tool-netmap-role-mail = Servidor de correo
ui-tool-netmap-role-file = Servidor de archivos / almacenamiento
ui-tool-netmap-role-web = Servidor web
ui-tool-netmap-role-remote = Host de administración remota
ui-tool-netmap-role-appliance = Pasarela / equipo de red
ui-tool-netmap-role-active = Nodo activo
ui-tool-netmap-role-no-ports = Host (ningún puerto abierto)
ui-tool-mac-vendor-randomized = Privada (MAC aleatoria)
ui-tool-arpmon-status-gone = Desaparecido
ui-tool-arpmon-start = Iniciar
ui-tool-arpmon-stop = Detener
ui-tool-arpmon-interval = Actualización
ui-tool-arpmon-interval-secs = { $secs } s
ui-tool-arpmon-dismiss-alert = Cerrar
ui-tool-arpmon-alert-title = Anomalía ARP detectada
ui-tool-arpmon-changes-title = Cambios de la tabla ARP
ui-tool-arpmon-alert-mac-changed = La dirección MAC de { $ip } ha cambiado de { $previous } a { $current } (posible suplantación ARP)
ui-tool-arpmon-alert-conflict = { $ip } la reclaman varias direcciones MAC a la vez: { $macs } (posible suplantación ARP)
ui-tool-arpmon-alert-new =
    { $count ->
        [one] { $count } host nuevo: { $list }
       *[other] { $count } hosts nuevos: { $list }
    }
ui-tool-arpmon-alert-gone =
    { $count ->
        [one] { $count } host desaparecido: { $list }
       *[other] { $count } hosts desaparecidos: { $list }
    }
ui-tool-arpmon-alert-more = { $list } y { $more } más
ui-tool-arpmon-mac-was = antes { $mac }
ui-tool-arpmon-mac-also = también { $macs }
ui-tool-arpmon-total =
    { $count ->
        [one] { $count } entrada
       *[other] { $count } entradas
    }
ui-tool-arpmon-last-refresh = Última actualización: { $time }
ui-tool-arpmon-empty = Haga clic en Iniciar para supervisar la tabla ARP local, o en Escanear ahora para leerla una vez.
ui-tool-arpmon-empty-running = Supervisión activa: esperando entradas en la tabla ARP local.
ui-tool-netmap-reverse-dns = DNS inverso
ui-tool-netmap-use-kb = Usar la base de conocimiento
ui-tool-netmap-kb-empty = Base de conocimiento: vacía
ui-tool-netmap-kb-stats =
    { $count ->
        [one] Base de conocimiento: { $count } host, actualizada { $updated }
       *[other] Base de conocimiento: { $count } hosts, actualizada { $updated }
    }
ui-tool-netmap-kb-just-now = justo ahora
ui-tool-netmap-kb-minutes-ago = hace { $count } min
ui-tool-netmap-kb-hours-ago = hace { $count } h
ui-tool-netmap-kb-days-ago =
    { $count ->
        [one] hace { $count } día
       *[other] hace { $count } días
    }
ui-tool-netmap-kb-clear = Borrar la base de conocimiento
ui-tool-netmap-kb-keep = Conservar
ui-tool-netmap-kb-clear-confirm = ¿Borrar todos los datos de hosts acumulados en la base de conocimiento?
ui-tool-netmap-kb-cleared = Base de conocimiento borrada.
ui-tool-netmap-error-kb-clear = No se ha podido borrar la base de conocimiento: { $reason }
ui-tool-netmap-saved = Escaneo guardado en el historial.
ui-tool-netmap-history-entry = { $time } - { $subnet }
ui-tool-netmap-compare-with = Comparar con
ui-tool-netmap-compare = Comparar
ui-tool-netmap-diff-none = Ningún cambio desde ese escaneo.
ui-tool-netmap-diff-new =
    { $count ->
        [one] { $count } host nuevo
       *[other] { $count } hosts nuevos
    }
ui-tool-netmap-diff-removed =
    { $count ->
        [one] { $count } host desaparecido
       *[other] { $count } hosts desaparecidos
    }
ui-tool-netmap-diff-changed =
    { $count ->
        [one] { $count } host modificado
       *[other] { $count } hosts modificados
    }
ui-tool-netmap-error-history-read = No se ha podido leer ese escaneo del historial.
ui-tool-netmap-naming =
    { $count ->
        [one] Leyendo la tabla ARP y buscando el nombre de { $count } host...
       *[other] Leyendo la tabla ARP y buscando los nombres de { $count } hosts...
    }
ui-tool-snmpwalk-test-communities = Probar comunidades comunes
ui-tool-snmpwalk-testing = Probando...
ui-tool-snmpwalk-test-stopped = Prueba de comunidades detenida.
ui-tool-snmpwalk-accepted-count =
    { $count ->
        [one] { $count } comunidad aceptada
       *[other] { $count } comunidades aceptadas
    }
ui-tool-snmpwalk-col-status = Estado
ui-tool-snmpwalk-col-sys-name = sysName
ui-tool-snmpwalk-community-accepted = Aceptada
ui-tool-snmpwalk-community-rejected = Sin respuesta
## Visor de registros
ui-tool-logview-name = Visor de registros
ui-tool-logview-description = Visor de archivos de registro en tiempo real con filtrado y modo de seguimiento
ui-tool-logview-title = Visor de registros / seguimiento
ui-tool-logview-help =
    Visor de registros

    Muestra las últimas 10 000 líneas de un archivo de registro, leídas en la codificación elegida.

    Uso:
    Examina para elegir un archivo o escribe su ruta y pulsa Intro. Filtrar conserva las líneas que contienen el texto escrito, o que coinciden con él como expresión regular cuando Expresión regular está marcada. Seguir lee lo que se añade cada medio segundo; un archivo que se acorta se vuelve a leer desde el principio. De un archivo muy grande solo se lee el final.
ui-tool-logview-path-placeholder = Ruta del archivo de registro
ui-tool-logview-browse = Examinar
ui-tool-logview-open = Abrir
ui-tool-logview-tail = Seguir
ui-tool-logview-filter-placeholder = Texto de filtro
ui-tool-logview-filter = Filtrar
ui-tool-logview-clear = Borrar
ui-tool-logview-case-sensitive = Distinguir mayúsculas y minúsculas
ui-tool-logview-regex = Expresión regular
ui-tool-logview-encoding = Codificación:
ui-tool-logview-encoding-utf8 = UTF-8
ui-tool-logview-encoding-ascii = ASCII
ui-tool-logview-encoding-utf16 = UTF-16
ui-tool-logview-encoding-windows1252 = Windows-1252
ui-tool-logview-auto-scroll = Seguir la última línea
ui-tool-logview-tail-active = Seguimiento activo
ui-tool-logview-copy = Copiar
ui-tool-logview-file-filter = Archivos de registro
ui-tool-logview-empty-state = Busca o introduce la ruta de un archivo de registro para empezar a verlo
ui-tool-logview-no-matches = Ninguna línea de registro coincide con el filtro actual
ui-tool-logview-stats =
    { $total ->
        [one] { $shown } / { $total } línea | { $size } KB | Última actualización: { $time }
       *[other] { $shown } / { $total } líneas | { $size } KB | Última actualización: { $time }
    }
ui-tool-logview-error-not-found = Archivo no encontrado.
ui-tool-logview-error-open = No se puede abrir el archivo: { $error }
ui-tool-logview-error-regex = Expresión regular no válida.

## Gestor de tareas cron
ui-tool-cronjob-name = Gestor de tareas cron
ui-tool-cronjob-description = Analizar un crontab y listar las tareas programadas de Windows
ui-tool-cronjob-title = Gestor de tareas cron
ui-tool-cronjob-help =
    Gestor de tareas cron

    Lee un crontab y las tareas programadas de este equipo.

    Uso:
    Pega la salida de crontab -l y pulsa Interpretar: cada programación se lista con su comando, su próxima ejecución y lo que hace; selecciona una para ver sus cinco próximas ejecuciones. Tareas de Windows lista las tareas programadas de este equipo con su estado y su último resultado. Copiar pone la lista mostrada en el portapapeles, una fila por línea.
ui-tool-cronjob-tab-paste = Pegar crontab
ui-tool-cronjob-tab-tasks = Tareas de Windows
ui-tool-cronjob-paste-instructions = Pega la salida en bruto de crontab (de crontab -l vía terminal SSH) para interpretar y analizar las entradas.
ui-tool-cronjob-paste-placeholder = Contenido del crontab
ui-tool-cronjob-parse = Interpretar
ui-tool-cronjob-clear = Borrar
ui-tool-cronjob-refresh = Actualizar
ui-tool-cronjob-copy = Copiar
ui-tool-cronjob-col-schedule = Programación
ui-tool-cronjob-col-command = Comando
ui-tool-cronjob-col-next-run = Próxima ejecución
ui-tool-cronjob-col-description = Descripción
ui-tool-cronjob-col-task-name = Nombre de la tarea
ui-tool-cronjob-col-status = Estado
ui-tool-cronjob-col-last-run = Última ejecución
ui-tool-cronjob-col-last-result = Último resultado
ui-tool-cronjob-detail-header = Detalles de la entrada
ui-tool-cronjob-detail-schedule = Programación: { $schedule }
ui-tool-cronjob-detail-command = Comando: { $command }
ui-tool-cronjob-detail-next-runs = Próximas ejecuciones (hora local de este equipo, no la del servidor):
ui-tool-cronjob-empty-state = Pega un crontab para listar sus programaciones
ui-tool-cronjob-tasks-empty = Actualiza para listar las tareas programadas de Windows
ui-tool-cronjob-loading = Cargando tareas programadas...
ui-tool-cronjob-error-empty = Pega el contenido de crontab para interpretarlo.
ui-tool-cronjob-error-no-entry = No se encontraron entradas de crontab válidas.
ui-tool-cronjob-invalid-schedule = Programación no válida: { $reason }
ui-tool-cronjob-error-timeout = Se agotó el tiempo de espera al cargar las tareas.
ui-tool-cronjob-error-failed = No se pudieron cargar las tareas: { $error }
ui-tool-cronjob-error-unsupported = Las tareas programadas solo se pueden listar en Windows.
ui-tool-cronjob-error-no-system-folder = Windows no indicó su carpeta del sistema: no se pueden listar las tareas programadas.
ui-tool-cronjob-status-parsed =
    { $count ->
        [one] { $count } entrada interpretada.
       *[other] { $count } entradas interpretadas.
    }
ui-tool-cronjob-status-tasks =
    { $count ->
        [one] { $count } tarea programada encontrada.
       *[other] { $count } tareas programadas encontradas.
    }

## Gestor de claves autorizadas
ui-tool-authkeys-name = Claves autorizadas
ui-tool-authkeys-description = Gestionar el authorized_keys de una sesión SSH abierta
ui-tool-authkeys-title = authorized_keys remoto
ui-tool-authkeys-help =
    authorized_keys remoto

    Lista, añade y elimina las claves públicas que permiten iniciar sesión en un servidor.

    Uso:
    Elija una sesión SSH abierta: se listan las claves de los archivos que su servidor lee realmente para la cuenta conectada (el ajuste AuthorizedKeysFile, leído del servidor; los archivos predeterminados cuando no se puede leer). Pegue una clave pública, añada opciones si lo desea (por ejemplo from="10.0.0.0/8") y pulse Añadir clave. Eliminar pregunta antes y avisa cuando la clave es la última: eliminarla puede impedir el acceso SSH por clave. Un archivo que es un enlace simbólico nunca se modifica a través del enlace, y una clave que ya existe nunca se añade dos veces.
ui-tool-authkeys-session = Sesión
ui-tool-authkeys-session-placeholder = Elegir una sesión SSH abierta
ui-tool-authkeys-no-session = Abra una sesión SSH para gestionar las claves autorizadas de su cuenta.
ui-tool-authkeys-refresh = Actualizar
ui-tool-authkeys-refreshing = En curso...
ui-tool-authkeys-remove = Eliminar
ui-tool-authkeys-cancel = Cancelar
ui-tool-authkeys-replace-title = Sustituir una clave en este servidor
ui-tool-authkeys-replace-old = Clave que se quita
ui-tool-authkeys-replace-path = Archivo de clave privada de la clave nueva
ui-tool-authkeys-replace-passphrase = Frase de contraseña de ese archivo, si la tiene
ui-tool-authkeys-replace-start = Sustituir
ui-tool-authkeys-replace-browse = Buscar un archivo de clave...
ui-tool-authkeys-replace-add-question = { $server }: se añade la parte pública de la clave nueva si aún no está y después Heimdall inicia sesión solo con ella. No se quita nada sin volver a preguntar.
ui-tool-authkeys-replace-add-confirm = Añadir y probar
ui-tool-authkeys-replace-preparing = { $server }: añadiendo y probando la clave nueva...
ui-tool-authkeys-replace-removing = { $server }: quitando la clave antigua y probando de nuevo la nueva...
ui-tool-authkeys-replace-remove-confirm = Quitar la clave antigua
ui-tool-authkeys-replace-old-not-accepted = El servidor no acepta ahora la clave antigua.
ui-tool-authkeys-replace-close = Cerrar
ui-tool-authkeys-replace-old-key = Clave antigua: { $key }
ui-tool-authkeys-replace-files-assumed = No se ha podido leer el ajuste del servidor: se suponen los archivos habituales.
ui-tool-authkeys-replace-profiles = Hay que cambiar las sesiones y pasarelas configuradas para usar la clave antigua.
ui-tool-authkeys-replace-certificate = Un certificado emitido para la clave antigua no está cubierto.
ui-tool-authkeys-replace-key-stays = La clave nueva se ha añadido al servidor y se queda.
ui-tool-authkeys-replace-other-server = Esta sesión y el nuevo inicio de sesión no ven los mismos archivos: puede que haya respondido otra máquina.
ui-tool-authkeys-replace-not-removed = No se ha quitado nada. { $why }
ui-tool-authkeys-replace-no-session = No se puede reconstruir el servidor, la cuenta o la ruta de esta sesión.
ui-tool-authkeys-replace-no-answer = El servidor no ha respondido o su identidad no es la de confianza.
ui-tool-authkeys-replace-key-unavailable = No se puede usar la clave nueva: compruebe el archivo y su frase de contraseña, o el agente.
ui-tool-authkeys-replace-anyone = El servidor deja entrar en esta cuenta sin clave, o se ofreció una clave aleatoria y fue aceptada: no se puede probar nada.
ui-tool-authkeys-replace-refused = El servidor ha rechazado la clave nueva.
ui-tool-authkeys-replace-second-factor = El servidor pide un segundo factor después de la clave nueva.
ui-tool-authkeys-replace-policy-refused = La política criptográfica estricta no acepta ninguno de los algoritmos que ofrece este servidor o una pasarela.
ui-tool-authkeys-replace-policy-missing = No se determinó ninguna política criptográfica para este servidor o una pasarela: no se hizo ninguna conexión.
ui-tool-authkeys-replace-policy-changed = La política criptográfica de este servidor o de una pasarela cambió desde que se probó la nueva clave. Vuelva a iniciar la sustitución.
ui-tool-authkeys-replace-files-not-read = No se conocen todos los archivos de claves que lee el servidor.
ui-tool-authkeys-replace-new-absent = La clave nueva no está en los archivos que lee el servidor.
ui-tool-authkeys-replace-new-options = Una línea de la clave nueva tiene opciones que pueden limitarla.
ui-tool-authkeys-replace-old-absent = La clave antigua no está en estos archivos.
ui-tool-authkeys-replace-same-key = Las dos son la misma clave.
ui-tool-authkeys-replace-authority = Una línea de la clave antigua designa una autoridad de certificación.
ui-tool-authkeys-replace-changed = Un archivo ha cambiado desde que se leyó.
ui-tool-authkeys-replace-symlink = Un archivo o una carpeta superior es un enlace simbólico.
ui-tool-authkeys-replace-unsafe = Esta cuenta no puede sustituir un archivo con seguridad.
ui-tool-authkeys-replace-no-tool = El servidor no tiene awk o cksum.
ui-tool-authkeys-replace-failed = El servidor no ha podido cambiar los archivos.
ui-tool-authkeys-replace-unreadable = No se han podido leer los archivos.
ui-tool-authkeys-replace-revoked = Clave antigua revocada: el servidor la aceptaba, y el servidor que ha respondido la rechaza ahora. La clave nueva inicia sesión.
ui-tool-authkeys-replace-removed = Clave antigua quitada de estos archivos. La clave nueva inicia sesión. El servidor puede seguir aceptando la antigua por archivos del sistema o un comando de claves.
ui-tool-authkeys-replace-put-back = La clave nueva no ha iniciado sesión después de la retirada: los archivos se han dejado como estaban.
ui-tool-authkeys-replace-remove-question =
    { $count ->
        [one] { $server }: la clave nueva ha iniciado sesión. ¿Quitar la clave antigua de { $count } archivo, { $files }? El original se conserva al lado hasta que la clave nueva vuelva a iniciar sesión. Si esta carpeta personal se comparte con otras máquinas, también pierden la clave.
       *[other] { $server }: la clave nueva ha iniciado sesión. ¿Quitar la clave antigua de { $files }? Los originales se conservan al lado hasta que la clave nueva vuelva a iniciar sesión. Si esta carpeta personal se comparte con otras máquinas, también pierden la clave.
    }
ui-tool-authkeys-replace-originals-left =
    { $count ->
        [one] La clave nueva inicia sesión, pero no se ha podido borrar { $count } copia de un original: { $files }
       *[other] La clave nueva inicia sesión, pero no se han podido borrar estas copias de los originales: { $files }
    }
ui-tool-authkeys-replace-not-put-back =
    { $count ->
        [one] La clave nueva no ha iniciado sesión después de la retirada y { $count } archivo no se ha restaurado. El original está aquí: { $files }
       *[other] La clave nueva no ha iniciado sesión después de la retirada y los archivos no se han restaurado. Los originales están aquí: { $files }
    }
ui-tool-authkeys-replace-unknown =
    { $count ->
        [one] No se sabe qué contiene ahora el servidor. No se ha hecho nada más. Si el cambio se interrumpió, un original nombrado aquí puede seguir siendo el archivo en uso: no lo modifique ni lo borre antes de mirarlo. Si se cambió { $count } archivo, el original está aquí: { $files }
       *[other] No se sabe qué contiene ahora el servidor. No se ha hecho nada más. Si el cambio se interrumpió, un original nombrado aquí puede seguir siendo el archivo en uso: no lo modifique ni lo borre antes de mirarlo. Si los archivos se cambiaron, los originales están aquí: { $files }
    }
ui-tool-authkeys-add = Añadir clave
ui-tool-authkeys-key-label = Clave pública
ui-tool-authkeys-key-placeholder = ssh-ed25519 AAAA... comentario
ui-tool-authkeys-options-label = Opciones (opcional)
ui-tool-authkeys-options-placeholder = from="10.0.0.0/8",no-pty
ui-tool-authkeys-col-type = Tipo
ui-tool-authkeys-col-fingerprint = Huella SHA-256
ui-tool-authkeys-col-options = Opciones
ui-tool-authkeys-col-comment = Comentario
ui-tool-authkeys-col-file = Archivo
ui-tool-authkeys-file-may-be-ignored = puede ser ignorado por sshd
ui-tool-authkeys-empty = No hay ninguna clave autorizada en los archivos inspeccionados.
ui-tool-authkeys-list-cut = Se muestran las primeras { $shown } de { $count } claves.
ui-tool-authkeys-status-loaded =
    { $count ->
        [one] { $count } clave autorizada cargada.
       *[other] { $count } claves autorizadas cargadas.
    }
ui-tool-authkeys-status-added = Clave pública añadida a { $file }.
ui-tool-authkeys-status-already = La clave pública ya existe en { $file }.
ui-tool-authkeys-status-other-options = La clave ya está presente en { $file } con otras opciones. No se escribió nada.
ui-tool-authkeys-status-removed = Clave pública eliminada de { $file }.
ui-tool-authkeys-status-default-files = No se pudo leer el archivo de claves efectivo del servidor, por lo que se usaron los archivos predeterminados.
ui-tool-authkeys-file-unknown = el archivo remoto authorized_keys
ui-tool-authkeys-confirm-remove = ¿Eliminar la clave autorizada { $fingerprint } de este servidor?
ui-tool-authkeys-confirm-remove-last = Advertencia: { $fingerprint } es la última clave autorizada restante en este servidor. Eliminarla puede impedir el acceso SSH por clave. ¿Eliminar de todos modos?
ui-tool-authkeys-confirm-remove-last-in-file = Advertencia: { $fingerprint } es la última clave restante en { $file }. Eliminarla puede impedir el acceso SSH por clave. ¿Eliminar de todos modos?
ui-tool-authkeys-files-inspected = Archivos inspeccionados (configuración del servidor): { $files }
ui-tool-authkeys-files-default = No se pudo leer la configuración efectiva del servidor; archivos predeterminados inspeccionados: { $files }. El servidor puede ignorar las claves de authorized_keys2.
ui-tool-authkeys-files-unsupported = El servidor lee archivos de claves fuera de su directorio personal, que Heimdall no modifica; archivos predeterminados inspeccionados: { $files }.
ui-tool-authkeys-files-disabled = El servidor está configurado para no leer ningún archivo authorized_keys (AuthorizedKeysFile none), por lo que no hay lista de claves que gestionar.
ui-tool-authkeys-files-not-inspected = No inspeccionado (enlace simbólico o ilegible): { $files }
ui-tool-authkeys-error-invalid-key = Línea de clave pública OpenSSH no válida.
ui-tool-authkeys-error-invalid-options = Opciones de authorized_keys no válidas: use opciones separadas por comas sin espacios fuera de comillas, sin caracteres de control ni caracteres ocultos.
ui-tool-authkeys-error-symlink = El archivo remoto authorized_keys es un enlace simbólico y no se modificó.
ui-tool-authkeys-error-unsafe-file = El archivo remoto authorized_keys no se puede modificar de forma segura (sin permiso de escritura, de otro propietario, con enlace duro o no es un archivo normal). No se modificó.
ui-tool-authkeys-error-last-key = Se rechazó eliminar la última clave restante en authorized_keys.
ui-tool-authkeys-error-not-found = No se encontró la clave en authorized_keys remoto, así que no se eliminó nada. Puede que ya se haya eliminado; se actualizó la lista.
ui-tool-authkeys-error-no-awk = awk no está disponible en el host remoto, por lo que la clave no se puede eliminar de forma segura. authorized_keys no se modificó.
ui-tool-authkeys-error-no-result = El shell remoto no devolvió ningún resultado, así que no se cambió nada. Compruebe que base64 esté disponible en el host remoto.
ui-tool-authkeys-error-invalid-target = La línea de clave seleccionada no se puede usar como objetivo de eliminación. No se eliminó nada.
ui-tool-authkeys-error-control-char = La línea de clave seleccionada contiene un retorno de carro o un carácter NUL, por lo que no se puede localizar exactamente. No se eliminó nada. Corrija la línea en el servidor o elimínela allí.
ui-tool-authkeys-error-files-disabled = El servidor no lee ningún archivo authorized_keys, por lo que no se escribió nada.
ui-tool-authkeys-error-remote-exit = El comando remoto finalizó con el estado { $code }.
ui-tool-authkeys-error-remote-refused = El servidor rechazó el comando o no pudo ejecutarlo.
ui-tool-authkeys-error-connection = No se pudo ejecutar el comando en el servidor: puede que la sesión haya terminado.
ui-tool-authkeys-error-unexpected = La respuesta del servidor no tenía la forma esperada, así que no se cambió nada.

## Notas
ui-tool-notes-name = Notas
ui-tool-notes-description = Notas de trabajo en Markdown guardadas como archivos, con etiquetas y exportación HTML
ui-tool-notes-title = Notas de trabajo
ui-tool-notes-help =
    Notas

    Notas de trabajo en Markdown, cada una en su archivo de la carpeta de notas de los datos de Heimdall.

    Uso:
    Nueva crea una nota; la primera línea que empieza por "# " es su título, y una línea como "> tags: red, prod" da sus etiquetas. Una nota se guarda poco después de cada cambio, al seleccionar otra y al cerrar la pestaña. La búsqueda encuentra una nota por su texto, su título o su nombre de archivo. La nota mostrada se copia en Markdown o como página HTML.
ui-tool-notes-new-title = Nota de trabajo
ui-tool-notes-search-placeholder = Buscar notas
ui-tool-notes-new = Nueva
ui-tool-notes-count =
    { $count ->
        [one] { $count } nota
       *[other] { $count } notas
    }
ui-tool-notes-delete = Eliminar
ui-tool-notes-delete-confirm = ¿Eliminar la nota "{ $title }"?
ui-tool-notes-cancel = Cancelar
ui-tool-notes-copy-markdown = Copiar en Markdown
ui-tool-notes-copy-html = Copiar en HTML
ui-tool-notes-content-placeholder = Escribe la nota en Markdown
ui-tool-notes-empty-title = Ninguna nota seleccionada
ui-tool-notes-empty-body = Crea una nota o selecciona una de la lista.
ui-tool-notes-error-no-folder = Este sistema no da a Heimdall ninguna carpeta de datos donde guardar las notas.
ui-tool-notes-error-list = No se pueden leer las notas: { $error }
ui-tool-notes-error-save = No se puede guardar la nota: { $error }
ui-tool-notes-unsaved-blocked = No se pudo guardar esta nota. Vuelve a intentarlo o descarta sus cambios para continuar.
ui-tool-notes-retry = Reintentar
ui-tool-notes-discard = Descartar los cambios

## Editor de diagramas
ui-tool-diagram-name = Editor de diagramas
ui-tool-diagram-description = Editar el texto fuente de un diagrama (Mermaid, Graphviz, PlantUML o ASCII) a partir de plantillas
ui-tool-diagram-title = Editor de diagramas
ui-tool-diagram-help =
    Editor de diagramas

    Un editor de texto para la fuente de un diagrama, en Mermaid, Graphviz DOT, PlantUML o arte ASCII. No dibuja el diagrama: pega la fuente en una herramienta o una página que muestre su formato.

    Uso:
    Empieza con una plantilla o abre un archivo de texto. Guardar escribe en el archivo actual; Guardar como pide uno nuevo. Una plantilla o un archivo nunca reemplaza cambios sin guardar sin preguntar antes.
ui-tool-diagram-templates = Plantillas
ui-tool-diagram-template-perimeter = Perímetro y DMZ
ui-tool-diagram-template-cloud = VPC en la nube
ui-tool-diagram-template-ascii = Topología de red en ASCII
ui-tool-diagram-template-ad = Active Directory
ui-tool-diagram-format-mermaid = Mermaid
ui-tool-diagram-format-dot = Graphviz DOT
ui-tool-diagram-format-plantuml = PlantUML
ui-tool-diagram-format-ascii = Arte ASCII
ui-tool-diagram-open = Abrir
ui-tool-diagram-save = Guardar
ui-tool-diagram-save-as = Guardar como
ui-tool-diagram-copy = Copiar
ui-tool-diagram-untitled = Diagrama sin título
ui-tool-diagram-modified = { $name } (modificado)
ui-tool-diagram-confirm-replace = Este diagrama tiene cambios sin guardar. ¿Reemplazarlo de todos modos?
ui-tool-diagram-replace = Reemplazar
ui-tool-diagram-keep = Conservar mis cambios
ui-tool-diagram-placeholder = Fuente del diagrama
ui-tool-diagram-open-title = Abrir un diagrama
ui-tool-diagram-save-title = Guardar el diagrama
ui-tool-diagram-default-file-name = diagrama
ui-tool-diagram-saved = Guardado en { $path }
ui-tool-diagram-error-open = No se pudo abrir el diagrama: { $error }
ui-tool-diagram-error-save = No se pudo guardar el diagrama: { $error }
ui-tool-diagram-error-too-large = el archivo es demasiado grande para abrirlo

## Biblioteca de comandos
ui-tool-cmdlib-name = Biblioteca de comandos
ui-tool-cmdlib-description = Biblioteca con búsqueda de más de 500 comandos PowerShell y Bash con generación parametrizada
ui-tool-cmdlib-title = Biblioteca de comandos
ui-tool-cmdlib-help =
    Biblioteca de comandos

    Comandos habituales de administración, red y seguridad, listos para copiar.

    Uso:
    Elige una plataforma o escribe una palabra para encontrar un comando. Escribe sus valores: el comando los muestra tal como se copiará. Un valor vacío toma el ejemplo mostrado.
    Abierta desde una sesión, la biblioteca arranca en su plataforma y rellena su host y su usuario. Insertar (Mayús+Intro) escribe el comando en el indicador del terminal sin ejecutarlo: lo lees, lo cambias y pulsas Intro tú mismo.
ui-tool-cmdlib-search-placeholder = Buscar comandos
ui-tool-cmdlib-platform-all = Todas las plataformas
ui-tool-cmdlib-category-security = Seguridad y cifrado
ui-tool-cmdlib-category-active-directory = Active Directory y GPO
ui-tool-cmdlib-category-services-automation = Servicios y automatización
ui-tool-cmdlib-category-windows-updates = Actualizaciones de Windows
ui-tool-cmdlib-category-monitoring-logs = Supervisión y registros
ui-tool-cmdlib-category-files-storage = Archivos y almacenamiento
ui-tool-cmdlib-category-network-dns = Red y DNS
ui-tool-cmdlib-category-package-management = Gestión de paquetes
ui-tool-cmdlib-category-development = Desarrollo
ui-tool-cmdlib-category-performance = Rendimiento
ui-tool-cmdlib-category-containers-vms = Contenedores y VM
ui-tool-cmdlib-category-database = Bases de datos
ui-tool-cmdlib-category-windows-debloat = Aligeramiento de Windows
ui-tool-cmdlib-platform-linux = Linux
ui-tool-cmdlib-platform-windows = Windows
ui-tool-cmdlib-copy = Copiar
ui-tool-cmdlib-empty = Ningún comando coincide con los filtros.
ui-tool-cmdlib-show-more = Mostrar más ({ $count } restantes)
ui-tool-cmdlib-transfer-too-many = Este archivo contiene más de { $max } comandos: no se importó.
ui-tool-cmdlib-import-skipped = { $done } Primero descartado: { $title } ({ $reason })
ui-tool-cmdlib-issue-title-missing = no tiene título
ui-tool-cmdlib-issue-parameter-unnamed = un valor no tiene nombre
ui-tool-cmdlib-issue-parameter-duplicate = el valor { $name } está declarado dos veces
ui-tool-cmdlib-issue-parameter-type = el tipo { $kind } no es compatible
ui-tool-cmdlib-issue-choice-empty = la opción { $name } no ofrece ningún valor
ui-tool-cmdlib-issue-default-refused = sus valores predeterminados se rechazan por inseguros
ui-tool-cmdlib-catalogue-unbuildable = Heimdall no puede construir este comando del catálogo de forma segura.
ui-tool-cmdlib-platform-both = Ambas
ui-tool-cmdlib-filter-category-all = Todas las categorías
ui-tool-cmdlib-filter-tag-all = Todas las etiquetas
ui-tool-cmdlib-filter-level-all = Todos los niveles
ui-tool-cmdlib-result-count = { $shown }/{ $total }
ui-tool-cmdlib-badge-info = INFO
ui-tool-cmdlib-badge-run = EJEC
ui-tool-cmdlib-badge-danger = PELIGRO
ui-tool-cmdlib-badge-windows = WIN
ui-tool-cmdlib-badge-linux = LIN
ui-tool-cmdlib-badge-both = WIN/LIN
ui-tool-cmdlib-details-close = Cerrar los detalles
ui-tool-cmdlib-template-windows = PowerShell
ui-tool-cmdlib-template-linux = Shell
ui-tool-cmdlib-section-mine = Mis comandos
ui-tool-cmdlib-new = Nuevo comando
ui-tool-cmdlib-edit = Editar
ui-tool-cmdlib-delete = Eliminar
ui-tool-cmdlib-delete-keep = Conservar
ui-tool-cmdlib-delete-question = ¿Eliminar { $title }?
ui-tool-cmdlib-send = Enviar
ui-tool-cmdlib-send-to = Enviar a:
ui-tool-cmdlib-send-none = Abra una pestaña de terminal conectada para enviarle un comando. No se envía nada sin su acuerdo.
ui-tool-cmdlib-insert = Insertar
ui-tool-cmdlib-inserted = Escrito en el indicador de { $target }. Pulse Intro en el terminal para ejecutarlo.
ui-tool-cmdlib-session = Abierta para la sesión de { $host }
ui-tool-cmdlib-library-unreadable = No se pudo leer el archivo de sus comandos. Se deja como está y no se puede modificar aquí.
ui-tool-cmdlib-library-unsaved = No se pudieron guardar sus comandos. El cambio no se hizo.
ui-tool-cmdlib-editor-new = Nuevo comando
ui-tool-cmdlib-editor-edit = Editar comando
ui-tool-cmdlib-field-title = Título
ui-tool-cmdlib-field-description = Descripción
ui-tool-cmdlib-field-category = Categoría
ui-tool-cmdlib-field-tags = Etiquetas (separadas por comas)
ui-tool-cmdlib-field-platform = Plataformas
ui-tool-cmdlib-field-level = Nivel de riesgo
ui-tool-cmdlib-field-pattern = Patrón de comando
ui-tool-cmdlib-field-template-name = Nombre de la plantilla
ui-tool-cmdlib-section-windows = Plantilla de Windows
ui-tool-cmdlib-section-linux = Plantilla de Linux
ui-tool-cmdlib-param-name = Nombre
ui-tool-cmdlib-param-label = Etiqueta
ui-tool-cmdlib-param-type = Tipo
ui-tool-cmdlib-param-default = Valor predeterminado
ui-tool-cmdlib-param-allowed = Valores a elegir, separados por comas
ui-tool-cmdlib-param-description = Descripción (se muestra como información sobre herramientas)
ui-tool-cmdlib-param-required = Obligatorio
ui-tool-cmdlib-param-add = + Parámetro
ui-tool-cmdlib-warn-undeclared = Escritos en el comando pero no declarados como parámetros, así que se añadirán como parámetros de texto al guardar: { $names }
ui-tool-cmdlib-warn-unused = Declarados como parámetros pero escritos en ninguna parte del comando, así que rellenarlos no cambia nada: { $names }
ui-tool-cmdlib-error-param-duplicate = Dos parámetros tienen el mismo nombre.
ui-tool-cmdlib-discard-title = Cambios sin guardar
ui-tool-cmdlib-discard-question = Tienes cambios sin guardar. ¿Descartarlos y cerrar?
ui-tool-cmdlib-discard-yes = Sí
ui-tool-cmdlib-discard-no = No
ui-tool-cmdlib-error-param-name-missing = Da un nombre a cada parámetro.
ui-tool-cmdlib-save = Guardar
ui-tool-cmdlib-cancel = Cancelar
ui-tool-cmdlib-level-info = Info
ui-tool-cmdlib-level-run = Ejecución
ui-tool-cmdlib-level-dangerous = Peligroso
ui-tool-cmdlib-error-title-missing = Ponga un título al comando.
ui-tool-cmdlib-error-title-long = El título es demasiado largo.
ui-tool-cmdlib-error-category-missing = Ponga una categoría al comando.
ui-tool-cmdlib-error-category-long = La categoría es demasiado larga.
ui-tool-cmdlib-error-description-long = La descripción es demasiado larga.
ui-tool-cmdlib-error-pattern-missing = Escriba el comando de cada plataforma elegida.
ui-tool-cmdlib-error-pattern-long = Un comando supera los { $max } caracteres.
ui-tool-cmdlib-error-pattern-multiline = Un comando debe estar en una sola línea.
ui-tool-cmdlib-error-pattern-hidden = Un comando no debe contener un carácter invisible, como un cambio de dirección del texto o un carácter de ancho cero.
ui-tool-cmdlib-error-too-many-parameters = El comando pide demasiados valores.
ui-tool-cmdlib-error-too-many-tags = Hay demasiadas etiquetas.
ui-tool-cmdlib-error-gone = Este comando ya no existe.
ui-tool-cmdlib-error-empty-pattern = Este comando no tiene nada que ejecutar.
ui-tool-cmdlib-error-command-long = El comando con sus valores supera los { $max } caracteres.
ui-tool-cmdlib-value-required = { $label } es obligatorio.
ui-tool-cmdlib-value-not-offered = { $label } no es uno de los valores propuestos: { $values }.
ui-tool-cmdlib-choice-leave-out = (omitir)
ui-tool-cmdlib-value-not-integer = { $label } debe ser un número entero.
ui-tool-cmdlib-value-not-number = { $label } debe ser un número.
ui-tool-cmdlib-value-hostname = { $label } debe ser un nombre de host.
ui-tool-cmdlib-value-ip = { $label } debe ser una dirección IP.
ui-tool-cmdlib-value-drive = { $label } debe ser una sola letra de unidad.
ui-tool-cmdlib-value-path = { $label } debe ser una ruta de como máximo { $max } caracteres.
ui-tool-cmdlib-value-long = { $label } supera los { $max } caracteres.
ui-tool-cmdlib-value-dangerous = { $label } contiene un carácter que el shell leería como sintaxis.
ui-tool-cmdlib-value-control = { $label } contiene un salto de línea u otro carácter de control.
ui-tool-cmdlib-value-option-or-traversal = { $label } no debe empezar por un guion ni contener dos puntos seguidos.
ui-tool-cmdlib-import = Importar
ui-tool-cmdlib-export = Exportar
ui-tool-cmdlib-import-title = Importar comandos
ui-tool-cmdlib-export-title = Exportar los comandos
ui-tool-cmdlib-import-done = Importados: { $imported }, actualizados: { $updated }, omitidos: { $skipped }.
ui-tool-cmdlib-export-done = Comandos exportados.
ui-tool-cmdlib-transfer-too-large = El archivo es demasiado grande.
ui-tool-cmdlib-transfer-format = El archivo no es una exportación de la biblioteca de comandos.
ui-tool-cmdlib-transfer-failed = No se pudo usar el archivo: { $detail }
ui-tool-cmdlib-import-runbooks = { $done } Runbooks: añadidos { $imported }, reemplazados { $updated }, omitidos { $skipped }.
ui-tool-cmdlib-import-skipped-runbook = { $done } Primer runbook omitido: { $title } ({ $reason })
ui-tool-cmdlib-import-replaced = { $done } Primer runbook reemplazado: { $old } -> { $name }.
ui-tool-cmdlib-runbooks-issue-duplicate = un runbook anterior del mismo archivo tiene la misma identidad, y se conserva
ui-tool-cmdlib-transfer-too-many-runbooks = Este archivo contiene más de { $max } runbooks: no se importó.
ui-tool-cmdlib-transfer-version = Este archivo está escrito por otra versión del formato ({ $version }): no se importó.
ui-tool-cmdlib-transfer-runbooks-unsaved = No se pudieron guardar los runbooks de este archivo. Compruebe que el archivo de sus runbooks se puede leer y escribir.
ui-tool-cmdlib-transfer-runbooks-unsaved-kept = No se pudieron guardar los runbooks de este archivo y no se pudo restaurar la biblioteca: se conservaron los comandos de este archivo.
ui-tool-cmdlib-export-nothing = No hay nada que exportar con esta opción.
ui-tool-cmdlib-export-scope-title = ¿Qué debe contener la exportación?
ui-tool-cmdlib-export-scope-mine = Mis acciones
ui-tool-cmdlib-export-scope-filtered = Filtro actual
ui-tool-cmdlib-export-scope-all = Todo
ui-tool-cmdlib-export-scope-hint = Mis acciones: lo que creó o importó, y sus runbooks. Filtro actual: las acciones listadas ahora, sin runbooks. Todo: también el catálogo incluido.
ui-tool-cmdlib-export-secrets-note = Los valores se escriben tal cual: elimine antes cualquier secreto.
ui-tool-cmdlib-sync = Sincronización Git
ui-tool-cmdlib-sync-title = Sincronización con Git
ui-tool-cmdlib-sync-hint = Comparte sus acciones y sus runbooks mediante un repositorio Git, con el programa git instalado en este equipo y sus propias credenciales (administrador de credenciales o agente SSH). Nada de lo que se recupera se ejecuta jamás. Una acción o un runbook más reciente aquí que en el repositorio se conserva tal cual.
ui-tool-cmdlib-sync-url = Repositorio
ui-tool-cmdlib-sync-branch = Rama
ui-tool-cmdlib-sync-author-name = Nombre del autor
ui-tool-cmdlib-sync-author-email = Correo del autor
ui-tool-cmdlib-sync-save = Guardar ajustes
ui-tool-cmdlib-sync-pull = Recuperar
ui-tool-cmdlib-sync-push = Enviar
ui-tool-cmdlib-sync-sync = Sincronizar
ui-tool-cmdlib-sync-working = Sincronizando...
ui-tool-cmdlib-sync-saved = Los ajustes de sincronización están guardados.
ui-tool-cmdlib-sync-state-unreadable = No se pudo leer el archivo de ajustes de sincronización: se dejó tal cual y no se guardó nada.
ui-tool-cmdlib-sync-state-unsaved = No se pudieron guardar los ajustes de sincronización.
ui-tool-cmdlib-sync-library-unsaved = No se pudieron guardar los comandos recuperados: no se cambió nada.
ui-tool-cmdlib-sync-nothing-to-push = No hay nada que enviar: la biblioteca no contiene ninguna acción ni runbook suyo.
ui-tool-cmdlib-sync-pulled = Recuperación terminada. Commits nuevos: { $commits }. { $done }
ui-tool-cmdlib-sync-pulled-empty = Nada que recuperar: el repositorio aún no tiene biblioteca en esta rama.
ui-tool-cmdlib-sync-pushed = Envío terminado: la biblioteca se envió al repositorio.
ui-tool-cmdlib-sync-pushed-nothing = Nada que enviar: el repositorio ya contiene esta biblioteca.
ui-tool-cmdlib-sync-kept-local = Conservados tal cual aquí, más recientes que la copia del repositorio: { $count } ({ $titles }).
ui-tool-cmdlib-sync-titles-more = { $titles } y { $count } más
ui-tool-cmdlib-sync-deleted = Eliminados aquí porque se eliminaron en otro lugar: { $count } ({ $titles }).
ui-tool-cmdlib-sync-tombstones-unreadable = No se pudo leer el archivo _deleted.json del repositorio: no se aplicó ninguna eliminación y el archivo se dejó tal cual.
ui-tool-cmdlib-sync-tombstones-full = La lista de eliminaciones del repositorio (_deleted.json) superaría los 4 MiB, por lo que se dejó tal cual. Las eliminaciones hechas aquí se conservan y se enviarán cuando se reduzca. Puede iniciar un nuevo repositorio o pedir a quien lo administra que recorte el archivo a mano.
ui-tool-cmdlib-sync-csharp-layout = El repositorio también contiene carpetas de la aplicación C# (actions, batches, templates o categories). Esta versión no las lee: un repositorio pertenece a una sola aplicación. Use un repositorio distinto para cada una.
ui-tool-cmdlib-sync-issue-url-missing = Indique la dirección del repositorio.
ui-tool-cmdlib-sync-issue-url-option = La dirección del repositorio no puede empezar por un guion.
ui-tool-cmdlib-sync-issue-url-hidden = La dirección del repositorio no puede contener espacios, caracteres de control ni caracteres invisibles.
ui-tool-cmdlib-sync-issue-url-long = La dirección del repositorio es demasiado larga.
ui-tool-cmdlib-sync-issue-url-scheme = Solo se aceptan direcciones https y ssh.
ui-tool-cmdlib-sync-issue-url-format = La dirección del repositorio no es válida. Use https://host/ruta, ssh://host/ruta o usuario@host:ruta.
ui-tool-cmdlib-sync-issue-url-credentials = La dirección del repositorio no puede contener un nombre de usuario ni un token. Inicie sesión mediante su administrador de credenciales.
ui-tool-cmdlib-sync-issue-branch-missing = Indique la rama.
ui-tool-cmdlib-sync-issue-branch-format = La rama no es un nombre válido: use letras, dígitos, ".", "_", "-" y "/", y no empiece por un guion.
ui-tool-cmdlib-sync-issue-author-name = El nombre del autor está vacío, es demasiado largo o contiene un carácter no permitido.
ui-tool-cmdlib-sync-issue-author-email = El correo del autor no es válido.
ui-tool-cmdlib-sync-failed-busy = Ya hay otra sincronización en curso.
ui-tool-cmdlib-sync-failed-git-missing = No se encontró el programa git. Instale Git y compruebe que está en el PATH.
ui-tool-cmdlib-sync-failed-folder-not-ours = La carpeta donde Heimdall guarda su copia del repositorio contiene algo que Heimdall no creó: se dejó tal cual. Muévala o elimínela.
ui-tool-cmdlib-sync-failed-io = No se pudo usar la carpeta local: { $detail }
ui-tool-cmdlib-sync-failed-timeout = Git no respondió a tiempo y se detuvo.
ui-tool-cmdlib-sync-failed-auth = El repositorio rechazó las credenciales, o pide unas que no se pueden escribir aquí. Inicie sesión antes con su administrador de credenciales o su agente SSH. { $detail }
ui-tool-cmdlib-sync-failed-not-found = No se encontró el repositorio. { $detail }
ui-tool-cmdlib-sync-failed-network = No se pudo acceder al repositorio. { $detail }
ui-tool-cmdlib-sync-failed-rejected = El repositorio contiene cambios que este equipo aún no ha recuperado: recupere primero y luego envíe.
ui-tool-cmdlib-sync-failed-too-large = El archivo de la biblioteca es demasiado grande.
ui-tool-cmdlib-sync-failed-git = Git falló: { $detail }
ui-tool-cmdlib-issue-in-catalogue = ya está en el catálogo incluido, que se conserva tal cual
ui-tool-cmdlib-favorite = Favorito
ui-tool-cmdlib-unfavorite = Quitar de favoritos
ui-tool-cmdlib-favorites-only = Solo favoritos
ui-tool-cmdlib-duplicate = Duplicar
ui-tool-cmdlib-duplicate-title = Copia de { $title }
ui-tool-cmdlib-history = Historial
ui-tool-cmdlib-history-note = Los valores que escribe nunca se guardan: una repetición pide el comando tal como está escrito ahora, y la pregunta siguiente lo muestra entero.
ui-tool-cmdlib-history-empty = Todavía no se ha enviado nada.
ui-tool-cmdlib-history-sent = Enviado a { $target } el { $when }
ui-tool-cmdlib-history-replay = Repetir
ui-tool-cmdlib-history-clear = Borrar el historial
ui-tool-cmdlib-history-clear-question = ¿Borrar todo el historial? Los favoritos se conservan.
ui-tool-cmdlib-history-clear-confirm = Borrar
ui-tool-cmdlib-history-inserted = Escrito en el indicador de { $target } el { $when }
ui-tool-cmdlib-history-copied = Copiado el { $when }
ui-tool-cmdlib-history-host = Host: { $host }
ui-tool-cmdlib-history-this-host = Solo este host
ui-tool-cmdlib-history-empty-host = Todavía nada para este host. Desmarque "Solo este host" para ver los demás.
ui-tool-cmdlib-replay-gone = El comando de esta entrada ya no existe.
ui-tool-cmdlib-replay-blocked = Esta entrada no se puede enviar ahora: abra una pestaña de terminal conectada y rellene los valores que pide.
ui-tool-cmdlib-capture-blocked = La acción que se está editando tiene cambios sin guardar. Guárdela o cancélela y guarde de nuevo la selección.
ui-tool-cmdlib-activity-unsaved = No se pudieron guardar los favoritos y el historial.
ui-tool-cmdlib-broadcast-to = Difundir a:
ui-tool-cmdlib-broadcast = Difundir
ui-tool-cmdlib-broadcast-all = Seleccionar todo
ui-tool-cmdlib-broadcast-none = Deseleccionar todo
ui-tool-cmdlib-broadcast-sent =
    { $count ->
        [one] Enviado a { $count } terminal.
       *[other] Enviado a { $count } terminales.
    }
ui-tool-cmdlib-broadcast-partial = Enviado a { $delivered } de { $total } terminales. No alcanzados: { $names }
## Network tools batch 2: review follow-ups
ui-tool-ping-error-host-invalid = Nombre de host o dirección IP no válidos. Solo se permiten letras, dígitos, puntos y guiones.
ui-tool-ping-latency = { $ms } ms
ui-tool-ping-detail-unreachable = Host de destino inaccesible
ui-tool-ping-detail-unresolved = Host no encontrado
ui-tool-ping-detail-no-program = No se encontró el programa ping del sistema.
ui-tool-ping-detail-failed = Error de ping: { $reason }
ui-tool-ping-copy-header = --- Estadísticas de ping para { $host } ---
ui-tool-ping-copy-counts = Enviados = { $sent }, Recibidos = { $received }, Perdidos = { $lost } ({ $loss }% de pérdida)
ui-tool-ping-copy-times = Mín = { $min } ms, Máx = { $max } ms, Media = { $avg } ms, Jitter = { $jitter } ms
ui-tool-ping-copy-line = [{ $time }] { $host }: { $status }, TTL={ $ttl }
ui-tool-ping-loss-value = { $loss } %
ui-tool-ping-shown-last = Se muestran las últimas { $shown } de { $total } sondas. Las exportaciones las contienen todas.
ui-tool-ping-seq = #{ $seq }
ui-tool-ping-ttl = TTL: { $ttl }
ui-tool-portscan-error-host-invalid = Nombre de host o dirección IP no válidos. Solo se permiten letras, dígitos, puntos y guiones.
ui-tool-portscan-error-timeout-invalid = El tiempo de espera debe estar entre 100 ms y 10000 ms.
ui-tool-portscan-error-unresolved = No se pudo resolver el nombre de host.
ui-tool-portscan-error-unresolved-reason = No se pudo resolver el nombre de host: { $reason }
ui-tool-portscan-large-warning = Está a punto de escanear { $count } puertos. Esto puede tardar mucho tiempo. ¿Continuar?
ui-tool-portscan-confirm = Escanear de todos modos
ui-tool-portscan-progress = { $done } de { $total } puertos escaneados
ui-tool-portscan-shown-open = Se muestran los { $shown } puertos abiertos de { $total } escaneados. La exportación CSV contiene todos los puertos.
ui-tool-portscan-latency = { $ms } ms
ui-tool-portscan-no-latency = -
ui-tool-portscan-port = Puerto { $port }
ui-tool-dns-server-preset = { $name } ({ $address })
ui-tool-dns-server-system = Resolvedor predeterminado del sistema
ui-tool-dns-error-timeout = La consulta expiró tras 5 segundos. Compruebe que el servidor DNS es accesible.
ui-tool-dns-error-no-program = No se encontró el programa nslookup del sistema.
ui-tool-dns-error-failed = Error de búsqueda: { $reason }. Verifique el nombre de dominio y pruebe otro tipo de registro.
ui-tool-dns-error-host-invalid = Nombre de host o dirección IP no válidos. Solo se permiten letras, dígitos, puntos y guiones.
ui-tool-dns-stop = Detener
ui-tool-dnsbatch-no-address = No se encontró ninguna dirección
ui-tool-dnsbatch-timed-out = Tiempo agotado
ui-tool-dnsbatch-error-too-many = { $count } nombres de host introducidos: como máximo se pueden resolver { $max } a la vez.
ui-tool-dnsbatch-stop = Detener
ui-tool-dnsbatch-progress = { $done } de { $total } nombres de host resueltos
ui-tool-dnsbatch-time = { $ms } ms
ui-tool-headers-report-title = === Informe de seguridad de cabeceras HTTP: { $target } ===
ui-tool-headers-report-grade = Calificación: { $grade }
ui-tool-headers-cookie-missing = Atributos ausentes: { $flags }
ui-tool-headers-certificate-trusted = Certificado TLS: de confianza para este equipo.
ui-tool-headers-certificate-untrusted = Certificado TLS no fiable: { $reason } Las cabeceras siguientes se leyeron de todos modos.
ui-tool-headers-error-timeout = La solicitud expiró tras 15 segundos.
ui-tool-headers-error-unresolved = No se pudo resolver el nombre de host { $host }.
ui-tool-headers-error-connection = Error de conexión: { $reason }
ui-tool-headers-error-tls = Error en la negociación TLS: { $reason }
ui-tool-headers-error-certificate = El servidor presentó otro certificado durante el análisis: { $reason }
ui-tool-headers-error-empty = El servidor cerró la conexión sin responder.
ui-tool-headers-error-oversized = Las cabeceras de la respuesta superan { $kib } KiB: no se analizaron.
ui-tool-headers-error-incomplete = El servidor cerró la conexión antes del final de las cabeceras de la respuesta: no se analizaron.
ui-tool-headers-http-status = Estado HTTP: { $code }
ui-tool-headers-stop = Detener
ui-tool-systable-error-not-available = Esta información no se puede leer en este sistema.
ui-tool-systable-error-not-started = No se pudo iniciar el comando: { $error }
ui-tool-systable-error-timeout = El comando no terminó a tiempo y se detuvo.
ui-tool-systable-error-failed = El comando falló (código de salida { $code }).
ui-tool-systable-error-failed-detail = El comando falló: { $error }
ui-tool-systable-error-unreadable = No se pudo leer la salida del comando: { $error }
ui-tool-systable-exit-code-none = ninguno
ui-tool-openports-process-idle = Proceso inactivo del sistema
ui-tool-openports-process-pid = [{ $pid }]
ui-tool-netif-kind-ethernet = Ethernet
ui-tool-netif-kind-wireless = Wi-Fi
ui-tool-netif-kind-loopback = Bucle invertido
ui-tool-netif-kind-tunnel = Túnel
ui-tool-netif-kind-ppp = PPP
ui-tool-netif-kind-mobile = Banda ancha móvil
ui-tool-netif-kind-unknown = Desconocido
ui-tool-netif-kind-other = Otro ({ $code })
ui-tool-netif-status-up = Activa
ui-tool-netif-status-down = Inactiva
ui-tool-netif-status-testing = En prueba
ui-tool-netif-status-unknown = Desconocido
ui-tool-netif-status-dormant = En espera
ui-tool-netif-status-not-present = Ausente
ui-tool-netif-status-lower-layer-down = Capa inferior inactiva
ui-tool-netif-speed-kbps = { $value } kbit/s
ui-tool-netif-speed-mbps = { $value } Mbit/s
ui-tool-netif-speed-gbps = { $value } Gbit/s
ui-tool-netif-speed-unknown = Desconocida
ui-tool-netif-dhcp-yes = DHCP
ui-tool-netif-dhcp-no = Estática
ui-tool-netif-dhcp-unknown = Desconocido
ui-tool-routes-on-link = En vínculo
## A tab's menu: its last entries, as the C# SessionCloseTab and SessionCloseAllTabs.
ui-tab-menu-close-tab = Cerrar pestaña
ui-tab-menu-close-all = Cerrar todas las pestañas
## Why "Copy username" is greyed, said on hover as the C# TreeCtxCopyUsernameDisabledReason.
ui-tree-copy-username-disabled = Esta sesión no tiene un nombre de usuario guardado.
## A folder's count while searching or filtering: those found, then how many it holds.
ui-tree-folder-count-filtered = { $shown }/{ $total }
## The keys said at the right of a menu's entries, as the C# InputGestureText.
ui-menu-keys-rename = F2
ui-menu-keys-move-up = Alt+Flecha arriba
ui-menu-keys-move-down = Alt+Flecha abajo
ui-menu-keys-edit = Ctrl+E
ui-menu-keys-delete = Supr
ui-menu-keys-fullscreen = F11
ui-menu-keys-close-tab = Ctrl+F4
ui-menu-keys-toggle-orientation = Ctrl+Shift+O
## The tab keys of the keyboard shortcuts list.
ui-shortcuts-go-to-tab = Ir a la pestaña 1 a 8
ui-shortcuts-last-tab = Ir a la última pestaña
ui-shortcuts-move-tab = Mover la pestaña un lugar a la izquierda o a la derecha
ui-shortcuts-tab-menu = Menú de la pestaña mostrada
## A tab's menu: the tabs of the last close opened again, as the C# SessionReopenClosedTab
## and SessionReopenClosedTabs; the second when that close took several.
ui-tab-menu-reopen-closed = Reabrir la pestaña cerrada
ui-tab-menu-reopen-closed-many = Reabrir las { $count } pestañas cerradas
ui-menu-keys-reopen-closed = Ctrl+Shift+R
## The keyboard shortcuts list: Ctrl+Shift+R.
ui-shortcuts-reopen-closed-tab = Reabrir las pestañas del último cierre
## The external tools: the Settings card, the session and tab menus, Quick Connect and the
## status bar, as the C# "External Tools".
ui-external-tools-title = Herramientas externas
ui-external-tools-description = Programas iniciados para una sesión desde su menú, el menú de su pestaña y la conexión rápida. Las variables de abajo se sustituyen por los valores de la sesión, cada una dentro de su propio argumento.
ui-settings-tool-packs = Paquetes de herramientas
ui-settings-tool-pack-core = Núcleo
ui-settings-tool-pack-essentials = Esenciales
ui-settings-tool-pack-essentials-hint = Conversores, generadores y verificadores que funcionan sin conexión en este equipo: codificadores, hashes, calculadoras, generadores de contraseñas y claves, auditorías de contraseñas y claves SSH, búsqueda de CVE.
ui-settings-tool-pack-network-diagnostics = Diagnóstico de red
ui-settings-tool-pack-network-diagnostics-hint = Ping, DNS, WHOIS, traceroute, cabeceras HTTP, certificados, tabla ARP, comprobación de seguridad DNS y diagnósticos similares.
ui-settings-tool-pack-administration = Administración
ui-settings-tool-pack-administration-hint = Visor de registros, archivo hosts, tareas cron y programadas, servicios de Windows, editor de diagramas.
ui-settings-tool-pack-audit = Auditoría y reconocimiento
ui-settings-tool-pack-audit-hint = Escáner de puertos, lector de banners, explorador SNMP, probador de cortafuegos, mapa de red, auditoría TLS, auditoría de servidor SSH, enumerador SMB, lista de credenciales predeterminadas, auditoría SecNumCloud.
ui-settings-tool-pack-audit-warning = Estas herramientas sondean o enumeran destinos. Úsalas solo donde estés autorizado.
ui-settings-tool-pack-count =
    { $count ->
        [one] { $count } herramienta
       *[other] { $count } herramientas
    }
ui-settings-tool-pack-policy = Definido por la política de tu organización: este paquete no se puede activar aquí. Consulta a quien administra este equipo.
ui-external-tools-empty = Todavía no hay herramientas externas.
ui-external-tools-row = { $name } - { $program }
ui-external-tools-add = Añadir
ui-external-tools-move-up = Subir
ui-external-tools-move-down = Bajar
ui-external-tools-remove = Quitar
ui-external-tools-name = Nombre
ui-external-tools-program = Ejecutable
ui-external-tools-arguments = Argumentos
ui-external-tools-working-directory = Directorio de trabajo
ui-external-tools-run-as-administrator = Ejecutar como administrador
ui-external-tools-run-hidden = Ejecutar oculto
ui-external-tools-var-host = Dirección del host remoto
ui-external-tools-var-port = Número de puerto remoto
ui-external-tools-var-user = Usuario
ui-external-tools-var-server-name = Nombre para mostrar de la sesión
ui-external-tools-var-protocol = Protocolo de conexión (RDP, SSH, etc.)
ui-external-tools-var-key-file = Ruta del archivo de clave SSH
ui-external-tools-var-project = Nombre del proyecto (siempre vacío en esta versión)
ui-external-tools-var-gateway = Nombre de la pasarela SSH
ui-external-tools-test = Probar
ui-external-tools-new-name = Nueva herramienta
ui-external-tools-incomplete = Cada herramienta externa debe tener un nombre y una ruta de ejecutable.
ui-external-tools-duplicate = Nombre de herramienta externa duplicado: "{ $name }". Cada herramienta debe tener un nombre único.
ui-external-tools-not-found = Herramienta externa "{ $name }": no se encontró el ejecutable en "{ $program }". Comprueba la ruta o instala el programa.
ui-external-tools-shell-blocked = Iniciar intérpretes de shell u hosts de scripts como herramientas externas está bloqueado por motivos de seguridad.
ui-external-tools-program-missing = No se encontró el ejecutable "{ $program }".
ui-external-tools-program-invalid = El ejecutable "{ $program }" debe ser una ruta completa o un nombre de programa sin ruta.
ui-external-tools-option-like = El valor de { $placeholder } se leería como una opción del programa: no se ha iniciado.
ui-external-tools-folder-missing = El directorio de trabajo "{ $folder }" no existe.
ui-external-tools-elevation-unsupported = Ejecutar como administrador solo está disponible en Windows.
ui-external-tools-menu = Herramientas externas
ui-palette-external-tools = Herramientas externas
ui-status-external-tool-started = Herramienta externa iniciada: { $name }
ui-status-external-tool-failed = No se pudo iniciar la herramienta externa "{ $name }": { $reason }
ui-external-tools-arguments-invalid = Los argumentos o el directorio de trabajo contienen un carácter NUL.
ui-settings-value-tool = { $name } ({ $program })
ui-settings-value-tool-admin = { $name } ({ $program }, como administrador)
## La migración de los ajustes de Heimdall C#: sus preferencias.
ui-dialog-import-settings-unreadable = No se pudieron leer los ajustes de Heimdall C#: los perfiles se importaron sin los valores predeterminados de sus carpetas, y sus servidores SSH de confianza y conexiones programadas no se transfirieron. { $detail }
ui-dialog-import-preferences = { $count ->
    [one] Se puede transferir { $count } preferencia de Heimdall C#: revísela antes de aplicarla.
   *[other] Se pueden transferir { $count } preferencias de Heimdall C#: revíselas antes de aplicarlas.
}
ui-dialog-import-preferences-kept = Conservadas por haberse cambiado aquí: { $names }
ui-dialog-import-preferences-secret = Secretos, nunca transferidos: { $names }
ui-dialog-import-preferences-invalid = Valores no leídos: { $names }
ui-dialog-import-preferences-relative = Rutas de la instalación de C#, no transferidas: { $names }
ui-dialog-import-preferences-failed = No se pudieron leer las preferencias de Heimdall C#: { $detail }
ui-dialog-import-preferences-review = Revisar preferencias
## La migración de los certificados de confianza de Heimdall C#.
ui-trusted-certificates-key-unrecorded = Clave no registrada (transferida de Heimdall C#)
ui-dialog-import-certificates = Certificados de confianza transferidos: { $rdp } RDP, { $ftps } FTPS. Omitidos: { $skipped }. No válidos: { $invalid }.
ui-dialog-import-certificates-failed = No se pudieron transferir los certificados de confianza: { $detail }
ui-certificate-replaced = Otro certificado distinto del aprobado: este servidor se aprobó, en Heimdall C#, para otro certificado. Un certificado de Escritorio remoto autofirmado se renueva cada pocos meses, y varias máquinas pueden responder en esta dirección; apruébelo solo si lo espera.
ui-certificate-replaced-previous = Certificado aprobado antes: { $thumbprint }

## El analizador de red, Ctrl+Mayús+N.
ui-shortcuts-network-scan = Analizar la red para añadir equipos
ui-network-scan-title = Analizador de red
ui-network-scan-prompt = Subred que analizar (CIDR, por ejemplo 192.168.1.0/24) o una dirección IPv4. Los equipos que responden al ping se sondean en los puertos SSH, Telnet, HTTP, HTTPS, RDP, VNC y WinRM.
ui-network-scan-start = Analizar
ui-network-scan-stop = Detener
ui-network-scan-error-empty = Escriba una subred como 192.168.1.0/24.
ui-network-scan-error-invalid = No es una dirección ni una subred IPv4. Use una forma como 192.168.1.0/24.
ui-network-scan-error-range = La subred es demasiado amplia: use un prefijo de /{ $prefix } o más largo.
ui-network-scan-progress = Analizando { $cidr }: { $done } de { $total } direcciones.
ui-network-scan-none = Ningún equipo respondió en { $cidr }.
ui-network-scan-complete = { $count ->
    [one] { $count } equipo encontrado.
   *[other] { $count } equipos encontrados.
}
ui-network-scan-column-address = Dirección
ui-network-scan-column-name = Nombre
ui-network-scan-column-ports = Puertos abiertos
ui-network-scan-column-session = Sesión
ui-network-scan-column-status = Estado
ui-network-scan-status-saved = Ya guardado
ui-network-scan-status-no-port = Sin puerto de acceso remoto
ui-network-scan-add = { $count ->
    [one] Añadir { $count } sesión
   *[other] Añadir { $count } sesiones
}
ui-network-scan-kind-rdp = RDP
ui-network-scan-kind-ssh = SSH
ui-network-scan-kind-vnc = VNC
ui-network-scan-kind-winrm = WinRM
ui-network-scan-kind-telnet = Telnet
ui-network-scan-kind-web = Web
# Tab strip: the list of every open tab and the arrangement by folder, as the C# one.
ui-tab-menu-group-by-folder = Agrupar pestañas por carpeta
ui-tab-menu-collapse-folder = Contraer las pestañas de la carpeta
ui-tab-menu-expand-folder = Expandir las pestañas de la carpeta
ui-tab-menu-collapse-other-folders = Contraer las otras carpetas
ui-tab-menu-close-folder = Cerrar las pestañas de la carpeta
ui-tab-menu-group-naming = Nombre mostrado para una carpeta
ui-tab-group-naming-folder-name = Nombre de la carpeta
ui-tab-group-naming-parents-when-ambiguous = Carpetas superiores si coinciden
ui-tab-group-naming-full-path = Ruta completa
ui-tab-folder-named = { $name } ({ $path })
ui-tab-folder-chip-open = Pestañas de la carpeta { $folder }, expandidas
ui-tab-folder-chip-folded = Pestañas de la carpeta { $folder }, contraídas
ui-tab-folder-chip-lone = Pestañas de la carpeta { $folder }, expandidas; son las únicas pestañas abiertas, no se pueden contraer
ui-tab-menu-groups-own-row = Mostrar las carpetas en su propia fila
ui-tab-group-tools = Herramientas
ui-tab-menu-collapse-tools = Contraer las pestañas de herramientas
ui-tab-menu-expand-tools = Expandir las pestañas de herramientas
ui-tab-menu-close-tools = Cerrar las pestañas de herramientas
ui-tab-tools-chip-open = Pestañas de herramientas, expandidas
ui-tab-tools-chip-folded = Pestañas de herramientas, contraídas
ui-tab-tools-chip-lone = Pestañas de herramientas, expandidas; son las únicas pestañas abiertas, no se pueden contraer
ui-tab-group-header-shown = { $count ->
    [one] Carpeta { $folder }, { $count } pestaña, visible
   *[other] Carpeta { $folder }, { $count } pestañas, visibles
}
ui-tab-group-header-hidden = { $count ->
    [one] Carpeta { $folder }, { $count } pestaña, oculta; seleccionar para mostrarla
   *[other] Carpeta { $folder }, { $count } pestañas, ocultas; seleccionar para mostrarlas
}
ui-tab-group-header-hidden-failed = { $count ->
    [one] Carpeta { $folder }, { $count } pestaña, oculta; ha fallado, seleccionar para mostrarla
   *[other] Carpeta { $folder }, { $count } pestañas, ocultas; al menos una pestaña ha fallado, seleccionar para mostrarlas
}
ui-tab-group-header-hidden-disconnected = { $count ->
    [one] Carpeta { $folder }, { $count } pestaña, oculta; está desconectada, seleccionar para mostrarla
   *[other] Carpeta { $folder }, { $count } pestañas, ocultas; al menos una pestaña está desconectada, seleccionar para mostrarlas
}
ui-tab-tools-header-shown = { $count ->
    [one] Pestañas de herramientas, { $count } pestaña, visible
   *[other] Pestañas de herramientas, { $count } pestañas, visibles
}
ui-tab-tools-header-hidden = { $count ->
    [one] Pestañas de herramientas, { $count } pestaña, oculta; seleccionar para mostrarla
   *[other] Pestañas de herramientas, { $count } pestañas, ocultas; seleccionar para mostrarlas
}
ui-tab-tools-header-hidden-failed = { $count ->
    [one] Pestañas de herramientas, { $count } pestaña, oculta; ha fallado, seleccionar para mostrarla
   *[other] Pestañas de herramientas, { $count } pestañas, ocultas; al menos una pestaña ha fallado, seleccionar para mostrarlas
}
ui-tab-tools-header-hidden-disconnected = { $count ->
    [one] Pestañas de herramientas, { $count } pestaña, oculta; está desconectada, seleccionar para mostrarla
   *[other] Pestañas de herramientas, { $count } pestañas, ocultas; al menos una pestaña está desconectada, seleccionar para mostrarlas
}
ui-tab-list-tooltip = Todas las pestañas abiertas
ui-tab-list-entry = { $name } - { $state }

ui-settings-ssh-auto-reconnect-first-delay = Espera antes del primer intento
ui-settings-ssh-auto-reconnect-second-delay = Espera antes del segundo intento
ui-settings-ssh-auto-reconnect-subsequent-delay = Espera antes de cada intento posterior
ui-settings-ssh-auto-reconnect-delay-refused = La espera debe estar entre { $min } y { $max } segundos.
ui-settings-tunnel-reconnect-attempts = Intentos máx. de reconexión de túnel
ui-settings-tunnel-reconnect-attempts-refused = Los intentos máx. de reconexión de túnel deben estar entre { $min } y { $max }.
ui-settings-health-interval = Intervalo del monitor de salud del servidor
ui-settings-health-interval-hint = Con qué frecuencia un panel de salud abierto pide sus datos al servidor.
ui-settings-health-interval-refused = El intervalo del monitor de salud del servidor debe estar entre { $min } y { $max } segundos.
ui-settings-rdp-confirm-disconnect = Confirmar antes de desconectar una sesión RDP
ui-settings-rdp-confirm-disconnect-hint = Pide confirmación al pulsar el botón Desconectar de una sesión RDP.
ui-settings-rdp-redirection-indicators = Mostrar siempre todos los indicadores de redirección
ui-settings-rdp-redirection-indicators-hint = Muestra también las redirecciones no compartidas en la barra de una sesión RDP, en lugar de agruparlas tras la insignia "+N".
# "Route via" de las herramientas de red: sus conexiones TCP hechas desde una pasarela SSH.
ui-tool-route-label = Pasar por
ui-tool-route-unknown = Pasarela no disponible
ui-tool-route-cannot-use = Las herramientas no pueden usar esta pasarela. Elija otra, o Directo.
ui-tool-route-direct = Directo (desde este equipo)
ui-tool-route-hint = Las conexiones se hacen desde la pasarela, que resuelve el nombre del host. No se ejecuta nada en la pasarela.
ui-tool-route-refused = Esta herramienta necesita ICMP, ARP, sockets sin procesar o UDP, que una pasarela SSH no puede transportar, por lo que no se ejecuta a través de una pasarela. Elija Directo para ejecutarla desde este equipo.
ui-tool-route-unavailable = La pasarela elegida ya no está disponible. Elíjala de nuevo, o elija Directo.
ui-tool-route-error-untrusted = La clave de host de la pasarela { $host }:{ $port } aún no es de confianza. Conéctese a ella una vez desde una sesión para confiar en su clave y vuelva a intentarlo.
ui-tool-route-error-gateway = Pasarela: { $detail }
# Cartografía de red: lo que las sondas de solo lectura averiguan de un host (columnas de la exportación CSV, luego la línea mostrada bajo el host).
ui-tool-netmap-col-os = Sistema operativo
ui-tool-netmap-col-os-confidence = Confianza del sistema
ui-tool-netmap-col-netbios-name = Nombre NetBIOS
ui-tool-netmap-col-netbios-domain = Dominio NetBIOS
ui-tool-netmap-col-snmp-descr = Descripción SNMP
ui-tool-netmap-col-snmp-name = Nombre SNMP
ui-tool-netmap-col-snmp-location = Ubicación SNMP
ui-tool-netmap-col-ntlm-dns-name = Nombre DNS de Windows
ui-tool-netmap-col-os-build = Compilación de Windows
ui-tool-netmap-col-smb-dialect = Dialecto SMB
ui-tool-netmap-col-smb-signing = Firma SMB requerida
ui-tool-netmap-col-ssh-banner = Banner SSH
ui-tool-netmap-col-ssh-hassh = HASSH SSH
ui-tool-netmap-col-tls-subject = Sujeto del certificado TLS
ui-tool-netmap-fp-os = Sistema: { $os } ({ $confidence }%)
ui-tool-netmap-fp-netbios = NetBIOS: { $name }
ui-tool-netmap-fp-netbios-domain = NetBIOS: { $domain }\{ $name }
ui-tool-netmap-fp-workgroup = Dominio NetBIOS: { $domain }
ui-tool-netmap-fp-snmp = SNMP: { $descr }
ui-tool-netmap-fp-snmp-name = Nombre SNMP: { $name }
ui-tool-netmap-fp-windows = Nombre de Windows: { $name }
ui-tool-netmap-fp-build = Compilación de Windows: { $build }
ui-tool-netmap-fp-smb =
    SMB { $dialect }, { $required ->
        [yes] firma requerida
       *[no] firma no requerida
    }
ui-tool-netmap-fp-ssh = SSH: { $banner }
ui-tool-netmap-fp-hassh = HASSH: { $hash }
ui-tool-netmap-fp-tls = TLS: { $subject }
ui-settings-rdp-default-width = Ancho de la resolución predeterminada
ui-settings-rdp-default-height = Alto de la resolución predeterminada
ui-settings-rdp-default-resolution-refused = La resolución predeterminada debe estar entre { $min } y { $max } píxeles.
ui-settings-pixels-unit = px
ui-tool-route-udp-skipped = La consulta de nombre NetBIOS usa UDP, que una pasarela SSH no puede transportar, así que no se envió. Elija Directo para enviarla desde este equipo.

ui-shared-title = Sesiones compartidas
ui-shared-source-header = { $name } ({ $count })
ui-shared-badge = compartida
ui-shared-row-tooltip = Solo lectura: esta sesión procede del archivo compartido de { $source }. { $address }
ui-shared-disabled = Desactivada.
ui-shared-problem-invalid-id = El identificador de la fuente no es válido.
ui-shared-problem-duplicate-id = Otra fuente tiene el mismo identificador.
ui-shared-problem-no-path = La fuente no tiene ruta de archivo.
ui-shared-problem-missing = No se encontró el archivo { $path }.
ui-shared-problem-too-large = El archivo { $path } supera { $limit } MB y no se leyó.
ui-shared-problem-unreadable = No se pudo leer el archivo { $path }. { $reason }
ui-shared-problem-unparsable = No se pudo interpretar el archivo { $path }. { $reason }
ui-shared-problem-empty = El archivo { $path } no contiene ninguna sesión SSH, SFTP, RDP, Telnet o VNC utilizable.
ui-shared-kept-previous = No se pudo aplicar el último cambio, se conservan las sesiones anteriores. { $reason }
ui-shared-refused =
    { $count ->
        [one] { $count } sesión del archivo se descartó: otro protocolo o un host no válido.
       *[other] { $count } sesiones del archivo se descartaron: otro protocolo o un host no válido.
    }
ui-shared-passwords =
    { $count ->
        [one] { $count } contraseña guardada en el archivo no se lee nunca.
       *[other] { $count } contraseñas guardadas en el archivo no se leen nunca.
    }
ui-shared-skipped =
    { $count ->
        [one] { $count } entrada del archivo no se pudo leer y se omitió.
       *[other] { $count } entradas del archivo no se pudieron leer y se omitieron.
    }
ui-shared-truncated = El archivo contiene más de lo que admite una fuente compartida, el resto no se leyó.
ui-mobaxterm-variables-title = Variables de importación de MobaXterm
ui-mobaxterm-variables-description = Al importar un archivo de sesiones de MobaXterm, [NOMBRE] en un campo de usuario se sustituye por el valor de NOMBRE: [DAS] pasa a ser el valor de DAS.
ui-mobaxterm-variables-name = Nombre
ui-mobaxterm-variables-value = Valor
ui-mobaxterm-variables-resolved = Se resuelve en
ui-mobaxterm-variables-unresolved = Sin resolver
ui-mobaxterm-variables-add = Añadir
ui-mobaxterm-variables-remove = Quitar
ui-mobaxterm-variables-name-required = Introduce un nombre.
ui-mobaxterm-variables-name-invalid = Usa letras, dígitos y guiones bajos, empezando por una letra o un guion bajo.
ui-mobaxterm-variables-name-duplicate = Otra variable tiene este nombre.
ui-mobaxterm-variables-value-required = Introduce un valor.
ui-mobaxterm-variables-missing = Usadas por los orígenes compartidos pero no definidas: { $list }
ui-mobaxterm-variables-missing-item = { $name } ({ $sources })
ui-mobaxterm-variables-missing-separator = { ", " }
ui-mobaxterm-variables-add-missing = Añadir { $name }
ui-shared-sources-title = Fuentes de sesiones compartidas
ui-shared-sources-description = Archivos de sesiones de MobaXterm mantenidos por un equipo, leídos y nunca escritos. Sus sesiones SSH, SFTP, RDP, Telnet y VNC aparecen en el árbol, de solo lectura. La ruta es absoluta o empieza por una variable como %USERPROFILE%.
ui-shared-sources-name = Nombre
ui-shared-sources-path = Ruta del archivo
ui-shared-sources-enabled = Leer esta fuente
ui-shared-sources-report = Informe de importación
ui-shared-sources-remove = Quitar
ui-shared-sources-add = Añadir una fuente
ui-shared-sources-browse-title = Seleccionar un archivo de sesiones compartidas
ui-shared-sources-browse-filter = Archivos de sesiones de MobaXterm
ui-shared-sources-status =
    { $count ->
        [one] { $count } sesión cargada.
       *[other] { $count } sesiones cargadas.
    }
ui-shared-sources-name-required = Escriba un nombre.
ui-shared-sources-name-duplicate = Otra fuente tiene este nombre.
ui-shared-sources-path-required = Escriba la ruta del archivo.
ui-shared-sources-path-invalid = La ruta debe ser absoluta, o empezar por una variable como %USERPROFILE%.
ui-shared-sources-id-invalid = El identificador de la fuente no es válido.
ui-shared-sources-id-duplicate = Otra fuente tiene el mismo identificador.
ui-shared-offline = No se puede acceder al archivo: estas sesiones vienen de la copia guardada el { $date }. { $reason }
ui-shared-report-title = Informe de importación: { $name }
ui-shared-report-taken =
    { $count ->
        [one] { $count } sesión tomada del archivo.
       *[other] { $count } sesiones tomadas del archivo.
    }
ui-shared-report-empty = Nada que señalar: todas las sesiones del archivo se tomaron tal cual.
ui-shared-report-close = Cerrar
ui-shared-report-reason-other-protocol = El tipo de sesión { $kind } no es compatible, solo se toman SSH, SFTP, RDP, Telnet y VNC.
ui-shared-report-reason-ftp = Las sesiones FTP todavía no se toman: FTP envía su contraseña en claro.
ui-shared-report-reason-wsl = Distribución WSL: un sistema Linux del equipo que ejecuta MobaXterm, nada a lo que conectarse.
ui-shared-report-reason-invalid-host = El host { $host } no es un nombre de host ni una dirección.
ui-shared-report-reason-invalid-gateway = La pasarela SSH { $host } no es un nombre de host ni una dirección, así que la sesión no se tomó: alcanzaría su host sin pasar por la pasarela.
ui-shared-report-reason-duplicate-session = Otra sesión del archivo tiene la misma carpeta y el mismo nombre.
ui-shared-report-reason-over-limit = La fuente ya contiene tantas sesiones como puede contener.
ui-shared-report-detail-unresolved =
    { $count ->
        [one] [{ $name }] no tiene valor en las variables de importación de MobaXterm: { $count } sesión cargada con el token tal cual.
       *[other] [{ $name }] no tiene valor en las variables de importación de MobaXterm: { $count } sesiones cargadas con el token tal cual.
    }
ui-shared-report-detail-mismatch = El nombre no es el host { $host } ni su primera etiqueta.
ui-shared-report-detail-copy-error = Se llama { $name } pero se conecta a { $host }, que es la sesión { $other } de esta carpeta: probable error de copia.
ui-shared-report-detail-duplicate-host = Se conecta a { $host }, el mismo host que la sesión { $others }.
ui-shared-report-detail-gateway-outlier = Se conecta por { $route }, mientras que la mayoría de las sesiones de su carpeta se conectan por { $usual }.
ui-shared-report-route-direct = sin pasarela (conexión directa)
ui-shared-report-reason-jump-host = La sesión pasa por el host de salto SSH { $host }; Heimdall no enruta este protocolo a través de un host de salto, y una conexión directa lo eludiría.
ui-shared-report-reason-proxy = La sesión pasa por el proxy { $host }; Heimdall no usa un proxy para este protocolo, y una conexión directa lo eludiría.
ui-shared-report-reason-proxy-no-host = La sesión pasa por un proxy; Heimdall no usa un proxy para este protocolo, y una conexión directa lo eludiría.
ui-shared-report-reason-rd-gateway = La sesión pasa por la puerta de enlace RD { $host } e inicia sesión en ella de un modo que Heimdall no reproduce (una tarjeta inteligente, o un ajuste que no reconoce); una conexión directa eludiría la puerta de enlace.
ui-shared-report-reason-invalid-rd-gateway = La puerta de enlace RD { $host } no es un nombre de host ni una dirección, así que la sesión no se tomó: alcanzaría su host sin pasar por la puerta de enlace.
ui-shared-report-check-skipped = Sesiones omitidas
ui-shared-report-check-unresolved = Variables sin resolver
ui-shared-report-check-copy-error = Probables errores de copia
ui-shared-report-check-mismatch = Nombre y host distintos
ui-shared-report-check-gateway-outlier = Pasarelas atípicas
ui-shared-report-check-duplicate-host = Hosts duplicados
ui-shared-report-top-folder = (raíz)
ui-shared-report-total = { $warnings }, { $info }
ui-shared-report-warning-count =
    { $count ->
        [one] { $count } advertencia
       *[other] { $count } advertencias
    }
ui-shared-report-info-count =
    { $count ->
        [one] { $count } informativo
       *[other] { $count } informativos
    }
ui-shared-report-group-header = { $check } ({ $severity }): { $count }
ui-shared-report-summary-line = { $check }: { $count }
ui-shared-report-plain-entry = { $folder } / { $session }: { $explanation }
ui-shared-report-plain-session = { "  " }- { $folder } / { $session }
ui-shared-report-severity-warning = Advertencia
ui-shared-report-severity-info = Info
ui-shared-report-several-folders = (varias carpetas)
ui-shared-report-session-count =
    { $count ->
        [one] { $count } sesión
       *[other] { $count } sesiones
    }
ui-shared-report-column-severity = Gravedad
ui-shared-report-column-check = Comprobación
ui-shared-report-column-folder = Carpeta
ui-shared-report-column-session = Sesión
ui-shared-report-column-detail = Detalle
ui-shared-report-column-explanation = Explicación
ui-shared-report-copy = Copiar
ui-shared-report-export-csv = Exportar CSV...
ui-shared-report-copied = Informe copiado al portapapeles.
ui-shared-report-exported = Informe exportado a { $path }.
ui-shared-report-export-failed = No se pudo exportar el informe: { $detail }
ui-shared-report-export-title = Exportar el informe de importación
ui-shared-report-csv-filter = Archivos CSV

## Compartir carpeta: una carpeta servida en solo lectura por HTTP, durante un tiempo limitado.
ui-share-toggle-tooltip = Compartir una carpeta por HTTP
ui-share-starting = Iniciando...
ui-share-stop-tooltip = Dejar de compartir
ui-share-copy-url-tooltip = Copiar la URL del recurso compartido (contiene el token de acceso)
ui-share-copy-command-tooltip = Copiar el comando curl (el token de acceso va en su encabezado)
ui-share-title = Compartir una carpeta
ui-share-description = La carpeta se sirve en solo lectura, tras un token de acceso aleatorio, hasta que acabe el tiempo o la detengas.
ui-share-warning = HTTP sin cifrar: los archivos y el token de acceso cruzan la red sin cifrado. Úsalo solo en una red de confianza. Comparte solo una carpeta que nadie más pueda modificar.
ui-share-folder-label = Carpeta
ui-share-folder-none = Ninguna carpeta elegida
ui-share-folder-choose-button = Elegir...
ui-share-folder-choose-title = Carpeta que compartir
ui-share-bind-label = Escuchar en
ui-share-bind-loopback = Solo este equipo (127.0.0.1)
ui-share-bind-interface = { $name } ({ $address })
ui-share-bind-listing = Buscando las direcciones de este equipo...
ui-share-port-label = Puerto (0 para uno libre)
ui-share-minutes-label = Se detiene tras (minutos)
ui-share-start-button = Empezar a compartir
ui-share-problem-folder = Elige la carpeta que compartir.
ui-share-problem-port = El puerto debe ser un número de 0 a { $max }.
ui-share-problem-minutes = El tiempo debe ser de { $min } a { $max } minutos.
ui-share-started-title = Carpeta compartida
ui-share-started-body = { $folder } se comparte en solo lectura en { $address } hasta que la detengas o pasen { $minutes } minutos.
ui-share-started-copy-url-button = Copiar URL
ui-share-started-copy-command-button = Copiar comando curl
ui-share-started-stop-button = Dejar de compartir
ui-share-started-keep-button = Cerrar
ui-share-notice-started = Compartiendo en { $address }
ui-share-notice-stopped = Recurso compartido detenido
ui-share-notice-expired = Recurso compartido detenido: se acabó el tiempo
ui-share-notice-url-copied = URL del recurso compartido copiada
ui-share-notice-command-copied = Comando curl copiado
ui-share-notice-failed-folder = No se puede leer la carpeta
ui-share-notice-failed-not-folder = La ruta no es una carpeta
ui-share-notice-failed-every-interface = Se rechaza compartir en todas las interfaces
ui-share-notice-failed-bind = No se puede usar la dirección o el puerto: ¿está ocupado el puerto?
ui-share-notice-failed-random = No se pudo crear ningún token de acceso
ui-share-listing-index-of = Índice de
ui-share-listing-name = Nombre
ui-share-listing-size = Tamaño (bytes)
ui-share-listing-not-served = no se sirve: enlace de Windows o marcador de posición de la nube
ui-share-refused-count = { $count ->
    [one] { $count } enlace rechazado
   *[other] { $count } enlaces rechazados
}
ui-share-refused-tooltip = No se sirve (enlace de Windows o marcador de posición de la nube), último: { $path }
ui-profile-from-folder = Tomado de la carpeta "{ $folder }".

ui-prompt-remember-password = Recordar esta contraseña en este equipo
ui-shared-sources-forget-passwords = Olvidar las contraseñas recordadas
ui-shared-sources-passwords =
    { $count ->
        [one] { $count } contraseña recordada en este equipo.
       *[other] { $count } contraseñas recordadas en este equipo.
    }
ui-shared-sources-forget-failed-title = Algunas contraseñas recordadas no se pudieron olvidar.
ui-shared-sources-forget-failed-body =
    { $count ->
        [one] { $count } contraseña recordada no se pudo eliminar del almacén de credenciales. Sigue en la lista: use Olvidar de nuevo para reintentar.
       *[other] { $count } contraseñas recordadas no se pudieron eliminar del almacén de credenciales. Siguen en la lista: use Olvidar de nuevo para reintentar.
    }
ui-shared-sources-purge-unrecorded-title = Las contraseñas recordadas aún no se han olvidado.
ui-shared-sources-purge-unrecorded-body = La eliminación de las contraseñas recordadas de las sesiones compartidas espera a la bóveda, y no se pudo escribir la nota que la haría sobrevivir a un reinicio. Se hace en cuanto se desbloquea la bóveda durante esta ejecución; de lo contrario, siguen en este equipo.
## Copy output, secrets masked (Ctrl+Shift+M): the review dialog, its menu entry and its status words.
ui-masked-copy-menu = Copiar la salida, secretos enmascarados...
ui-menu-keys-masked-copy = Ctrl+Shift+M
ui-masked-copy-title = Copiar la salida, secretos enmascarados
ui-masked-copy-intro = Revise el texto enmascarado de abajo. No se envía nada ni se escribe nada en el disco: Copiar solo coloca este texto en el portapapeles.
ui-masked-copy-best-effort = El enmascarado se hace en la medida de lo posible. Un secreto de una forma que ninguna regla conoce no se enmascara, y una copia enmascarada aún puede contener alguno. Lea todo el texto antes de compartirlo.
ui-masked-copy-nothing-masked = Ninguna regla encontró un secreto en este texto. Léalo antes de compartirlo.
ui-masked-copy-count-line = { $rule }: { $count ->
    [one] { $count } aparición
   *[other] { $count } apariciones
}
ui-masked-copy-hosts-option = Enmascarar también los nombres de host y las direcciones
ui-masked-copy-truncated = La salida superó el tamaño máximo: solo se muestra la parte más reciente.
ui-masked-copy-working = Enmascarando el texto...
ui-masked-copy-refused = El enmascarado se detuvo: la regla "{ $rule }" tardó demasiado en este texto, así que no se puede copiar nada.
ui-masked-copy-copy = Copiar
ui-masked-copy-copied = Salida copiada con los secretos enmascarados.
ui-masked-copy-no-terminal = Esta pestaña no tiene texto de terminal que copiar.
ui-capture-menu = Guardar la selección en la biblioteca de comandos
ui-menu-keys-capture = Ctrl+Shift+L
ui-status-capture-nothing-selected = Seleccione primero el comando en el terminal y después guárdelo en la biblioteca de comandos.
ui-shortcuts-capture = Guardar el texto seleccionado de la sesión en la biblioteca de comandos, como una acción nueva para revisar
ui-shortcuts-masked-copy = Copiar la salida de la sesión con los secretos enmascarados, para leerla antes de compartirla
ui-masked-copy-rule-private-key-block = Clave privada
ui-masked-copy-rule-authorization-header = Encabezado de autorización
ui-masked-copy-rule-cookie-header = Cookie
ui-masked-copy-rule-url-credentials = Credenciales en una URL
ui-masked-copy-rule-cli-password = Contraseña en línea de comandos
ui-masked-copy-rule-key-value-secret = Secreto clave-valor
ui-masked-copy-rule-aws-access-key = Clave de acceso de AWS
ui-masked-copy-rule-github-token = Token de GitHub
ui-masked-copy-rule-slack-token = Token de Slack
ui-masked-copy-rule-jwt = JSON Web Token
ui-masked-copy-rule-password-prompt = Contraseña escrita en un aviso
ui-masked-copy-rule-ipv4-address = Dirección IPv4
ui-masked-copy-rule-host-name = Nombre de host
ui-masked-copy-failed = El enmascarado falló, así que no se puede copiar nada.
ui-tool-cmdlib-runbooks = Runbooks
ui-tool-cmdlib-runbooks-title = Runbooks
ui-tool-cmdlib-runbooks-new = Nuevo runbook
ui-tool-cmdlib-runbooks-duplicate = Duplicar runbook
ui-tool-cmdlib-runbooks-edit = Editar runbook
ui-tool-cmdlib-runbooks-delete = Eliminar runbook
ui-tool-cmdlib-runbooks-copy-name = { $name } (copia)
ui-tool-cmdlib-runbooks-delete-question = ¿Eliminar el runbook { $name }?
ui-tool-cmdlib-runbooks-unreadable = No se pudo leer el archivo de sus runbooks. Se deja tal cual y no se puede modificar aquí.
ui-tool-cmdlib-runbooks-unsaved = No se pudieron guardar sus runbooks. El cambio no se realizó.
ui-tool-cmdlib-runbooks-skipped =
    { $count ->
        [one] { $count } runbook del archivo no se pudo usar. Se conserva tal cual.
       *[other] { $count } runbooks del archivo no se pudieron usar. Se conservan tal cual.
    }
ui-tool-cmdlib-runbooks-empty = Aún no hay ningún runbook. Un runbook encadena los pasos que de otro modo enviaría uno a uno en cada incidencia.
ui-tool-cmdlib-runbooks-steps =
    { $count ->
        [one] { $count } paso
       *[other] { $count } pasos
    }
ui-tool-cmdlib-runbooks-mode-stop = Detener la ejecución
ui-tool-cmdlib-runbooks-mode-continue = Continuar
ui-tool-cmdlib-runbooks-err-name = Póngale un nombre al runbook.
ui-tool-cmdlib-runbooks-err-name-long = El nombre supera los { $max } caracteres.
ui-tool-cmdlib-runbooks-err-text = Un texto contiene un carácter de control o invisible. Quítelo.
ui-tool-cmdlib-runbooks-err-variable-name = El nombre de variable "{ $name }" no es válido o se usa dos veces. Un nombre empieza por una letra o un guion bajo y contiene letras, dígitos y guiones bajos.
ui-tool-cmdlib-runbooks-err-variables-many = Un runbook contiene como máximo { $max } variables.
ui-tool-cmdlib-runbooks-err-variable-long = El valor por defecto de { $name } supera los { $max } caracteres.
ui-tool-cmdlib-runbooks-err-steps-many = Un runbook contiene como máximo { $max } pasos.
ui-tool-cmdlib-runbooks-err-full = El archivo ya contiene { $max } runbooks. Elimine uno primero.
ui-tool-cmdlib-runbooks-err-step-empty = El paso { $number } no tiene comando.
ui-tool-cmdlib-runbooks-err-step-long = El comando del paso { $number } supera los { $max } caracteres.
ui-tool-cmdlib-runbooks-err-step-hidden = El paso { $number } contiene un carácter de control o invisible. Quítelo.
ui-tool-cmdlib-runbooks-err-step-value-long = En el paso { $number }, el valor de { $name } supera los { $max } caracteres.
ui-tool-cmdlib-runbooks-err-step-values = Paso { $number }: { $reason }
ui-tool-cmdlib-runbooks-err-step-other = El paso { $number } no es válido.
ui-tool-cmdlib-runbooks-editor-new = Nuevo runbook
ui-tool-cmdlib-runbooks-editor-edit = Modificar el runbook
ui-tool-cmdlib-runbooks-field-name = Nombre
ui-tool-cmdlib-runbooks-field-description = Descripción
ui-tool-cmdlib-runbooks-field-mode = Cuando un paso falla
ui-tool-cmdlib-runbooks-variables = Variables
ui-tool-cmdlib-runbooks-variables-hint = Un valor escrito {"{{"}nombre{"}}"} en un paso se pide una vez al iniciar la ejecución, rellenado con el host y el usuario de la sesión.
ui-tool-cmdlib-runbooks-variable-name = Nombre
ui-tool-cmdlib-runbooks-variable-default = Valor por defecto
ui-tool-cmdlib-runbooks-variable-add = Añadir una variable
ui-tool-cmdlib-runbooks-remove = Quitar
ui-tool-cmdlib-runbooks-steps-title = Pasos
ui-tool-cmdlib-runbooks-steps-empty = Aún no hay ningún paso. Añada una acción de la biblioteca o un comando.
ui-tool-cmdlib-runbooks-pick-placeholder = Buscar una acción para añadir como paso
ui-tool-cmdlib-runbooks-pick-none = Ninguna acción coincide.
ui-tool-cmdlib-runbooks-pick-add = Añadir: { $title }
ui-tool-cmdlib-runbooks-literal-add = Añadir un comando escrito tal cual
ui-tool-cmdlib-runbooks-undeclared = Variables usadas pero no declaradas arriba: { $names }. Una ejecución no podrá rellenarlas.
ui-tool-cmdlib-runbooks-move-up = Subir
ui-tool-cmdlib-runbooks-move-down = Bajar
ui-tool-cmdlib-runbooks-step-number = Paso { $number }
ui-tool-cmdlib-runbooks-step-missing = Esta acción ya no está en la biblioteca.
ui-tool-cmdlib-runbooks-step-no-values = Esta acción no pide ningún valor.
ui-tool-cmdlib-runbooks-step-literal = Comando para
ui-tool-cmdlib-runbooks-step-command = Comando
ui-tool-cmdlib-runbooks-step-note = Nota
ui-tool-cmdlib-runbooks-err-description-long = La descripción supera los { $max } caracteres.
ui-tool-cmdlib-runbooks-err-tags-many = Un runbook contiene como máximo { $max } etiquetas.
ui-tool-cmdlib-runbooks-err-tag-long = Una etiqueta supera los { $max } caracteres.
ui-tool-cmdlib-runbooks-err-step-note-long = La nota del paso { $number } supera los { $max } caracteres.
ui-tool-cmdlib-runbooks-secrets-hint = Los valores se guardan en texto plano. Para un secreto como una contraseña, escriba una variable sin valor por defecto: se pide al iniciar la ejecución y nunca se conserva.
ui-tool-cmdlib-runbooks-err-deleted = Este runbook se eliminó desde otra ventana. Guarde de nuevo para conservarlo como un nuevo runbook.
ui-tool-cmdlib-runbooks-run = Ejecutar runbook
ui-tool-cmdlib-runbooks-run-title = Ejecución: { $name }
ui-tool-cmdlib-runbooks-run-mode = Cuando falla un paso: { $mode }
ui-tool-cmdlib-runbooks-run-manual = No se envía nada por sí solo. Envíe un paso, lea la salida en el terminal y luego envíe el siguiente o detenga.
ui-tool-cmdlib-runbooks-run-variables = Valores de esta ejecución
ui-tool-cmdlib-runbooks-run-variables-hint = Cada valor se pide una vez y se vuelve a comprobar en cada paso. Los nombres que corresponden al host o al usuario de la sesión se rellenan solos.
ui-tool-cmdlib-runbooks-run-start = Iniciar
ui-tool-cmdlib-runbooks-run-stop = Detener
ui-tool-cmdlib-runbooks-run-close = Cerrar
ui-tool-cmdlib-runbooks-run-send = Enviar al terminal
ui-tool-cmdlib-runbooks-run-skip = Omitir
ui-tool-cmdlib-runbooks-run-literal = Un comando escrito tal cual: su envío siempre le pide confirmación.
ui-tool-cmdlib-runbooks-run-finished = La ejecución ha terminado.
ui-tool-cmdlib-runbooks-run-no-steps = Este runbook no tiene ningún paso.
ui-tool-cmdlib-runbooks-run-step-line = { $number }. { $title }
ui-tool-cmdlib-runbooks-run-status-pending = Pendiente
ui-tool-cmdlib-runbooks-run-status-sent = Enviado
ui-tool-cmdlib-runbooks-run-status-inserted = Insertado
ui-tool-cmdlib-runbooks-run-status-copied = Copiado
ui-tool-cmdlib-runbooks-run-status-skipped = Omitido
ui-tool-cmdlib-runbooks-run-err-empty = Este paso no tiene comando.
ui-tool-cmdlib-runbooks-run-err-long = El comando de este paso supera los { $max } caracteres.
ui-tool-cmdlib-runbooks-run-err-hidden = El comando de este paso contiene un carácter de control o invisible. No se puede enviar.
ui-tool-cmdlib-runbooks-run-err-action-gone = La acción de este paso ya no está en la biblioteca. Omita el paso o detenga la ejecución.
ui-tool-cmdlib-runbooks-run-err-no-template = La acción de este paso no tiene ningún comando que ejecutar.
ui-tool-cmdlib-runbooks-run-err-unknown = Este paso usa variables que el runbook no declara: { $names }.
ui-tool-cmdlib-runbooks-run-err-values = Este paso no se puede enviar: { $reason }
ui-tool-cmdlib-runbooks-run-target-gone = El terminal para el que se inició esta ejecución ya no está abierto. Elija un terminal arriba para continuar, o detenga la ejecución.
ui-tool-cmdlib-runbooks-run-session-changed = La sesión de la biblioteca cambió durante esta ejecución. Los valores pedidos al inicio conservan el host y el usuario de la primera sesión. Elija un terminal arriba para continuar, o detenga la ejecución.
ui-tool-cmdlib-runbooks-run-pick-terminal = No había ningún terminal abierto al iniciar esta ejecución. Elija un terminal arriba para continuar, o detenga la ejecución.

## El certificado de usuario SSH de un perfil o de una pasarela: su campo, su indicador y lo que se dice de él.
ui-profile-field-certificate = Certificado SSH
ui-profile-certificate-hint = Si está vacío, se usa el archivo <clave>-cert.pub junto a la clave y, después, un certificado que tenga un agente SSH.
ui-profile-certificate-needs-key = Un certificado solo se usa junto con un archivo de clave.
ui-gateway-field-certificate = Ruta del certificado
ui-profile-browse-certificate-title = Seleccionar certificado SSH
ui-profile-browse-certificate-pub = Archivos de certificado
ui-profile-browse-certificate-all = Todos los archivos
ui-ssh-certificate-date = { $date } UTC
ui-ssh-certificate-valid = Certificado de usuario SSH válido hasta el { $date }.
ui-ssh-certificate-no-expiry = Certificado de usuario SSH sin fecha de caducidad.
ui-ssh-certificate-expiring-soon = { $days ->
    [one] El certificado de usuario SSH caduca en { $days } día.
   *[other] El certificado de usuario SSH caduca en { $days } días.
}
ui-ssh-certificate-expired = Certificado de usuario SSH caducado el { $date }: no se ofrece.
ui-ssh-certificate-not-yet-valid = El certificado de usuario SSH no es válido antes del { $date }: no se ofrece.
ui-ssh-certificate-key-mismatch = El certificado de usuario SSH es de otra clave: no se ofrece.
ui-ssh-certificate-host = Este certificado SSH es un certificado de host: los servidores no lo aceptan para iniciar sesión de un usuario.
ui-ssh-certificate-principal = El certificado de usuario SSH no nombra la cuenta { $user }: el servidor puede rechazarlo.
ui-ssh-certificate-gateway = Pasarela { $gateway }: { $text }
ui-ssh-certificate-file-not-absolute = La ruta del certificado debe ser absoluta.
ui-ssh-certificate-file-not-found = No se encontró el archivo del certificado.
ui-ssh-certificate-file-not-regular-file = La ruta del certificado no es un archivo normal.
ui-ssh-certificate-file-unreadable = No se puede leer el archivo del certificado.
ui-ssh-certificate-file-too-large = El archivo del certificado es demasiado grande para ser un certificado.
ui-ssh-certificate-file-not-a-certificate = El archivo no es un certificado de usuario OpenSSH.
ui-ssh-certificate-file-key-mismatch = El certificado es de otra clave distinta del archivo de clave.
ui-error-auth-with-certificates = { $refused } { $certificates }

ui-agent-key-label = Clave de agente
ui-gateway-field-agent-key = Clave del agente SSH
ui-agent-key-any = Cualquier clave (predeterminado)
ui-agent-key-item = { $fingerprint } - { $kind } - { $comment }
ui-agent-key-item-short = { $fingerprint } - { $kind }
ui-agent-key-no-comment = (sin comentario)
ui-agent-key-not-loaded = No cargada actualmente
ui-agent-key-refresh = Actualizar
ui-agent-key-hint = Es la única clave de agente que se ofrece al servidor. Si no está cargada en el agente, se rechaza la conexión.
ui-agent-key-forwarding-warning = El reenvío de agente está activado: el host remoto aún puede usar todas las claves del agente, no solo la elegida.
ui-find-case = Aa
ui-find-regex = .*
ui-find-case-tip = Coincidir mayúsculas y minúsculas (Aa)
ui-find-regex-tip = Usar expresión regular (.*)
ui-find-invalid = Regex no válida
ui-find-too-costly = Patrón demasiado costoso
ui-files-root-badge = root { $count }
ui-files-root-badge-listings = root
ui-files-root-tip = Se usó root (sudo) en este panel. Operaciones: { $count }, fallidas: { $failed }, listados de directorios: { $listings }.
ui-files-root-title = Acciones recientes como root
ui-files-root-listing = Listados de directorios como root: { $count }, el último: { $path }
ui-files-root-open = Apertura para edición: { $path }
ui-files-root-save = Guardado: { $path }
ui-files-root-chmod = Cambio de permisos: { $path }
ui-files-root-delete = Eliminación: { $path }
ui-files-root-line = { $time } { $action } ({ $outcome })
ui-files-root-ok = éxito
ui-files-root-failed = fallo

ui-import-dropped-strict-crypto = política criptográfica SSH moderna estricta
ui-import-dropped-legacy-crypto = política criptográfica SSH compatible heredada
ui-import-dropped-startup-command = comando de inicio
ui-import-dropped-set-env = { $count ->
    [one] { $count } variable de entorno (SetEnv)
   *[other] { $count } variables de entorno (SetEnv)
}

ui-health-uptime = Tiempo activo
ui-health-load = Carga prom.
ui-health-uptime-value = { $days } d { $hours } h { $minutes } min
ui-health-load-value = { $one } { $five } { $fifteen }

ui-tool-portscan-open-browser = Abrir en el navegador ({ $url })
ui-session-crypto-button = Cifrado
ui-session-crypto-tooltip = Diagnóstico de transporte y criptografía SSH (clic para copiar)
ui-session-crypto-summary =
    Servidor: { $server }
    KEX: { $kex }
    Clave de host: { $hostkey }
    Cifrado: { $cipher }
    MAC: { $mac }
    Compresión: { $compression }
    Reenvíos activos: { $forwards }
ui-session-crypto-mac-included = incluida en el cifrado
ui-session-crypto-weak = Advertencia: se negoció un algoritmo SSH heredado o débil.
ui-session-crypto-pq = Intercambio de claves híbrido poscuántico activo.
ui-agent-manage-title = Agentes SSH activos
ui-agent-manage-refresh = Actualizar
ui-agent-manage-empty = No hay claves cargadas actualmente en los agentes SSH accesibles.
ui-agent-manage-remove = Quitar
ui-agent-manage-clear = Vaciar agente
ui-agent-manage-cancel = Cancelar
ui-agent-manage-confirm = ¿Quitar { $fingerprint } de { $agent }? La clave sale del agente.
ui-agent-manage-clear-confirm = ¿Eliminar todas las claves de { $agent }? Salen del agente.
ui-agent-manage-removed = Clave { $fingerprint } eliminada del agente SSH.
ui-agent-manage-cleared = Se eliminaron todas las claves de { $agent }.
ui-agent-manage-error-remove = El agente SSH rechazó eliminar la clave.
ui-agent-manage-error-clear = No se pudo vaciar el agente SSH.
ui-agent-manage-error-list = El agente SSH rechazó listar sus claves.
ui-agent-manage-error-unreachable = No hay ningún agente SSH con permisos de escritura en ejecución.
ui-agent-manage-error-protocol = No se pudo leer la respuesta del agente SSH.
ui-agent-manage-unknown = El agente no respondió a tiempo. Compruebe la lista.
ui-agent-manage-unreadable = Claves que no se pudieron leer: { $count }
ui-agent-manage-certificate = certificado
ui-tree-deploy-key = Desplegar clave pública SSH...
ui-tool-authkeys-browse = Examinar un archivo .pub...
ui-tool-authkeys-agent = Claves del agente SSH
ui-tool-authkeys-agent-choose = Elegir una clave
ui-tool-authkeys-agent-empty = No hay ninguna clave en el agente.
ui-tool-authkeys-confirm-add = ¿Añadir { $fingerprint } a las claves autorizadas de { $session } ({ $account })?
ui-tool-authkeys-confirm-options = Se escribirá con las opciones: { $options }
ui-tool-authkeys-confirm-no-options = Se escribirá sin opciones.
ui-agent-manage-error-lost = Se perdió la conexión con el agente antes de su respuesta. Compruebe la lista.
ui-tool-authkeys-confirm-comment = Comentario: { $comment }

ui-error-ssh-policy-refused = { $target }: la política criptográfica estricta no acepta ningún algoritmo de { $kind } del servidor. Ofrece: { $offered }. Actualice este servidor o pasarela, o elija otra política criptográfica.
ui-error-ssh-policy-hop = { $target }: { $reason }
ui-ssh-policy-kind-key-exchange = intercambio de claves
ui-ssh-policy-kind-host-key = clave de host
ui-ssh-policy-kind-cipher = cifrado
ui-ssh-policy-kind-mac = MAC
ui-error-ssh-policy-own = Esta versión no conoce la política criptográfica de esta sesión o pasarela: conexión rechazada.
ui-error-ssh-policy-global = Esta versión no conoce la política criptográfica global: conexión rechazada.
ui-error-ssh-policy-variables = No se pueden leer las variables de esta sesión: conexión rechazada.
ui-error-ssh-policy-file = No se puede usar el archivo de política SSH: { $reason }. No se establece ninguna conexión SSH hasta que se repare o se restablezca.
ui-ssh-policy-file-missing = falta
ui-ssh-policy-file-unreadable = no se puede leer
ui-ssh-policy-file-damaged = está dañado
ui-ssh-policy-file-newer = lo escribió una versión más reciente
ui-ssh-policy-file-too-large = es demasiado grande
ui-ssh-policy-label = Política criptográfica
ui-ssh-policy-inherit = Usar valor global predeterminado
ui-ssh-policy-standard = Estándar (poscuántico + moderno preferido)
ui-ssh-policy-strict = Moderno estricto (SecNumCloud / ANSSI)
ui-ssh-policy-legacy = Compatible heredado (equipos antiguos)
ui-ssh-policy-unknown = Política criptográfica desconocida "{ $value }": conexión rechazada.
ui-ssh-policy-global-level = Política global: { $level }
ui-ssh-policy-weaker = La política global es estricta. Aquí se aplica esta opción más débil.
ui-ssh-policy-box-ignored = Aquí se permitían algoritmos antiguos: se ignoran con la política global estricta.
ui-ssh-policy-putty-warning = PuTTY se rechaza con la política criptográfica estricta: no se le puede imponer. Abra la sesión en una pestaña.
ui-settings-ssh-crypto-policy = Política criptográfica SSH
ui-settings-ssh-crypto-policy-hint = Moderno estricto solo admite los intercambios de claves más fuertes y nunca firma con SHA-1. Compatible heredado añade SHA-1, CBC y 3DES. Las sesiones abiertas en PuTTY se rechazan en modo estricto.
ui-ssh-policy-blocked-title = Conexiones SSH bloqueadas
ui-ssh-policy-reset-button = Restablecer la política SSH
ui-ssh-policy-reset-question = ¿Restablecer la política SSH?
ui-ssh-policy-reset-body = Se pierden el nivel global, el de cada sesión y pasarela, la confirmación del agente y las variables. Las conexiones usarán Estándar, o Heredado en las sesiones que permitían algoritmos antiguos. Se conservan sesiones, pasarelas y contraseñas.
ui-ssh-policy-reset-copy = Se conserva una copia junto al archivo.
ui-ssh-policy-reset-no-copy = Falta el archivo: no hay nada que copiar.
ui-ssh-policy-close = Cerrar
ui-ssh-policy-kept = La política criptográfica SSH se conserva.
ui-status-putty-strict-policy = No se abrió PuTTY: esta sesión usa la política criptográfica estricta y no se puede imponer a PuTTY. Ábrala en una pestaña.
ui-status-putty-policy = No se abrió PuTTY. { $reason }
ui-status-ssh-policy-refused = No se abrió nada. { $reason }
ui-status-ssh-policy-not-recorded = La política SSH se ha aplicado, pero el archivo de perfiles no pudo registrarla: si se pierde el archivo de política, Heimdall no lo notará.
ui-status-ssh-policy-not-updated = Los perfiles se guardaron, pero no se pudo actualizar el archivo de política SSH.
ui-tunnel-save-preset = Guardar como favorito
ui-tunnel-presets-title = Túneles favoritos guardados
ui-tunnel-preset-start = Iniciar
ui-tunnel-preset-delete = Eliminar
ui-tunnel-preset-gateway-missing = La pasarela de este favorito ya no existe.
ui-tunnel-preset-local = Puerto { $local } de este equipo hacia { $host }:{ $port }
ui-tunnel-preset-socks = Proxy SOCKS en el puerto { $local } de este equipo
ui-tunnel-preset-remote = Inverso: puerto { $port } de la pasarela hacia el puerto { $local } de este equipo
ui-dialog-delete-gateway-presets = { $count ->
    [one] - Favoritos de túnel: { $count } (se conserva, pero no puede iniciarse sin su pasarela)
   *[other] - Favoritos de túnel: { $count } (se conservan, pero no pueden iniciarse sin su pasarela)
  }
ui-import-tunnel-presets-left-out = { $count ->
    [one] No se ha importado { $count } favorito de túnel: se dejan fuera los túneles inversos y las entradas incompletas.
   *[other] No se han importado { $count } favoritos de túnel: se dejan fuera los túneles inversos y las entradas incompletas.
  }
ui-tree-confirm-lookup = Confirmar la búsqueda de credenciales...
ui-lookup-notice = Esta sesión se ha importado: no se consulta el gestor de contraseñas hasta que usted lo permita.
ui-lookup-values =
    Entrada: { $title }
    Host: { $host }
    Puerto: { $port }
    Usuario: { $user }
    Pasarela: { $gateway }
ui-lookup-none = ninguno
ui-lookup-allow = Permitir
ui-lookup-confirm-title = ¿Permitir la búsqueda de credenciales?
ui-lookup-confirm-body = Se consultará el gestor de contraseñas con estos valores, y la contraseña que devuelva se enviará a este host.
ui-lookup-confirm-body-user = Esta sesión no tiene usuario: si el gestor de contraseñas devuelve uno, también podrá enviarse a este host.
ui-status-lookup-waiting = No se ha consultado el gestor de contraseñas: esta sesión viene de un archivo importado. Haga clic derecho en la sesión importada de la lista y confirme la búsqueda de credenciales.
ui-profile-error-lookup-not-saved = No se pudo guardar la elección del gestor de contraseñas. Sus cambios siguen aquí.
ui-import-tunnel-presets-without-gateway = { $count ->
    [one] No se ha importado { $count } favorito de túnel: su pasarela no está guardada ni en el archivo.
   *[other] No se han importado { $count } favoritos de túnel: su pasarela no está guardada ni en el archivo.
  }
ui-tool-authkeys-search-title = Buscar en varios servidores
ui-tool-authkeys-search-choose = Elegir servidores
ui-tool-authkeys-search-hide = Ocultar
ui-tool-authkeys-search-limits = Solo se mira la cuenta con la que se abrió cada sesión. No se ven otras cuentas, los archivos de claves del sistema, AuthorizedKeysCommand ni los certificados. No se escribe nada en ningún servidor.
ui-tool-authkeys-search-key-label = Clave que se busca
ui-tool-authkeys-search-key-placeholder = Línea de clave pública, o huella SHA256:
ui-tool-authkeys-search-sessions = Sesiones SSH conectadas
ui-tool-authkeys-search-start = Buscar
ui-tool-authkeys-search-open = Abrir
ui-tool-authkeys-search-error-key = Escriba una línea de clave pública o una huella SHA256: completa.
ui-tool-authkeys-search-error-none = Marque al menos una sesión.
ui-tool-authkeys-search-progress = { $done } de { $total ->
    [one] { $total } servidor consultado
   *[other] { $total } servidores consultados
}
ui-tool-authkeys-search-searched = Clave buscada: { $fingerprint }
ui-tool-authkeys-search-waiting = En espera...
ui-tool-authkeys-search-found = Encontrada
ui-tool-authkeys-search-place = { $file }: { $count ->
    [one] { $count } línea
   *[other] { $count } líneas
}
ui-tool-authkeys-search-options = Opciones: { $options }
ui-tool-authkeys-search-not-found = No está en los archivos que lee este servidor.
ui-tool-authkeys-search-not-certain = No encontrada, pero la lista no es segura.
ui-tool-authkeys-search-doubt-default = No se pudo leer el ajuste del archivo de claves del servidor: solo se miraron los archivos predeterminados.
ui-tool-authkeys-search-doubt-outside = El servidor lee archivos de claves fuera de la carpeta personal, que no se han mirado.
ui-tool-authkeys-search-failed = Error: { $reason }
ui-tool-authkeys-search-cancelled = Cancelado.
ui-tool-authkeys-search-locked = Detenido por el bloqueo.
ui-tool-authkeys-search-closed = La sesión se cerró.
ui-tool-authkeys-search-no-key-file = El servidor no lee ningún archivo authorized_keys (AuthorizedKeysFile none).
ui-tool-authkeys-search-found-outside = El ajuste del servidor apunta fuera de la carpeta personal: puede que el servidor no lea el archivo encontrado.
ui-tool-authkeys-search-found-more = Otros archivos o líneas también pueden contenerla.
ui-tool-authkeys-search-doubt-unread = { $count ->
    [one] No se entendió { $count } línea: la clave puede estar en ella.
   *[other] No se entendieron { $count } líneas: la clave puede estar en una de ellas.
}
ui-tool-authkeys-search-timed-out = El servidor tardó demasiado en responder.
ui-tool-authkeys-search-open-named = Abrir { $server }
ui-import-tunnel-presets-imported = { $count ->
    [one] { $count } favorito de túnel importado.
   *[other] { $count } favoritos de túnel importados.
  }
