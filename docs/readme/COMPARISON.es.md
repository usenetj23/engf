# eNGF y otras herramientas

[English](../COMPARISON.md) | [Deutsch](COMPARISON.de.md) | Español | [Français](COMPARISON.fr.md) | [Italiano](COMPARISON.it.md) | [Polski](COMPARISON.pl.md) | [简体中文](COMPARISON.zh-Hans.md)

Esta es una traducción. En caso de duda, vale la [versión en inglés](../COMPARISON.md).

Lo que pueden hacer eNGF y otros monitores de red y firewalls, función por función.

**Lee esto primero.** Los datos sobre otros productos proceden de sus propios sitios web, README y documentación, leídos el 26 de diciembre de 2026 (Egron el 28 de diciembre), y en los productos de código abierto también de su código fuente: ahí un “No” puede basarse solo en el código. El 31 de diciembre de 2026 se volvieron a comprobar las versiones y los precios de los doce. Egron y Wiretap tenían versiones nuevas, y se actualizaron las filas afectadas. Ese día se añadieron cuatro filas: conexiones desconocidas con la app cerrada, alias DNS, advertencias sobre comportamiento inusual y un servidor para apps de IA. Ninguno de los productos se instaló ni se probó para esta página. “No se indica” significa que el material leído no lo decía, no que falte la función. Los productos cambian deprisa: comprueba el origen antes de fiarte de una fila. Esta página la ha escrito el proyecto eNGF, así que léela teniendo en cuenta ese sesgo.

| Producto | Versión leída | Material consultado |
|---|---|---|
| eNGF | 0.6.1 | [README](README.es.md), [funciones](../FEATURES.md) |
| [Egron](https://github.com/Azzurriii/egron) | 1.9.4 | README, documentación, página de precios, incidencias, código fuente |
| [Little Snitch](https://obdev.at/products/littlesnitch/index.html) | 7 (7 de diciembre de 2026) | páginas del producto, de compra y de notas de la versión, ayuda |
| [LuLu](https://objective-see.org/products/lulu.html) | 4.6.0 | página del producto, README, notas de la versión, código fuente |
| [FreeFirewall](https://github.com/isaaclins/freefirewall) (FreeSnitch antes de 1.6.0) | 1.6.0 | README, notas de la versión, guía de la línea de comandos, código fuente |
| [Argus](https://github.com/ceesco53/Argus) | 1.1.6 | README, documentación, código fuente |
| [Wiretap](https://github.com/aixisstudio/Wiretap) | 1.10.2 | README, documentación, código fuente |
| [PureFence](https://github.com/momenbasel/purefence) | 0.2.4 | README, código fuente |
| [Outbound](https://outboundfirewall.com/features/) | 2.0.2 | funciones, registro de cambios, ayuda, sus páginas de comparación |
| [Radio Silence](https://radiosilenceapp.com/) | 3.4 | página de inicio, preguntas frecuentes, ayuda, licencia, notas de la versión |
| [TripMode](https://tripmode.ch/) | 3.2.6 | página de inicio, soporte, página de la Mac App Store |
| [Vallum](https://www.vallumfirewall.com/) | 6.0.1 | página del producto, notas de la versión, ayuda en línea (escrita para Vallum 4) |
| [Murus](https://murusfirewall.com/murus/) | 3.0.1 | páginas del producto, de funciones, de notas de la versión y de comparación |

## Datos básicos

| | eNGF | Egron | Little Snitch | LuLu | FreeFirewall | Argus | Wiretap | PureFence |
|---|---|---|---|---|---|---|---|---|
| Código fuente | AGPL-3.0-or-later | AGPL-3.0-or-later | Comercial | GPL-3.0 | MIT | MIT | AGPL-3.0 | MIT |
| Precio | Gratis, donaciones | Gratis, algunas funciones 14,99 $ en un pago único para un máximo de 5 Macs (19,99 $ desde el 1 de enero de 2027) | 59 € en un pago único por una licencia (precio de su tarjeta regalo), prueba de 30 días; sin licencia el filtro funciona 3 horas seguidas cada vez | Gratis | Gratis | Gratis | Gratis | Gratis |
| Uso comercial | Sí | Sí | Sí, salvo la licencia familiar | Sí | Sí | Sí | Sí | Sí |
| Sistema | macOS 15+ | macOS 15+ | macOS 15.4+ | macOS 10.15+ | macOS 13+ | macOS 15+ | macOS (Apple silicon), Windows, Linux | macOS 13+ |
| Idiomas de la interfaz | 7: inglés, chino (simplificado), francés, alemán, italiano, polaco, español | 12 | No se indica | 13 | Inglés, ruso | Inglés | 9 | Inglés |

Herramientas de pago:

| | eNGF | Outbound | Radio Silence | TripMode | Vallum | Murus |
|---|---|---|---|---|---|---|
| Código fuente | AGPL-3.0-or-later | Comercial, cerrado | Comercial | Comercial | Comercial | Comercial |
| Precio | Gratis, donaciones | 29 $ en un pago único para 2 Macs, prueba de 7 días | 9 $ en un pago único, prueba de 24 horas | Modo gratuito solo con el monitor en directo; suscripción o compra de por vida, prueba de 7 días, también en Setapp | 15 $, cinco licencias 20 $, prueba de 15 días | Gratis para uso no comercial con menos funciones, versiones de pago por 10 $ y 25 $ (paquetes familiares desde 15 $) |
| Uso comercial | Sí | Sí, salvo la licencia familiar (un hogar) | No se indica; la licencia habla de uso personal, 49 $ cubren un equipo entero | No se indica; la licencia habla de uso personal | No se indica; los paquetes familiares de sus lotes son para uso no comercial | Solo las versiones de pago, salvo los paquetes familiares |
| Sistema | macOS 15+ | macOS 14+ | macOS 10.15+ | macOS 11+ | macOS 14.6+ | macOS 14.6+ |
| Idiomas de la interfaz | 7: inglés, chino (simplificado), francés, alemán, italiano, polaco, español | Inglés, alemán, francés, japonés | No se indica | Inglés, francés | Inglés, italiano, español | No se indica |

“Función de pago” significa que la versión gratuita del producto no la incluye. En Egron son: más de un perfil, el cambio de perfil según la red, las listas de bloqueo distintas de la integrada, los grupos de aplicaciones, las reglas con horario, la importación, la exportación y la suscripción de reglas, y la exportación del tráfico. Al compilar Egron desde el código fuente se desbloquean. Lo que deja fuera el modo gratuito de TripMode se ha tomado de una nota de la versión de 2021, la última página encontrada que lo dice.

## Filtrado y reglas

| | eNGF | Egron | Little Snitch | LuLu | FreeFirewall | Argus | Wiretap | PureFence |
|---|---|---|---|---|---|---|---|---|
| Bloquea por aplicación en macOS | Sí | Sí | Sí | Sí | Sí, compilación con firewall | Sí | No, `pf` no puede identificar un proceso | No, las reglas de `pf` abarcan todo el Mac |
| Conexiones entrantes | Sí | Sí | Sí | No, solo salientes | Sí | Sí | No, sus reglas de macOS bloquean el tráfico saliente | No, sus reglas están hechas para conexiones salientes |
| Retiene una conexión nueva y pregunta | Sí; se deniega tras 2 minutos sin respuesta, o como elijas | Sí; se deniega tras 2 minutos sin respuesta | Sí | Sí | Sí; se permite tras 60 segundos sin respuesta | Sí | Solo Linux | Solo las consultas enviadas a su proxy DNS |
| Conexiones desconocidas con la app cerrada | Se permiten, o se bloquean si lo eliges | Se permiten, o se bloquean si lo eliges | Se bloquean durante una actualización de macOS; por lo demás no se indica | Se permiten, con una regla creada para revisarla después | Se permiten | Se permiten, o se bloquean si lo eliges | No pregunta en macOS | No pregunta por las conexiones; su proxy DNS permite las consultas por las que preguntaría, o las rechaza en su modo Silent Deny |
| Reglas por país | Sí | Sí | No | No | No | No | Solo una regla de alerta que después bloquea la dirección que ha visto | No |
| Reglas temporales | Sí | Sí | Sí | Sí | Sí | Sí | No; una respuesta para una sola conexión, solo en Linux | No hay forma de crearlas en 0.2.4; su aviso ofrece una vez o permanente |
| Perfiles que cambian solos | Por red (nombre de la red Wi-Fi, o subred y router), Ethernet, punto de acceso de un teléfono, estado de la VPN, horario, datos del día o durante las llamadas | Por nombre de la red Wi-Fi o Ethernet (función de pago) | Por red (Wi-Fi, Ethernet o VPN) | No, se cambian a mano | Por red (router) | Por red | Por red (nombre de la red Wi-Fi o router) | No, solo se aplica Default |
| Listas de bloqueo | Sí | Una lista de rastreadores integrada; otras por suscripción o importación (función de pago) | Sí | Una lista de bloqueo y una lista de permitidos por perfil | Nombres mediante su proxy DNS, direcciones de fuentes mediante `pf`, ambas con Enforcement activado (desactivado por omisión) | Sí, para todas las aplicaciones o solo para los navegadores | Nombres mediante su proxy DNS, fuentes de direcciones y dominios | Listas integradas, mediante su proxy DNS experimental |
| Las listas de bloqueo siguen los alias DNS (CNAME) | Sí, si lo eliges (desactivado por omisión) | No | No se indica | No | Sí, en su proxy DNS, con Enforcement activado | No | No | No |
| Reglas en orden de arriba abajo, como en los firewalls de red | Opcional | No, gana la más específica | No, por precedencia | No, gana la más específica | Por número de prioridad | No, por precedencia | No se indica | Por número de prioridad |
| Grupos de reglas suscritos | Sí, solo reglas de denegación y listas | Sí (función de pago) | Sí | No, solo sus listas | No | Sí | No se indica | No |
| Importa `.lsrules` | Reglas y listas, también reglas de LuLu y OpenSnitch | Sí, también reglas de LuLu (función de pago) | Formato propio | No, su propio formato | No, su propio formato | Sí, y lo exporta | No se indica; listas de hosts, dominios e IP, reglas Sigma para alertas | No, la importación no está implementada |
| Límites de datos o de velocidad por aplicación | Límite diario de datos que advierte y después bloquea; límite de velocidad para TCP y QUIC, el resto de UDP si lo eliges | No | No se indica | No | No | Una advertencia sobre los datos diarios, no se bloquea nada | Solo Linux, por destino | No se indica |
| Reglas para un programa y todo lo que inicia | Sí | No | Programas auxiliares que se conectan en su nombre | Sí | No | Programas auxiliares del propio paquete de la aplicación, y WebKit | No se indica | No se indica |
| Envía una aplicación por una ruta de red elegida | Interfaz, proxy SOCKS5 o HTTP (solo TCP), u otro servidor | No | No se indica | No | No | No se indica | No se indica | No se indica |

Herramientas de pago:

| | eNGF | Outbound | Radio Silence | TripMode | Vallum | Murus |
|---|---|---|---|---|---|---|
| Bloquea por aplicación en macOS | Sí | Sí | Sí, aplicaciones enteras | Sí, aplicaciones enteras, mientras está activado (función de pago) | Sí | No, las reglas de `pf` abarcan todo el Mac |
| Conexiones entrantes | Sí | Sí | Se muestran en su lista; no se indica si las bloquea | No se indica | Sí | Sí; el filtrado de salida es una función de pago |
| Retiene una conexión nueva y pregunta | Sí; se deniega tras 2 minutos sin respuesta, o como elijas | Sí, en su modo Ask; una instalación nueva empieza en Learn | No, sin ventanas emergentes | No se indica; las aplicaciones nuevas se bloquean, o se permiten si se elige | Sí, con las reglas Ask | No se indica; puede notificar cuando una conexión elegida pasa o se bloquea |
| Conexiones desconocidas con la app cerrada | Se permiten, o se bloquean si lo eliges | En su modo Ask, como con un aviso sin respuesta (al principio se permiten), o como elijas; los programas que no puede identificar se bloquean | No pregunta; su lista de bloqueo sigue activa | No se indica | Se permiten, su filtro se desactiva al cerrarse la app (ayuda de Vallum 4) | No se indica |
| Reglas por país | Sí | Sí | No se indica | No se indica | No se indica | Sí (función de pago) |
| Reglas temporales | Sí | Sí | No se indica | No se indica | Sí | No se indica |
| Perfiles que cambian solos | Por red (nombre de la red Wi-Fi, o subred y router), Ethernet, punto de acceso de un teléfono, estado de la VPN, horario, datos del día o durante las llamadas | Por red (router), servidor VPN o modo de concentración | No se indica | Por red, punto de acceso de un teléfono u horario (función de pago) | No, en su lugar las reglas tienen condiciones de Wi-Fi e interfaz | No se indica; configuraciones guardadas que se cambian a mano |
| Listas de bloqueo | Sí | Sí | No se indica | No se indica | No se indica; grupos propios de direcciones y nombres. El bloqueo de anuncios es una aplicación de pago aparte | Listas negras suscritas (función de pago) |
| Las listas de bloqueo siguen los alias DNS (CNAME) | Sí, si lo eliges (desactivado por omisión) | No se indica | No se indica | No se indica | No se indica | No se indica |
| Reglas en orden de arriba abajo, como en los firewalls de red | Opcional | No, gana la más específica | No se indica | No se indica | Sí, la última coincidencia o la primera “quick” | Sí, el orden de `pf`; los conjuntos de reglas propios son una función de pago |
| Grupos de reglas suscritos | Sí, solo reglas de denegación y listas | Sí, las reglas de permiso esperan tu aprobación | No se indica | No se indica | No se indica | No se indica |
| Importa `.lsrules` | Reglas y listas, también reglas de LuLu y OpenSnitch | Sí, y lo exporta; también reglas de LuLu, y reglas de denegación de OpenSnitch y Portmaster | No se indica | No se indica | No se indica | No se indica |
| Límites de datos o de velocidad por aplicación | Límite diario de datos que advierte y después bloquea; límite de velocidad para TCP y QUIC, el resto de UDP si lo eliges | Límite diario de datos que advierte y después puede bloquear; límite de velocidad para TCP (QUIC recurre a TCP) | No se indica | Límites de datos que advierten y después bloquean, para todo el tráfico (función de pago) | Límites de ancho de banda, en una aplicación aparte | Límites de ancho de banda por servicio o regla, no por aplicación |
| Reglas para un programa y todo lo que inicia | Sí | No se indica; una regla puede nombrar el programa auxiliar por el que pasa una conexión | Sí, los procesos hijos de una aplicación bloqueada | No se indica | Programas auxiliares que se conectan en su nombre | No se indica |
| Envía una aplicación por una ruta de red elegida | Interfaz, proxy SOCKS5 o HTTP (solo TCP), u otro servidor | No se indica | No se indica | No se indica | No se indica | No se indica |

## Ver e investigar

| | eNGF | Egron | Little Snitch | LuLu | FreeFirewall | Argus | Wiretap | PureFence |
|---|---|---|---|---|---|---|---|---|
| Mapamundi | Un globo terráqueo o un mapa plano, sin conexión, con reproducción | Sí | Sí | No se indica | Sí | Sí, por país de registro | Sí | Se muestra en macOS 14+, sin geolocalización en 0.2.4 |
| Historial de tráfico | 12 meses | 12 meses | 12 meses | Sin gráficos; las conexiones bloqueadas en el registro del sistema | 12 meses por día, 14 días en detalle | 30 días por hora, informe semanal | Cronología de hasta 60 minutos; se conservan 24 horas, ajustable | Gráfico de cinco minutos, las últimas 5000 conexiones |
| Consultas de reputación | AbuseIPDB, OTX, VirusTotal, OpenCTI, Shodan, Censys, urlscan.io, Tranco, OpenHash | No; muestra el propietario de la red | No se indica; muestra el propietario de la red | VirusTotal en el navegador | No; muestra el propietario de la red, RDAP con un clic | No; indicios de listas de bloqueo descargadas | AbuseIPDB, OTX o VirusTotal con tu clave; fuentes de amenazas | No se indica |
| Vulnerabilidades conocidas (CVE) de los programas que se conectan | Python, Node.js, OpenSSL y curl en tu Mac; cualquier otro programa en NVD y OSV con un clic | No | No se indica | No | No | No se indica | No se indica | No se indica |
| Advierte de comportamientos inusuales de los programas | Conexiones periódicas (beacon), subidas inusuales, escaneos de puertos, nuevos puertos de escucha, claves en texto sin cifrar y más | No | No se indica | No | No | Uso diario de datos | Conexiones periódicas (beacon), subidas, escaneos de puertos, claves en texto sin cifrar y más | No |
| Ayuda de la IA | Explicación y veredicto, con tu proveedor o en el dispositivo | No | Research Assistant, a través del servidor del fabricante y un proveedor de IA externo (función de pago) | No | No | No se indica | Explicaciones de alertas de un modelo local | No se indica |
| Captura de paquetes | Captura y analizador | No | Un programa, a `.pcap`, desde la línea de comandos | No | No | Exportación a `.pcap` | Captura e inspección, paquetes recientes a `.pcap` | No se indica |
| DNS cifrado | DoT, DoH, DoQ (consulta los límites) | DoH, DoT, DoQ | DoH, DoT, DoQ | No | DoH, mediante su proxy DNS | No se indica | DoH, mediante su proxy DNS | DoH, para los programas que dirijas a su proxy experimental |
| IA que se queda en tu Mac | Apple en el dispositivo (macOS 26), Ollama, tu propio servidor | No | No, su asistente usa el servidor del fabricante | No | No | No se indica | Ollama, o un archivo de modelo propio | No se indica |
| Gestiona el archivo hosts | Versiones entre las que cambias | No | No se indica | No | No | No se indica | Solo sus propias entradas de bloqueo | No se indica |
| Acciones para la app Atajos | Sí | No | No se indica | No | No | Sí | No se indica | No se indica |
| Se desinstala desde la app | Sí | Sí | Sí | Sí | Sí | Elimina su filtro de red; no se indica si también la propia aplicación | No se indica | Elimina su programa auxiliar, la app mediante Homebrew |
| Muestra los dispositivos de tu red | Sí, con un escaneo que inicias tú | No | No se indica | No se indica | No | No se indica | Sí, a partir de la tabla ARP | No se indica |
| Muestra la solicitud a la IA antes de enviarla | Sí, salvo que lo desactives | Sin IA | Sí | Sin IA | Sin IA | No se indica | No se indica | No se indica |
| Servidor para apps de IA (MCP) | Sí, desactivado por omisión; cada cambio espera tu clic | No | No se indica | No | No | No | No; comprueba los ajustes de los servidores MCP que usas | No |
| Línea de comandos | `engfctl`, en la app | `egron`, en la app | Sí | Solo instalar, actualizar, desinstalar y salir | `freefirewall`, en la app | `argus`, en la app | `wiretap` inicia el servidor, el resto mediante su API | No se indica |
| Controla los programas que capturan paquetes (`/dev/bpf`) | Informa de ellos o los bloquea (desactivado por omisión) | No | Sí, con reglas | No | No | Advierte | No se indica | No se indica |
| Gestionado por una organización (MDM) | Modo, reglas, bloqueo de los ajustes | No se indica | Sí | No se indica | No se indica | No se indica | No se indica | No se indica |

Herramientas de pago:

| | eNGF | Outbound | Radio Silence | TripMode | Vallum | Murus |
|---|---|---|---|---|---|---|
| Mapamundi | Un globo terráqueo o un mapa plano, sin conexión, con reproducción | Sí, también un globo terráqueo en 3D | No se indica | No se indica | No se indica ningún mapa; muestra la ubicación de las direcciones | No se indica |
| Historial de tráfico | 12 meses | Gráficos de hasta 1 año, totales por hora sin límite; conexiones individuales hasta 30 días | No se indica; muestra las conexiones en tiempo real | Informes por sesión, día, semana y mes, por aplicación (función de pago) | No se indica; muestra las conexiones actuales | Registro de `pf` en una base de datos; las conexiones salientes son una función de pago |
| Consultas de reputación | AbuseIPDB, OTX, VirusTotal, OpenCTI, Shodan, Censys, urlscan.io, Tranco, OpenHash | No se indica | No se indica | No se indica | No se indica | No se indica |
| Vulnerabilidades conocidas (CVE) de los programas que se conectan | Python, Node.js, OpenSSL y curl en tu Mac; cualquier otro programa en NVD y OSV con un clic | No se indica | No se indica | No se indica | No se indica | No se indica |
| Advierte de comportamientos inusuales de los programas | Conexiones periódicas (beacon), subidas inusuales, escaneos de puertos, nuevos puertos de escucha, claves en texto sin cifrar y más | Uso inusual de datos, países nuevos, rastreadores nuevos | No se indica | No se indica | No se indica | Nuevos puertos de escucha |
| Ayuda de la IA | Explicación y veredicto, con tu proveedor o en el dispositivo | Explicación y un asistente, con tu proveedor, en el dispositivo o con un agente de programación | No se indica | No se indica | No se indica | No se indica |
| Captura de paquetes | Captura y analizador | Prepara un comando de Terminal para un host, no por aplicación | No se indica | No se indica | No se indica | No se indica |
| DNS cifrado | DoT, DoH, DoQ (consulta los límites) | DoH y DoT mediante macOS; DoQ solo mediante su proxy, que no funciona en macOS 27 en 2.0.2 | No se indica | No se indica | No se indica | No se indica |
| IA que se queda en tu Mac | Apple en el dispositivo (macOS 26), Ollama, tu propio servidor | Apple en el dispositivo, un servidor local | No se indica | No se indica | No se indica | No se indica |
| Gestiona el archivo hosts | Versiones entre las que cambias | No se indica | No se indica | No se indica | No se indica | Marcado como experimental cuando se añadió en 2.0.1 |
| Acciones para la app Atajos | Sí | Sí | No se indica | Sí, también AppleScript | No se indica | No se indica |
| Se desinstala desde la app | Sí | Sí | No, trasladar a la papelera | No se indica; su página de soporte dice que se traslade a la papelera | No, trasladar a la papelera | No se indica |
| Muestra los dispositivos de tu red | Sí, con un escaneo que inicias tú | No se indica | No se indica | No se indica | No se indica | No se indica |
| Muestra la solicitud a la IA antes de enviarla | Sí, salvo que lo desactives | Sí | No se indica ninguna IA | No se indica ninguna IA | No se indica ninguna IA | No se indica ninguna IA |
| Servidor para apps de IA (MCP) | Sí, desactivado por omisión; cada cambio espera tu clic | Sí; los cambios de reglas esperan tu aprobación | No se indica | No se indica | No se indica | No se indica |
| Línea de comandos | `engfctl`, en la app | `outboundctl`, en la app | No se indica | No se indica | No se indica | No se indica |
| Controla los programas que capturan paquetes (`/dev/bpf`) | Informa de ellos o los bloquea (desactivado por omisión) | No | No se indica | No se indica | No se indica | No se indica |
| Gestionado por una organización (MDM) | Modo, reglas, bloqueo de los ajustes | Sí, también una fuente de reglas firmada | No se indica | No se indica | No se indica | No se indica |

## Funciones que eNGF no tiene

| Producto | Funciones que describe y que faltan en eNGF |
|---|---|
| Little Snitch | Reglas de permiso en grupos de reglas suscritos (eNGF solo admite reglas de denegación y listas); conjuntos de reglas separados para cada usuario del Mac (una regla de eNGF se puede limitar a un usuario) |
| LuLu | Protección contra otros programas que intenten detenerlo (si se elige, macOS 27); una lista de permitidos desde un archivo o una dirección que gana a las reglas; su interfaz en 13 idiomas; macOS 10.15 a 14 |
| Egron | Un bloqueo total que también detiene las reglas de permiso y la red local (el de eNGF mantiene ambas); reglas de permiso en grupos de reglas suscritos y exportación de reglas como `.lsrules` (ambas funciones de pago); su interfaz en 12 idiomas; Apple Maps como mapa |
| FreeFirewall | Bloqueo con `pf`, fuera del filtro de aplicaciones; su interfaz en ruso; macOS 13 y 14 |
| Argus | Niveles de bloqueo de anuncios solo para los navegadores (eNGF ofrece listas de anuncios de tres intensidades para todo el Mac); comprobación de una página: vuelve a cargar la página y enumera todos los servidores y lo que los bloqueó; deshacer cualquier cambio en un paso (eNGF deshace los cambios en reglas y grupos, el resto mediante su historial de configuración); reglas de permiso en grupos de reglas suscritos; exportación de reglas como `.lsrules`; controles del centro de control |
| Wiretap | Windows y Linux; informar de los programas que guardan claves y suben datos a un proveedor de IA; ejecutar un programa una vez sin ninguna red; una interfaz de programación HTTP (eNGF tiene `engfctl` con salida JSON); recopilar eventos de varios ordenadores; su interfaz en 9 idiomas |
| PureFence | Bloqueo con `pf`, fuera del filtro de aplicaciones; macOS 13 y 14 |
| Outbound | Una fuente de reglas firmada; reglas de permiso en grupos de reglas suscritos que esperan aprobación; exportación de reglas como `.lsrules`; importación de reglas de Portmaster; filtros de concentración; reglas y aplicaciones en Spotlight; los ajustes de telemetría que documentan los desarrolladores, listos para copiar; su interfaz en japonés; macOS 14 |
| Radio Silence | macOS 10.15 a 14 |
| TripMode | AppleScript; un modo privado que deja de registrar dominios; macOS 11 a 14 |
| Vallum | El nombre de la red Wi-Fi como condición de una regla (en eNGF un perfil cambia según él y activa grupos de reglas); macOS 14.6 |
| Murus | NAT y reenvío de puertos, port knocking y bloqueo de los intentos de adivinar contraseñas (funciones de pago); límites de ancho de banda por servicio; macOS 14.6 |

## Funciones que distinguen a eNGF

- Desde un aviso puedes comprobar la dirección en los servicios que hayas configurado, pedir un veredicto a tu propio modelo de IA y responder.
- Versiones del archivo hosts, que se cambian desde la app.
- Los dispositivos de tus redes, con fabricante, tipo y sistema, junto a las conexiones con ellos.
- Lo que se ha visto que los modelos de IA que se ejecutan en este Mac, y los programas que iniciaron, intercambiaban con internet y la red local, con un interruptor que crea una regla de denegación normal.
- Vulnerabilidades conocidas de los programas que se conectan o escuchan, junto a reglas que limitan un programa así a los servidores que conoce.
- Informes sobre aplicaciones nuevas después de 1, 3 o 7 días, con reglas creadas a partir de tus decisiones.
- Programas que leen contraseñas y claves, o que cifran muchos archivos: se informa de ellos y, si quieres, se detienen (desactivado por omisión, necesita Acceso total al disco).
- Captura, análisis de paquetes y reglas en la misma app que el firewall.
- Comprobaciones de reputación en servicios que ofrecen acceso gratuito, junto a explicaciones de la IA.
- No se consulta nada hasta que lo configures o hagas clic; solo la búsqueda diaria de actualizaciones está activada desde el principio. Sin cuenta, sin analíticas, sin servidor del fabricante.

## Límites actuales de eNGF

- La interfaz está traducida a seis idiomas, pero ningún hablante nativo la ha leído entera todavía. `engfctl`, las exportaciones y los registros están en inglés.
- No se ha probado en un Mac con procesador Intel, aunque la app está compilada para él.
- eNGF es gratis para cualquier uso, pero dos de los servicios a los que puede preguntar no lo son: VirusTotal no permite su API gratuita en productos comerciales ni en procesos empresariales que no aporten archivos nuevos, y Shodan vende el uso comercial de InternetDB.
- Un programa que cierra antes de tiempo su mitad de una consulta DNS por TCP no recibe respuesta con Protección DNS activada (un límite de macOS).
- Los límites de velocidad abarcan TCP y QUIC. El resto de UDP, como llamadas y juegos, solo se ralentiza si lo eliges.
- Un límite diario de datos solo cuenta mientras la app está en ejecución; un bloqueo ya establecido se mantiene sin ella.
- Las listas de bloqueo siguen los alias DNS solo en las consultas que ve eNGF. El DNS sobre HTTPS dentro de un navegador no se ve.
- Con las conexiones desconocidas bloqueadas mientras eNGF está cerrado, los programas sin regla se quedan sin conexión hasta que se abra.
- La sincronización cifrada de reglas necesita macOS 26.

Las páginas de comparación de Outbound las escribió su desarrollador; los datos sobre las demás herramientas de arriba proceden de las páginas de sus fabricantes.

¿Has encontrado un error? Corrige la fila y enlaza la página que lo dice.
