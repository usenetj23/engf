<p align="center">
  <img src="../../Resources/AppIcon.svg" width="112" height="112" alt="Logotipo de eNGF">
</p>

<h1 align="center">eNGF</h1>

<p align="center">
  <strong>Endpoint Next-Generation Firewall para macOS.</strong><br>
  Reglas, prevención de intrusiones, enrutamiento, DNS e incidentes, para el Mac en el que funciona.
</p>

<p align="center">
  <a href="https://github.com/usenetj23/engf/releases/latest">Descargar</a> |
  <a href="../FEATURES.md">Todas las funciones</a> |
  <a href="COMPARISON.es.md">Comparación</a> |
  <a href="../PRIVACY.md">Privacidad</a>
</p>

<p align="center">
  <a href="../../README.md">English</a> |
  <a href="README.de.md">Deutsch</a> |
  Español |
  <a href="README.fr.md">Français</a> |
  <a href="README.it.md">Italiano</a> |
  <a href="README.pl.md">Polski</a> |
  <a href="README.zh-Hans.md">简体中文</a>
</p>

Esta es una traducción. En caso de duda, vale la [versión en inglés](../../README.md).

<p align="center">
  <img src="../images/0.6.0/tour.webp" alt="Un recorrido por eNGF: reglas, detección de intrusiones, incidentes, vulnerabilidades conocidas, el benchmark de CIS, enrutamiento, la red, el globo y archivos con claves"><br>
  <a href="../images/0.6.0/tour.mp4?raw=true">Descargar el vídeo</a> (MP4)
</p>

La mayoría de los firewalls para Mac responden a una pregunta: ¿puede conectarse esta app? eNGF funciona como un firewall de red, pero para un solo Mac. Aplica reglas a las conexiones salientes y entrantes, busca indicios de intrusión y puede bloquearlos, controla las rutas y el DNS, y reúne lo que encuentra en incidentes. También ve lo que un dispositivo de la red no puede ver: qué programa está detrás de una conexión, qué lo inició y, si lo activas, qué archivos con contraseñas y claves leyó.

Para macOS 15 o posterior. Las ventanas son nativas (SwiftUI y AppKit) y el núcleo está escrito en Rust.

- **Gratis, con todas las funciones.** Sin cuenta, sin analíticas, sin servidor de eNGF. Se agradecen las donaciones.
- **Un sistema, no solo un filtro**: IDS e IPS con reglas al estilo de Suricata y Snort, detecciones, incidentes con técnicas de MITRE ATT&CK, vulnerabilidades conocidas (CVE) por aplicación, una comprobación de este Mac según el benchmark de CIS, enrutamiento con kill switch, protección de DNS, syslog y ajustes gestionados.
- **Reglas tan precisas como necesites**: programa, desarrollador, script, host, país, puerto, red, VPN u hora.
- **Ve más que direcciones**: quién inició un programa, qué regla decidió y por qué, protocolos, rastreadores, conexiones periódicas (beacon) y escaneos.
- **En tu idioma**: inglés, chino (simplificado), francés, alemán, italiano, polaco y español, en todas las ventanas, avisos e informes.
- **Sin conexión por omisión**: el mapa, los países y los rastreadores están en la app. Las consultas y la IA están desactivadas hasta que las configures.
- **Límites claros**: protege el Mac en el que funciona, no toda la red, y no descifra TLS. Muchas de las protecciones más profundas están desactivadas hasta que las actives.

**La versión 0.6.1 es una versión de prueba.** Se usa a diario, pero cuenta con algunas asperezas. La versión estable está prevista como 1.0.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/language-es-dark.webp">
  <img src="../images/0.6.0/language-es-light.webp" alt="Monitor de red: conexiones en directo por aplicación, con el gráfico encima y, al lado, la regla que decidió la conexión seleccionada">
</picture>

## El mapa es un globo terráqueo

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/map-dark.webp">
  <img src="../images/0.6.0/map-light.webp" alt="El mapa como globo terráqueo con las conexiones a Estados Unidos seleccionadas, una cronología debajo y los países al lado">
</picture>

Lo dibuja el propio eNGF, sin ningún servicio de mapas detrás. Gíralo, acércate hasta una ciudad o despliégalo como mapa plano. Las líneas son tan gruesas como los datos que han transportado, y por las que están en uso ahora corre una luz. **Reproducir** vuelve a mostrar las últimas horas o días, y cualquier país se puede seguir por separado o bloquear.

<details>
<summary>El mapa plano</summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/map-flat-dark.webp">
  <img src="../images/0.6.0/map-flat-light.webp" alt="Las mismas conexiones en un mapamundi plano">
</picture>

</details>

## Un grafo de quién habla con quién

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/traffic-graph-all-dark.webp">
  <img src="../images/0.6.0/traffic-graph-all-light.webp" alt="Grafo de tráfico con este Mac en el centro, los dispositivos de la red local a un lado y las aplicaciones con sus servidores al otro">
</picture>

Tu red local a un lado, internet al otro, o cada una por separado. Agrupa por aplicación, país, red o clase de tráfico, abre un grupo con un clic y crea una regla desde cualquier punto.

<details>
<summary>La red local alrededor de su router</summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/traffic-graph-lan-dark.webp">
  <img src="../images/0.6.0/traffic-graph-lan-light.webp" alt="Grafo de tráfico de la red local: ordenadores, teléfonos, TV, hogar inteligente, impresoras y almacenamiento alrededor del router">
</picture>

</details>

## El tráfico y lo que fue inusual

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/traffic-dark.webp">
  <img src="../images/0.6.0/traffic-light.webp" alt="Tráfico con la velocidad actual, los totales comparados con el día anterior, un gráfico con picos numerados y el flujo de las aplicaciones a los sitios">
</picture>

La velocidad actual frente al pico, los totales frente al periodo anterior, los mayores picos con los programas que los causaron y el flujo del programa al sitio pasando por el país. Hasta 12 meses de historial.

## Pregunta cuando ninguna regla encaja

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/alert-dark.webp">
  <img src="../images/0.6.0/alert-light.webp" width="420" alt="Un aviso que pregunta si Code puede conectarse a GitHub, con una sugerencia aprendida de las reglas">
</picture>

La conexión espera tu respuesta: una vez, durante un tiempo o para siempre. El aviso muestra el programa y su firma, el servidor, su red y su país, y lo que sugieren tus propias reglas. Con un clic se pregunta a AbuseIPDB, VirusTotal y otros, o a tu propio modelo de IA, en tu Mac si quieres.

## Reglas

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/rules-dark.webp">
  <img src="../images/0.6.0/rules-light.webp" alt="Reglas por aplicación con coincidencias y tráfico, y el inspector de una regla">
</picture>

Gana la regla más específica, o bien se evalúan de arriba abajo como en los firewalls de red. **Previsualizar impacto** muestra qué cambiaría una regla antes de guardarla, y los cambios arriesgados se deshacen si no los conservas. Bloqueo sin VPN, perfiles que cambian según la red, listas de bloqueo que pueden seguir los alias DNS, enrutamiento por una interfaz o un proxy, e importación desde Little Snitch, LuLu y OpenSnitch. Las reglas se siguen aplicando con la app cerrada, y tú eliges si las conexiones desconocidas se permiten o se bloquean entonces.

## Vulnerabilidades conocidas de tus programas

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/flaws-dark.webp">
  <img src="../images/0.6.0/flaws-light.webp" alt="Monitor de red con el número de vulnerabilidades conocidas junto a Python, y su versión, soporte y vulnerabilidades en los detalles">
</picture>

La versión de un programa que se conecta o escucha, hasta cuándo tiene soporte y sus vulnerabilidades conocidas, primero las peores. Python, Node.js, OpenSSL y curl se comparan en tu Mac con listas públicas; para cualquier otro programa, **Comprobar en línea** pregunta a NVD y OSV, solo cuando haces clic. Las listas están desactivadas hasta que las actives.

## Detecciones

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/detections-dark.webp">
  <img src="../images/0.6.0/detections-light.webp" alt="Detecciones con su prioridad y lo que puede bloquear cada una, y los hallazgos de la seleccionada">
</picture>

Más de 40 detecciones, desde conexiones periódicas (beacon) y túneles DNS hasta subidas inusuales, nuevos puertos de escucha, claves de API enviadas en texto sin cifrar y protocolos industriales, etiquetadas con técnicas de ATT&CK y reunidas en incidentes. Cada una puede notificar, bloquear o ir a syslog. Las reglas al estilo de Suricata y Snort se ejecutan en las conexiones en directo (un subconjunto). No se descifra nada.

## Las apps de IA pueden pedir, tú decides

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.1/ai-question-dark.webp">
  <img src="../images/0.6.1/ai-question-light.webp" width="420" alt="eNGF pregunta si se puede hacer un cambio propuesto por una app de IA">
</picture>

Con el servidor MCP de `engfctl`, Claude Desktop, Claude Code y otras apps de IA pueden leer el estado, las reglas, el registro y los hallazgos, y proponer cambios. Cada cambio espera tu clic en eNGF. No abre ningún puerto y está desactivado por omisión ([configuración](../MCP.md)).

La IA de tu Mac también se vigila: **Modelos locales** muestra lo que Ollama, LM Studio y otros, y los programas que iniciaron, enviaron a internet, y lo bloquea con un interruptor. eNGF también indica los servidores MCP que usan tus herramientas y lo que hay de arriesgado en sus ajustes.

## Barra de menús

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/menu-bar-panel-dark.webp">
  <img src="../images/0.6.0/menu-bar-panel-light.webp" alt="El panel de la barra de menús: la disposición estándar, una con secciones y widgets elegidos, y el editor de widgets">
</picture>

Un panel que organizas tú, y un ítem que muestra la velocidad, un gráfico, un medidor o solo un icono. [Todos sus aspectos](../FEATURES.md#menu-bar).

## Más ventanas

<details>
<summary>Registros</summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/logs-dark.webp">
  <img src="../images/0.6.0/logs-light.webp" alt="La ventana Registros con las conexiones más recientes y la regla que decidió cada una">
</picture>

</details>

<details>
<summary>Visión general de la configuración</summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/configuration-overview-dark.webp">
  <img src="../images/0.6.0/configuration-overview-light.webp" alt="Visión general de la configuración con filtrado, detección, DNS y control del tráfico">
</picture>

</details>

<details>
<summary>Perfiles</summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/profiles-dark.webp">
  <img src="../images/0.6.0/profiles-light.webp" alt="El perfil Casa con su comportamiento y su cambio automático">
</picture>

</details>

<details>
<summary>Ajustes: General, Protección y Alertas</summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.1/settings-general-dark.webp">
  <img src="../images/0.6.1/settings-general-light.webp" width="620" alt="Ajustes, General, con las opciones de la barra de menús">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.1/settings-protection-dark.webp">
  <img src="../images/0.6.1/settings-protection-light.webp" width="620" alt="Ajustes, Protección">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/settings-alerts-dark.webp">
  <img src="../images/0.6.0/settings-alerts-light.webp" width="620" alt="Ajustes, Alertas">
</picture>

</details>

Las ventanas muestran los datos de un Mac real reducidos a programas y servidores muy conocidos. Los dispositivos de la red local y el tráfico de la barra de menús son inventados. Las imágenes siguen tu aspecto claro u oscuro.

También en la app: protección DNS con DoT, DoH y DoQ, capturas de paquetes, perfiles del archivo hosts, dispositivos de la LAN, herramientas de red, informes PDF, widgets del escritorio, sincronización cifrada entre Macs y la línea de comandos `engfctl`. Consulta [todas las funciones](../FEATURES.md).

## Rápido

El motor de reglas, el recuento del tráfico, la búsqueda, las listas de bloqueo, los detectores y los analizadores sintácticos están en Rust, sin crates de terceros.

| | 0.2.1 | 0.3.0 |
|---|---|---|
| Decidir una conexión, 1600 reglas | 47 µs | 3 µs |
| Cargar 572.000 entradas de listas de bloqueo | 1,9 s | 0,3 s |
| Monitor de red, con una semana de mucha actividad abierta | 16 % de un núcleo de CPU | 2,5 % |
| Abrir una captura de 50 MB | 1,1 s | 0,06 s |

Medido en un solo Mac durante el desarrollo.

## Comparación de eNGF

| | eNGF | Little Snitch | LuLu | Egron |
|---|---|---|---|---|
| Código fuente | AGPL-3.0-or-later | Comercial | GPL-3.0 | AGPL-3.0-or-later |
| Precio | Gratis, donaciones | De pago | Gratis | Gratis, algunas funciones con pago único |
| Conexiones entrantes | Sí | Sí | No | Sí |
| Reglas por país | Sí | No | No | Sí |
| Consultas de reputación y veredicto de la IA en el aviso | Sí | IA a través del fabricante (función de pago) | VirusTotal en el navegador | No |
| IA en tu propio Mac | Sí | No | No | No |
| Orden de las reglas de arriba abajo | Opcional | No | No | No |
| DNS cifrado | DoT, DoH, DoQ | DoT, DoH, DoQ | No | DoT, DoH, DoQ |
| Gestiona el archivo hosts | Sí | No se indica | No | No |
| Grupos de reglas suscritos | Reglas de denegación y listas | Sí | No | Sí (función de pago) |
| Vulnerabilidades conocidas (CVE) de los programas | Sí | No se indica | No | No |
| Conexiones desconocidas con la app cerrada | Se permiten, o se bloquean si lo eliges | Se bloquean durante una actualización de macOS; por lo demás no se indica | Se permiten | Se permiten, o se bloquean si lo eliges |
| Las listas de bloqueo siguen los alias DNS | Sí (desactivado por omisión) | No se indica | No | No |
| Servidor para apps de IA (MCP) | Sí (desactivado por omisión) | No se indica | No | No |

Según las páginas y el código abierto de cada proyecto en diciembre de 2026, no según pruebas. La [comparación completa](COMPARISON.es.md) abarca doce herramientas y enumera lo que eNGF no tiene.

## Instalación

eNGF funciona en macOS 15 o posterior, en Macs con Apple silicon y con procesador Intel, con la misma descarga. **Intel: compilado, pero no probado en un Mac real.** Si usas uno, [informa](https://github.com/usenetj23/engf/issues) de lo que funciona y lo que no.

1. Descarga la imagen de disco de la [última versión](https://github.com/usenetj23/engf/releases/latest) y arrastra **eNGF** a **Aplicaciones**. macOS solo ejecuta el filtro desde ahí.
2. Ábrelo y permite la extensión en **Ajustes del Sistema › General › Ítems de inicio y extensiones › Extensiones de red**; después, permite el filtro de contenido.

Hasta entonces eNGF solo monitoriza y no puede bloquear. Se actualiza solo. Para eliminarlo, selecciona **Desinstalar eNGF…** en el menú eNGF ([a mano](../../UNINSTALL.md)).

Para compilarlo necesitas Xcode, Rust y un equipo de desarrollador de Apple con la capacidad Network Extension: consulta [CONTRIBUTING.md](../../CONTRIBUTING.md).

### Verifica tu descarga

```bash
gh release verify-asset v0.6.1 eNGF-0.6.1.dmg -R usenetj23/engf
shasum -a 256 eNGF-0.6.1.dmg
spctl -a -vv /Applications/eNGF.app
codesign -dv /Applications/eNGF.app 2>&1 | grep TeamIdentifier
```

La suma de comprobación está en la página de la versión. Una compilación oficial indica `source=Notarized Developer ID` y `TeamIdentifier=2A2899WYBX`.

## Privacidad

Las reglas, el historial y los ajustes se quedan en tu Mac. eNGF busca sus propias actualizaciones una vez al día, lo que puedes desactivar, y solo se conecta a otros sitios para lo que actives o inicies. [docs/PRIVACY.md](../PRIVACY.md) enumera todas las conexiones que puede hacer y lo que recibe cada una.

## Apoyar y contribuir

eNGF es gratis y todas las funciones están disponibles sin pagar. Si quieres apoyarlo: [GitHub Sponsors](https://github.com/sponsors/usenetj23).

Consulta [CONTRIBUTING.md](../../CONTRIBUTING.md) y el [Código de conducta](../../CODE_OF_CONDUCT.md). Informa de los problemas de seguridad en privado, como se describe en [SECURITY.md](../../SECURITY.md). [docs/RULES.md](../RULES.md) explica cómo se comparan las reglas.

## Créditos y licencia

eNGF partió de [Egron](https://github.com/Azzurriii/egron) y usa detectores reescritos a partir de [Wiretap](https://github.com/aixisstudio/Wiretap). Geolocalización de IP y redes de [DB-IP](https://db-ip.com) (CC BY 4.0). El aspecto del globo terráqueo se inspiró en [Orbite](https://github.com/MatisMLDR/Orbite). [NOTICE.md](../../NOTICE.md) nombra todo el código y los datos de terceros.

[GNU Affero General Public License v3.0 o posterior](../../LICENSE). Consulta [TRADEMARKS.md](../../TRADEMARKS.md) sobre el nombre y el icono.
