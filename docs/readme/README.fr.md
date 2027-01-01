<p align="center">
  <img src="../../Resources/AppIcon.svg" width="112" height="112" alt="Logo d’eNGF">
</p>

<h1 align="center">eNGF</h1>

<p align="center">
  <strong>Endpoint Next-Generation Firewall pour macOS.</strong><br>
  Règles, prévention des intrusions, routage, DNS et incidents, pour le Mac sur lequel il fonctionne.
</p>

<p align="center">
  <a href="https://github.com/usenetj23/engf/releases/latest">Télécharger</a> |
  <a href="../FEATURES.md">Toutes les fonctions</a> |
  <a href="COMPARISON.fr.md">Comparaison</a> |
  <a href="../PRIVACY.md">Confidentialité</a>
</p>

<p align="center">
  <a href="../../README.md">English</a> |
  <a href="README.de.md">Deutsch</a> |
  <a href="README.es.md">Español</a> |
  Français |
  <a href="README.it.md">Italiano</a> |
  <a href="README.pl.md">Polski</a> |
  <a href="README.zh-Hans.md">简体中文</a>
</p>

<p align="center">Ceci est une traduction, seule la <a href="../../README.md">version anglaise</a> fait foi.</p>

<p align="center">
  <img src="../images/0.6.0/tour.webp" alt="Visite d’eNGF : règles, détection d’intrusions, incidents, vulnérabilités connues, le benchmark CIS, routage, le réseau, le globe et les fichiers contenant des clés"><br>
  <a href="../images/0.6.0/tour.mp4?raw=true">Télécharger la vidéo</a> (MP4)
</p>

La plupart des pare-feu pour Mac répondent à une seule question : cette app peut-elle se connecter ? eNGF fonctionne comme un pare-feu réseau, mais pour un seul Mac. Il applique des règles aux connexions sortantes et entrantes, cherche des signes d’intrusion et peut les bloquer, contrôle les routes et le DNS, et réunit ce qu’il trouve en incidents. Il voit aussi ce qu’un appareil du réseau ne peut pas voir : quel programme est à l’origine d’une connexion, ce qui l’a lancé et, si vous l’activez, quels fichiers contenant des mots de passe et des clés il a lus.

Pour macOS 15 ou version ultérieure. Les fenêtres sont natives (SwiftUI et AppKit), le cœur est écrit en Rust.

- **Gratuit, avec toutes les fonctions.** Pas de compte, pas de données d’analyse, pas de serveur eNGF. Les dons sont les bienvenus.
- **Un système, pas un simple filtre** : IDS et IPS avec des règles de style Suricata et Snort, détections, incidents avec les techniques MITRE ATT&CK, vulnérabilités connues (CVE) par app, une vérification de ce Mac selon le benchmark CIS, routage avec kill switch, protection DNS, syslog et réglages gérés.
- **Des règles aussi précises que nécessaire** : programme, développeur, script, hôte, pays, port, réseau, VPN ou heure.
- **Voit plus que des adresses** : qui a lancé un programme, quelle règle a décidé et pourquoi, les protocoles, les traqueurs, les connexions régulières (beacon) et les balayages.
- **Dans votre langue** : anglais, chinois (simplifié), français, allemand, italien, polonais et espagnol, dans chaque fenêtre, chaque demande et chaque rapport.
- **Hors ligne par défaut** : la carte, les pays et les traqueurs sont dans l’app. Les vérifications auprès de services et l’IA sont désactivées tant que vous ne les avez pas configurées.
- **Des limites claires** : il protège le Mac sur lequel il fonctionne, pas tout le réseau, et ne déchiffre pas TLS. Beaucoup des protections plus poussées sont désactivées tant que vous ne les activez pas.

**La version 0.6.1 est une version de test.** Elle est utilisée au quotidien, mais attendez-vous à quelques aspérités. La version stable est prévue sous le numéro 1.0.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/language-fr-dark.webp">
  <img src="../images/0.6.0/language-fr-light.webp" alt="Moniteur réseau : connexions en direct par app, avec le graphique au-dessus et, à côté, la règle qui a décidé de la connexion sélectionnée">
</picture>

## La carte est un globe

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/map-dark.webp">
  <img src="../images/0.6.0/map-light.webp" alt="La carte sous forme de globe avec les connexions vers les États-Unis sélectionnées, une chronologie en dessous et les pays à côté">
</picture>

Dessiné par eNGF lui-même, sans service de cartographie derrière. Faites-le tourner, zoomez jusqu’à une ville ou déroulez-le en carte plane. L’épaisseur des lignes correspond aux données qu’elles ont transportées, et une lumière parcourt celles qui sont utilisées en ce moment. **Relire** rejoue les dernières heures ou les derniers jours, et chaque pays peut être suivi seul ou bloqué.

<details>
<summary>La carte plane</summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/map-flat-dark.webp">
  <img src="../images/0.6.0/map-flat-light.webp" alt="Les mêmes connexions sur une carte du monde plane">
</picture>

</details>

## Un graphe de qui parle à qui

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/traffic-graph-all-dark.webp">
  <img src="../images/0.6.0/traffic-graph-all-light.webp" alt="Graphe du trafic avec ce Mac au centre, les appareils du réseau local d’un côté et les apps avec leurs serveurs de l’autre">
</picture>

Votre réseau local d’un côté, Internet de l’autre, ou chacun séparément. Groupez par app, pays, réseau ou type de trafic, ouvrez un groupe d’un clic et créez une règle depuis n’importe quel point.

<details>
<summary>Le réseau local autour de son routeur</summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/traffic-graph-lan-dark.webp">
  <img src="../images/0.6.0/traffic-graph-lan-light.webp" alt="Graphe du trafic du réseau local : ordinateurs, téléphones, téléviseur, maison connectée, imprimantes et stockage autour du routeur">
</picture>

</details>

## Le trafic, et ce qu’il avait d’inhabituel

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/traffic-dark.webp">
  <img src="../images/0.6.0/traffic-light.webp" alt="Trafic avec le débit actuel, les totaux par rapport à la veille, un graphique avec des pics numérotés et le flux des apps vers les sites">
</picture>

Le débit actuel par rapport au pic, les totaux par rapport à la période précédente, les plus grands pics avec les programmes qui les ont causés, et le flux du programme au site en passant par le pays. Jusqu’à 12 mois d’historique.

## Demande quand aucune règle ne correspond

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/alert-dark.webp">
  <img src="../images/0.6.0/alert-light.webp" width="420" alt="Une demande de connexion : Code peut-il se connecter à GitHub ? Avec une suggestion apprise des règles">
</picture>

La connexion attend votre réponse : une seule fois, pendant un moment ou définitivement. La demande montre le programme et sa signature, le serveur, son réseau et son pays, et ce que suggèrent vos propres règles. Un clic suffit pour demander à AbuseIPDB, VirusTotal et d’autres, ou à votre propre modèle d’IA, sur votre Mac si vous le souhaitez.

## Règles

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/rules-dark.webp">
  <img src="../images/0.6.0/rules-light.webp" alt="Règles par app avec les correspondances et le trafic, et l’inspecteur d’une règle">
</picture>

La règle la plus spécifique l’emporte, ou bien l’ordre va de haut en bas comme sur les pare-feu réseau. **Aperçu de l’impact** montre ce qu’une règle changerait avant de l’enregistrer, et les modifications risquées sont annulées si vous ne les conservez pas. Blocage hors VPN, profils qui changent selon le réseau, listes de blocage pouvant suivre les alias DNS, routage via une interface ou un proxy, et importation depuis Little Snitch, LuLu et OpenSnitch. Les règles continuent de s’appliquer lorsque l’app est fermée, et vous choisissez si les connexions inconnues sont alors autorisées ou bloquées.

## Failles connues dans vos programmes

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/flaws-dark.webp">
  <img src="../images/0.6.0/flaws-light.webp" alt="Moniteur réseau avec le nombre de failles connues à côté de Python, et sa version, sa prise en charge et ses failles dans les détails">
</picture>

La version d’un programme qui se connecte ou écoute, la durée de sa prise en charge et ses failles connues, les plus graves d’abord. Python, Node.js, OpenSSL et curl sont comparés sur votre Mac à des listes publiques ; pour tout autre programme, **Vérifier en ligne** pose la question à NVD et OSV, seulement quand vous cliquez dessus. Les listes sont désactivées tant que vous ne les activez pas.

## Détections

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/detections-dark.webp">
  <img src="../images/0.6.0/detections-light.webp" alt="Détections avec leur priorité et ce que chacune peut bloquer, et ce qu’a trouvé celle qui est sélectionnée">
</picture>

Plus de 40 détections, des connexions régulières (beacon) et tunnels DNS aux envois inhabituels, nouveaux ports en écoute, clés API envoyées en clair et protocoles industriels, associées aux techniques ATT&CK et réunies en incidents. Chacune peut notifier, bloquer ou être envoyée à syslog. Des règles de style Suricata et Snort s’exécutent sur les connexions en direct (un sous-ensemble). Rien n’est déchiffré.

## Les apps d’IA peuvent demander, vous décidez

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.1/ai-question-dark.webp">
  <img src="../images/0.6.1/ai-question-light.webp" width="420" alt="eNGF demande si une modification proposée par une app d’IA peut être effectuée">
</picture>

Avec le serveur MCP intégré à `engfctl`, Claude Desktop, Claude Code et d’autres apps d’IA peuvent lire l’état, les règles, le journal et les détections, et proposer des modifications. Chaque modification attend votre clic dans eNGF. Il n’ouvre aucun port et est désactivé par défaut ([configuration](../MCP.md)).

L’IA présente sur votre Mac est surveillée elle aussi : **Modèles locaux** montre ce qu’Ollama, LM Studio et d’autres, ainsi que les programmes qu’ils ont lancés, ont envoyé sur Internet, et le bloque avec un seul interrupteur. eNGF nomme aussi les serveurs MCP utilisés par vos outils et ce qui est risqué dans leurs réglages.

## Barre des menus

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/menu-bar-panel-dark.webp">
  <img src="../images/0.6.0/menu-bar-panel-light.webp" alt="Le panneau de la barre des menus : la disposition standard, une autre avec des sections et widgets choisis, et l’éditeur de widgets">
</picture>

Un panneau que vous organisez vous-même, et un élément qui affiche le débit, une courbe, une jauge ou seulement une icône. [Toutes ses apparences](../FEATURES.md#menu-bar).

## Autres fenêtres

<details>
<summary>Journaux</summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/logs-dark.webp">
  <img src="../images/0.6.0/logs-light.webp" alt="La fenêtre Journaux avec les connexions les plus récentes et la règle qui a décidé de chacune">
</picture>

</details>

<details>
<summary>Vue d’ensemble de la configuration</summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/configuration-overview-dark.webp">
  <img src="../images/0.6.0/configuration-overview-light.webp" alt="Vue d’ensemble de la configuration avec le filtrage, la détection, le DNS et le contrôle du trafic">
</picture>

</details>

<details>
<summary>Profils</summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/profiles-dark.webp">
  <img src="../images/0.6.0/profiles-light.webp" alt="Le profil Maison avec son comportement et le changement automatique">
</picture>

</details>

<details>
<summary>Réglages : Général, Protection et Alertes</summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.1/settings-general-dark.webp">
  <img src="../images/0.6.1/settings-general-light.webp" width="620" alt="Réglages, Général, avec les options de la barre des menus">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.1/settings-protection-dark.webp">
  <img src="../images/0.6.1/settings-protection-light.webp" width="620" alt="Réglages, Protection">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/settings-alerts-dark.webp">
  <img src="../images/0.6.0/settings-alerts-light.webp" width="620" alt="Réglages, Alertes">
</picture>

</details>

Les fenêtres montrent les données d’un vrai Mac, réduites à des programmes et serveurs bien connus. Les appareils du réseau local et le trafic de la barre des menus sont inventés. Les images suivent votre apparence claire ou sombre.

Également dans l’app : protection DNS avec DoT, DoH et DoQ, captures de paquets, profils du fichier hosts, appareils du réseau local, outils réseau, rapports PDF, widgets du bureau, synchronisation chiffrée entre Mac et la ligne de commande `engfctl`. Voir [toutes les fonctions](../FEATURES.md).

## Rapide

Le moteur de règles, le comptage du trafic, la recherche, les listes de blocage, les détecteurs et les analyseurs syntaxiques sont en Rust, sans aucune crate tierce.

| | 0.2.1 | 0.3.0 |
|---|---|---|
| Décision sur une connexion, 1 600 règles | 47 µs | 3 µs |
| Chargement de 572 000 entrées de liste de blocage | 1,9 s | 0,3 s |
| Moniteur réseau, une semaine chargée ouverte | 16 % d’un cœur de processeur | 2,5 % |
| Ouverture d’une capture de 50 MB | 1,1 s | 0,06 s |

Mesuré sur un seul Mac pendant le développement.

## eNGF par rapport aux autres

| | eNGF | Little Snitch | LuLu | Egron |
|---|---|---|---|---|
| Code source | AGPL-3.0-or-later | Commercial | GPL-3.0 | AGPL-3.0-or-later |
| Prix | Gratuit, dons | Payant | Gratuit | Gratuit, certaines fonctions payantes en une fois |
| Connexions entrantes | Oui | Oui | Non | Oui |
| Règles par pays | Oui | Non | Non | Oui |
| Vérifications de réputation et verdict de l’IA dans la demande de connexion | Oui | IA via le fabricant (fonction payante) | VirusTotal dans le navigateur | Non |
| IA sur votre propre Mac | Oui | Non | Non | Non |
| Ordre des règles de haut en bas | Facultatif | Non | Non | Non |
| DNS chiffré | DoT, DoH, DoQ | DoT, DoH, DoQ | Non | DoT, DoH, DoQ |
| Gère le fichier hosts | Oui | Non indiqué | Non | Non |
| Groupes de règles par abonnement | Règles de blocage et listes | Oui | Non | Oui (fonction payante) |
| Failles connues (CVE) des programmes | Oui | Non indiqué | Non | Non |
| Connexions inconnues lorsque l’app est fermée | Autorisées, ou bloquées si vous le choisissez | Bloquées pendant une mise à jour de macOS ; sinon non indiqué | Autorisées | Autorisées, ou bloquées si vous le choisissez |
| Les listes de blocage suivent les alias DNS | Oui (désactivé par défaut) | Non indiqué | Non | Non |
| Serveur pour les apps d’IA (MCP) | Oui (désactivé par défaut) | Non indiqué | Non | Non |

D’après les pages de chaque projet et le code source ouvert en décembre 2026, et non d’après des tests. La [comparaison complète](COMPARISON.fr.md) couvre douze outils et énumère ce qu’eNGF n’a pas.

## Installation

eNGF fonctionne sous macOS 15 ou version ultérieure, sur les Mac avec puce Apple et avec processeur Intel, à partir du même téléchargement. **Intel : compilé, mais non testé sur un vrai Mac.** Si vous en utilisez un, [signalez](https://github.com/usenetj23/engf/issues) ce qui fonctionne et ce qui ne fonctionne pas.

1. Téléchargez l’image disque depuis la [dernière version](https://github.com/usenetj23/engf/releases/latest) et faites glisser **eNGF** dans **Applications**. macOS n’exécute le filtre que depuis cet emplacement.
2. Ouvrez l’app et autorisez l’extension dans **Réglages Système › Général › Ouverture et extensions › Extensions du réseau**, puis autorisez le filtre de contenu.

Jusque-là, eNGF ne fait que surveiller et ne peut pas bloquer. Il se met à jour lui-même. Pour le supprimer, choisissez **Désinstaller eNGF…** dans le menu eNGF ([à la main](../../UNINSTALL.md)).

Pour le compiler vous-même, il vous faut Xcode, Rust et une équipe de développement Apple disposant de la capacité Network Extension : voir [CONTRIBUTING.md](../../CONTRIBUTING.md).

### Vérifier votre téléchargement

```bash
gh release verify-asset v0.6.1 eNGF-0.6.1.dmg -R usenetj23/engf
shasum -a 256 eNGF-0.6.1.dmg
spctl -a -vv /Applications/eNGF.app
codesign -dv /Applications/eNGF.app 2>&1 | grep TeamIdentifier
```

La somme de contrôle se trouve dans la version publiée. Une version officielle affiche `source=Notarized Developer ID` et `TeamIdentifier=2A2899WYBX`.

## Confidentialité

Les règles, l’historique et les réglages restent sur votre Mac. eNGF recherche ses propres mises à jour une fois par jour, ce que vous pouvez désactiver, et ne se connecte ailleurs que pour ce que vous activez ou lancez. [docs/PRIVACY.md](../PRIVACY.md) énumère chaque connexion possible et ce que reçoit chaque destinataire.

## Soutenir et contribuer

eNGF est gratuit et chaque fonction marche sans payer. Si vous voulez le soutenir : [GitHub Sponsors](https://github.com/sponsors/usenetj23).

Voir [CONTRIBUTING.md](../../CONTRIBUTING.md) et le [code de conduite](../../CODE_OF_CONDUCT.md). Signalez les problèmes de sécurité en privé, comme décrit dans [SECURITY.md](../../SECURITY.md). [docs/RULES.md](../RULES.md) explique comment les règles sont évaluées.

## Crédits et licence

eNGF est issu d’[Egron](https://github.com/Azzurriii/egron) et utilise des détecteurs réécrits à partir de [Wiretap](https://github.com/aixisstudio/Wiretap). Géolocalisation IP et réseaux par [DB-IP](https://db-ip.com) (CC BY 4.0). L’aspect du globe s’inspire d’[Orbite](https://github.com/MatisMLDR/Orbite). [NOTICE.md](../../NOTICE.md) nomme tout le code et toutes les données provenant de tiers.

[GNU Affero General Public License v3.0 ou ultérieure](../../LICENSE). Voir [TRADEMARKS.md](../../TRADEMARKS.md) au sujet du nom et de l’icône.
