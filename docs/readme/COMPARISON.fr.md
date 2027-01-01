# eNGF et les autres outils

[English](../COMPARISON.md) | [Deutsch](COMPARISON.de.md) | [Español](COMPARISON.es.md) | Français | [Italiano](COMPARISON.it.md) | [Polski](COMPARISON.pl.md) | [简体中文](COMPARISON.zh-Hans.md)

Ceci est une traduction, seule la [version anglaise](../COMPARISON.md) fait foi.

Ce que peuvent faire eNGF et d’autres moniteurs réseau et pare-feu, fonction par fonction.

**À lire d’abord.** Les informations sur les autres produits viennent de leurs propres sites web, README et documentations, lus le 26 décembre 2026 (Egron le 28 décembre), et pour les produits open source également de leur code source : un « Non » peut y reposer sur le seul code. Le 31 décembre 2026, les versions et les prix des douze ont été vérifiés à nouveau. Egron et Wiretap avaient de nouvelles versions, et les lignes concernées ont été mises à jour. Quatre lignes ont été ajoutées ce jour-là : les connexions inconnues lorsque l’app est fermée, les alias DNS, les avertissements sur un comportement inhabituel et un serveur pour les apps d’IA. Aucun de ces produits n’a été installé ni testé pour cette page. « Non indiqué » signifie que les sources lues n’en disent rien, et non que la fonction est absente. Les produits changent vite : vérifiez la source avant de vous fier à une ligne. Cette page a été écrite par le projet eNGF, lisez-la donc en gardant ce parti pris à l’esprit.

| Produit | Version lue | Source |
|---|---|---|
| eNGF | 0.6.1 | [README](README.fr.md), [fonctions](../FEATURES.md) |
| [Egron](https://github.com/Azzurriii/egron) | 1.9.4 | README, documentation, page des prix, tickets, code source |
| [Little Snitch](https://obdev.at/products/littlesnitch/index.html) | 7 (7 décembre 2026) | pages du produit, de commande et des notes de version, aide |
| [LuLu](https://objective-see.org/products/lulu.html) | 4.6.0 | page du produit, README, notes de version, code source |
| [FreeFirewall](https://github.com/isaaclins/freefirewall) (FreeSnitch avant la version 1.6.0) | 1.6.0 | README, notes de version, guide de la ligne de commande, code source |
| [Argus](https://github.com/ceesco53/Argus) | 1.1.6 | README, documentation, code source |
| [Wiretap](https://github.com/aixisstudio/Wiretap) | 1.10.2 | README, documentation, code source |
| [PureFence](https://github.com/momenbasel/purefence) | 0.2.4 | README, code source |
| [Outbound](https://outboundfirewall.com/features/) | 2.0.2 | fonctions, journal des modifications, aide, ses pages de comparaison |
| [Radio Silence](https://radiosilenceapp.com/) | 3.4 | page d’accueil, FAQ, aide, licence, notes de version |
| [TripMode](https://tripmode.ch/) | 3.2.6 | page d’accueil, assistance, page du Mac App Store |
| [Vallum](https://www.vallumfirewall.com/) | 6.0.1 | page du produit, notes de version, aide en ligne (écrite pour Vallum 4) |
| [Murus](https://murusfirewall.com/murus/) | 3.0.1 | pages du produit, des fonctions, des notes de version et de comparaison |

## Généralités

| | eNGF | Egron | Little Snitch | LuLu | FreeFirewall | Argus | Wiretap | PureFence |
|---|---|---|---|---|---|---|---|---|
| Code source | AGPL-3.0-or-later | AGPL-3.0-or-later | Commercial | GPL-3.0 | MIT | MIT | AGPL-3.0 | MIT |
| Prix | Gratuit, dons | Gratuit, certaines fonctions pour 14,99 $ en une fois, jusqu’à 5 Mac (19,99 $ à partir du 1er janvier 2027) | 59 € en une fois pour une licence (prix de sa carte cadeau), essai de 30 jours ; sans licence, le filtre fonctionne 3 heures à la fois | Gratuit | Gratuit | Gratuit | Gratuit | Gratuit |
| Usage commercial | Oui | Oui | Oui, sauf la licence familiale | Oui | Oui | Oui | Oui | Oui |
| Système | macOS 15+ | macOS 15+ | macOS 15.4+ | macOS 10.15+ | macOS 13+ | macOS 15+ | macOS (puce Apple), Windows, Linux | macOS 13+ |
| Langues de l’interface | 7 : anglais, chinois (simplifié), français, allemand, italien, polonais, espagnol | 12 | Non indiqué | 13 | Anglais, russe | Anglais | 9 | Anglais |

Outils payants :

| | eNGF | Outbound | Radio Silence | TripMode | Vallum | Murus |
|---|---|---|---|---|---|---|
| Code source | AGPL-3.0-or-later | Commercial, fermé | Commercial | Commercial | Commercial | Commercial |
| Prix | Gratuit, dons | 29 $ en une fois pour 2 Mac, essai de 7 jours | 9 $ en une fois, essai de 24 heures | Mode gratuit avec la surveillance en direct seulement ; abonnement ou achat à vie, essai de 7 jours, aussi dans Setapp | 15 $, cinq licences 20 $, essai de 15 jours | Gratuit pour un usage non commercial avec moins de fonctions, versions payantes à 10 $ et 25 $ (offres familiales à partir de 15 $) |
| Usage commercial | Oui | Oui, sauf la licence familiale (un foyer) | Non indiqué ; la licence parle d’usage personnel, 49 $ couvrent toute une équipe | Non indiqué ; la licence parle d’usage personnel | Non indiqué ; les offres familiales de ses lots sont réservées à un usage non commercial | Versions payantes seulement, sauf les offres familiales |
| Système | macOS 15+ | macOS 14+ | macOS 10.15+ | macOS 11+ | macOS 14.6+ | macOS 14.6+ |
| Langues de l’interface | 7 : anglais, chinois (simplifié), français, allemand, italien, polonais, espagnol | Anglais, allemand, français, japonais | Non indiqué | Anglais, français | Anglais, italien, espagnol | Non indiqué |

« Fonction payante » signifie que la version gratuite du produit ne l’inclut pas. Dans Egron, il s’agit de l’utilisation de plus d’un profil, du changement de profil selon le réseau, des listes de blocage autres que celle intégrée, des groupes d’apps, des règles selon un calendrier, de l’importation, de l’exportation et de l’abonnement à des règles, ainsi que de l’exportation du trafic. Compiler Egron depuis son code source les déverrouille. Ce que le mode gratuit de TripMode laisse de côté est tiré d’une note de version de 2021, la dernière page trouvée qui l’indique.

## Filtrage et règles

| | eNGF | Egron | Little Snitch | LuLu | FreeFirewall | Argus | Wiretap | PureFence |
|---|---|---|---|---|---|---|---|---|
| Bloque par app sous macOS | Oui | Oui | Oui | Oui | Oui, dans la version pare-feu | Oui | Non, `pf` ne peut pas cibler un processus | Non, les règles `pf` couvrent tout le Mac |
| Connexions entrantes | Oui | Oui | Oui | Non, sortantes seulement | Oui | Oui | Non, ses règles sous macOS bloquent le trafic sortant | Non, ses règles sont faites pour les connexions sortantes |
| Retient une nouvelle connexion et demande | Oui ; bloquée après 2 minutes sans réponse, ou selon votre choix | Oui ; bloquée après 2 minutes sans réponse | Oui | Oui | Oui ; autorisée après 60 secondes sans réponse | Oui | Linux seulement | Seulement les requêtes DNS envoyées à son proxy DNS |
| Connexions inconnues lorsque l’app est fermée | Autorisées, ou bloquées si vous le choisissez | Autorisées, ou bloquées si vous le choisissez | Bloquées pendant une mise à jour de macOS ; sinon non indiqué | Autorisées, avec création d’une règle à examiner plus tard | Autorisées | Autorisées, ou bloquées si vous le choisissez | Ne demande pas sous macOS | Ne demande pas pour les connexions ; son proxy DNS autorise les requêtes pour lesquelles il demanderait, ou les refuse dans son mode « Silent Deny » |
| Règles par pays | Oui | Oui | Non | Non | Non | Non | Seulement une règle d’alerte qui bloque ensuite l’adresse vue | Non |
| Règles temporaires | Oui | Oui | Oui | Oui | Oui | Oui | Non ; une réponse pour une seule connexion, sous Linux uniquement | Aucun moyen d’en créer une dans la version 0.2.4 ; sa demande propose une seule fois ou définitivement |
| Profils qui changent automatiquement | Selon le réseau (nom du Wi-Fi, ou sous-réseau et routeur), Ethernet, le partage de connexion d’un téléphone, l’état du VPN, un calendrier, les données du jour ou pendant les appels | Selon le nom du Wi-Fi ou Ethernet (fonction payante) | Selon le réseau (Wi-Fi, Ethernet ou VPN) | Non, changement à la main | Selon le réseau (routeur) | Selon le réseau | Selon le réseau (nom du Wi-Fi ou routeur) | Non, seul « Default » est appliqué |
| Listes de blocage | Oui | Une liste de traqueurs intégrée ; d’autres par abonnement ou importation (fonction payante) | Oui | Une liste de blocage et une liste d’autorisation par profil | Noms via son proxy DNS, adresses issues de flux de données via `pf`, les deux avec « Enforcement » activé (désactivé par défaut) | Oui, pour chaque app ou pour les navigateurs seulement | Noms via son proxy DNS, flux de données d’adresses et de domaines | Listes intégrées, via son proxy DNS expérimental |
| Les listes de blocage suivent les alias DNS (CNAME) | Oui, au choix (désactivé par défaut) | Non | Non indiqué | Non | Oui, dans son proxy DNS, avec « Enforcement » activé | Non | Non | Non |
| Règles dans un ordre de haut en bas, comme sur les pare-feu réseau | Facultatif | Non, la plus spécifique l’emporte | Non, par préséance | Non, la plus spécifique l’emporte | Par numéro de priorité | Non, par préséance | Non indiqué | Par numéro de priorité |
| Groupes de règles par abonnement | Oui, règles de blocage et listes seulement | Oui (fonction payante) | Oui | Non, seulement ses listes | Non | Oui | Non indiqué | Non |
| Importe `.lsrules` | Règles et listes, ainsi que les règles de LuLu et OpenSnitch | Oui, ainsi que les règles de LuLu (fonction payante) | Son propre format | Non, son propre format | Non, son propre format | Oui, et l’exporte | Non indiqué ; listes d’hôtes, de domaines et d’adresses IP, règles Sigma pour les alertes | Non, l’importation n’est pas implémentée |
| Limites de données ou de débit par app | Limite quotidienne de données qui avertit, puis bloque ; limite de débit pour TCP et QUIC, autre UDP au choix | Non | Non indiqué | Non | Non | Un avertissement sur les données quotidiennes, rien n’est bloqué | Linux seulement, par destination | Non indiqué |
| Règles pour un programme et tout ce qu’il lance | Oui | Non | Programmes auxiliaires qui se connectent pour son compte | Oui | Non | Programmes auxiliaires dans le lot de l’app elle-même, et WebKit | Non indiqué | Non indiqué |
| Envoie une app par une route choisie | Interface, proxy SOCKS5 ou HTTP (TCP seulement), ou un autre serveur | Non | Non indiqué | Non | Non | Non indiqué | Non indiqué | Non indiqué |

Outils payants :

| | eNGF | Outbound | Radio Silence | TripMode | Vallum | Murus |
|---|---|---|---|---|---|---|
| Bloque par app sous macOS | Oui | Oui | Oui, apps entières | Oui, apps entières, tant que c’est activé (fonction payante) | Oui | Non, les règles `pf` couvrent tout le Mac |
| Connexions entrantes | Oui | Oui | Affichées dans sa liste ; leur blocage n’est pas indiqué | Non indiqué | Oui | Oui ; le filtrage sortant est une fonction payante |
| Retient une nouvelle connexion et demande | Oui ; bloquée après 2 minutes sans réponse, ou selon votre choix | Oui, dans son mode « Ask » ; une nouvelle installation commence en « Learn » | Non, aucune fenêtre surgissante | Non indiqué ; les nouvelles apps sont bloquées, ou autorisées au choix | Oui, pour les règles de demande | Non indiqué ; il peut notifier quand une connexion choisie passe ou est bloquée |
| Connexions inconnues lorsque l’app est fermée | Autorisées, ou bloquées si vous le choisissez | Dans son mode « Ask », comme pour une demande sans réponse (autorisées au départ), ou selon votre choix ; les programmes qu’il ne peut pas identifier sont bloqués | Ne demande pas ; sa liste de blocage reste active | Non indiqué | Autorisées, son filtre est désactivé dès que l’app est quittée (aide de Vallum 4) | Non indiqué |
| Règles par pays | Oui | Oui | Non indiqué | Non indiqué | Non indiqué | Oui (fonction payante) |
| Règles temporaires | Oui | Oui | Non indiqué | Non indiqué | Oui | Non indiqué |
| Profils qui changent automatiquement | Selon le réseau (nom du Wi-Fi, ou sous-réseau et routeur), Ethernet, le partage de connexion d’un téléphone, l’état du VPN, un calendrier, les données du jour ou pendant les appels | Selon le réseau (routeur), le serveur VPN ou le mode de concentration | Non indiqué | Selon le réseau, le partage de connexion d’un téléphone ou un calendrier (fonction payante) | Non, les règles ont à la place des conditions de Wi-Fi et d’interface | Non indiqué ; configurations enregistrées, à changer à la main |
| Listes de blocage | Oui | Oui | Non indiqué | Non indiqué | Non indiqué ; groupes personnels d’adresses et de noms. Le blocage des publicités est une app payante distincte | Listes de blocage par abonnement (fonction payante) |
| Les listes de blocage suivent les alias DNS (CNAME) | Oui, au choix (désactivé par défaut) | Non indiqué | Non indiqué | Non indiqué | Non indiqué | Non indiqué |
| Règles dans un ordre de haut en bas, comme sur les pare-feu réseau | Facultatif | Non, la plus spécifique l’emporte | Non indiqué | Non indiqué | Oui, dernière correspondance ou première règle « quick » | Oui, l’ordre de `pf` ; les jeux de règles personnels sont une fonction payante |
| Groupes de règles par abonnement | Oui, règles de blocage et listes seulement | Oui, les règles d’autorisation attendent votre approbation | Non indiqué | Non indiqué | Non indiqué | Non indiqué |
| Importe `.lsrules` | Règles et listes, ainsi que les règles de LuLu et OpenSnitch | Oui, et l’exporte ; également les règles de LuLu, et les règles de blocage d’OpenSnitch et de Portmaster | Non indiqué | Non indiqué | Non indiqué | Non indiqué |
| Limites de données ou de débit par app | Limite quotidienne de données qui avertit, puis bloque ; limite de débit pour TCP et QUIC, autre UDP au choix | Limite quotidienne de données qui avertit, puis peut bloquer ; limite de débit pour TCP (QUIC se replie sur TCP) | Non indiqué | Limites de données qui avertissent, puis bloquent, pour tout le trafic (fonction payante) | Limites de bande passante, dans une app distincte | Limites de bande passante par service ou par règle, pas par app |
| Règles pour un programme et tout ce qu’il lance | Oui | Non indiqué ; une règle peut nommer le programme auxiliaire par lequel passe une connexion | Oui, les processus enfants d’une app bloquée | Non indiqué | Programmes auxiliaires qui se connectent pour son compte | Non indiqué |
| Envoie une app par une route choisie | Interface, proxy SOCKS5 ou HTTP (TCP seulement), ou un autre serveur | Non indiqué | Non indiqué | Non indiqué | Non indiqué | Non indiqué |

## Voir et enquêter

| | eNGF | Egron | Little Snitch | LuLu | FreeFirewall | Argus | Wiretap | PureFence |
|---|---|---|---|---|---|---|---|---|
| Carte du monde | Un globe ou une carte plane, hors ligne, avec relecture | Oui | Oui | Non indiqué | Oui | Oui, par pays d’enregistrement | Oui | Affichée sous macOS 14+, sans géolocalisation dans la version 0.2.4 |
| Historique du trafic | 12 mois | 12 mois | 12 mois | Aucun graphique ; connexions bloquées dans le journal système | 12 mois par jour, 14 jours en détail | 30 jours par heure, rapport hebdomadaire | Chronologie jusqu’à 60 minutes ; 24 heures conservées, réglable | Courbe sur cinq minutes, les 5 000 dernières connexions |
| Vérifications de réputation | AbuseIPDB, OTX, VirusTotal, OpenCTI, Shodan, Censys, urlscan.io, Tranco, OpenHash | Non ; affiche le propriétaire du réseau | Non indiqué ; affiche le propriétaire du réseau | VirusTotal dans le navigateur | Non ; affiche le propriétaire du réseau, RDAP d’un clic | Non ; indices tirés de listes de blocage téléchargées | AbuseIPDB, OTX ou VirusTotal avec votre clé ; flux de menaces | Non indiqué |
| Failles connues (CVE) des programmes qui se connectent | Python, Node.js, OpenSSL et curl sur votre Mac ; tout autre programme auprès de NVD et OSV d’un clic | Non | Non indiqué | Non | Non | Non indiqué | Non indiqué | Non indiqué |
| Avertit d’un comportement inhabituel des programmes | Connexions régulières (beacon), envois inhabituels, balayages de ports, nouveaux ports en écoute, clés en clair et plus encore | Non | Non indiqué | Non | Non | Utilisation quotidienne des données | Connexions régulières (beacon), envois, balayages de ports, clés en clair et plus encore | Non |
| Aide de l’IA | Explication et verdict, votre fournisseur ou sur l’appareil | Non | Research Assistant, via le serveur du fabricant et un fournisseur d’IA externe (fonction payante) | Non | Non | Non indiqué | Explications des alertes par un modèle local | Non indiqué |
| Capture de paquets | Capture et analyseur | Non | Un seul programme, vers `.pcap`, depuis la ligne de commande | Non | Non | Exportation vers `.pcap` | Capture et inspection, paquets récents vers `.pcap` | Non indiqué |
| DNS chiffré | DoT, DoH, DoQ (voir les limites) | DoH, DoT, DoQ | DoH, DoT, DoQ | Non | DoH, via son proxy DNS | Non indiqué | DoH, via son proxy DNS | DoH, pour les programmes que vous dirigez vers son proxy expérimental |
| IA qui reste sur votre Mac | Apple sur l’appareil (macOS 26), Ollama, votre propre serveur | Non | Non, son assistant utilise le serveur du fabricant | Non | Non | Non indiqué | Ollama, ou votre propre fichier de modèle | Non indiqué |
| Gère le fichier hosts | Des versions entre lesquelles vous changez | Non | Non indiqué | Non | Non | Non indiqué | Seulement ses propres entrées de blocage | Non indiqué |
| Actions pour l’app Raccourcis | Oui | Non | Non indiqué | Non | Non | Oui | Non indiqué | Non indiqué |
| Désinstallation depuis l’app | Oui | Oui | Oui | Oui | Oui | Supprime son filtre réseau ; pour l’app elle-même, non indiqué | Non indiqué | Supprime son programme auxiliaire, l’app via Homebrew |
| Liste les appareils de votre réseau | Oui, avec un balayage que vous lancez | Non | Non indiqué | Non indiqué | Non | Non indiqué | Oui, d’après la table ARP | Non indiqué |
| Demande à l’IA affichée avant son envoi | Oui, sauf si vous le désactivez | Pas d’IA | Oui | Pas d’IA | Pas d’IA | Non indiqué | Non indiqué | Non indiqué |
| Serveur pour les apps d’IA (MCP) | Oui, désactivé par défaut ; chaque modification attend votre clic | Non | Non indiqué | Non | Non | Non | Non ; il vérifie les réglages des serveurs MCP que vous utilisez | Non |
| Ligne de commande | `engfctl`, dans l’app | `egron`, dans l’app | Oui | Seulement installer, mettre à niveau, désinstaller et quitter | `freefirewall`, dans l’app | `argus`, dans l’app | `wiretap` démarre le serveur, le reste via son API | Non indiqué |
| Contrôle les programmes qui capturent des paquets (`/dev/bpf`) | Les signale ou les bloque (désactivé par défaut) | Non | Oui, par des règles | Non | Non | Avertit | Non indiqué | Non indiqué |
| Gestion par une organisation (MDM) | Mode, règles, verrouillage des réglages | Non indiqué | Oui | Non indiqué | Non indiqué | Non indiqué | Non indiqué | Non indiqué |

Outils payants :

| | eNGF | Outbound | Radio Silence | TripMode | Vallum | Murus |
|---|---|---|---|---|---|---|
| Carte du monde | Un globe ou une carte plane, hors ligne, avec relecture | Oui, également un globe en 3D | Non indiqué | Non indiqué | Aucune carte indiquée ; affiche la localisation des adresses | Non indiqué |
| Historique du trafic | 12 mois | Graphiques jusqu’à 1 an, totaux horaires sans limite ; connexions individuelles jusqu’à 30 jours | Non indiqué ; affiche les connexions en temps réel | Rapports par session, jour, semaine et mois, par app (fonction payante) | Non indiqué ; affiche les connexions actuelles | Journal de `pf` dans une base de données ; les connexions sortantes sont une fonction payante |
| Vérifications de réputation | AbuseIPDB, OTX, VirusTotal, OpenCTI, Shodan, Censys, urlscan.io, Tranco, OpenHash | Non indiqué | Non indiqué | Non indiqué | Non indiqué | Non indiqué |
| Failles connues (CVE) des programmes qui se connectent | Python, Node.js, OpenSSL et curl sur votre Mac ; tout autre programme auprès de NVD et OSV d’un clic | Non indiqué | Non indiqué | Non indiqué | Non indiqué | Non indiqué |
| Avertit d’un comportement inhabituel des programmes | Connexions régulières (beacon), envois inhabituels, balayages de ports, nouveaux ports en écoute, clés en clair et plus encore | Utilisation inhabituelle des données, nouveaux pays, nouveaux traqueurs | Non indiqué | Non indiqué | Non indiqué | Nouveaux ports en écoute |
| Aide de l’IA | Explication et verdict, votre fournisseur ou sur l’appareil | Explication et assistant, votre fournisseur, sur l’appareil ou un agent de programmation | Non indiqué | Non indiqué | Non indiqué | Non indiqué |
| Capture de paquets | Capture et analyseur | Prépare une commande Terminal pour un hôte, pas par app | Non indiqué | Non indiqué | Non indiqué | Non indiqué |
| DNS chiffré | DoT, DoH, DoQ (voir les limites) | DoH et DoT via macOS ; DoQ seulement via son proxy, qui ne fonctionne pas sous macOS 27 dans la version 2.0.2 | Non indiqué | Non indiqué | Non indiqué | Non indiqué |
| IA qui reste sur votre Mac | Apple sur l’appareil (macOS 26), Ollama, votre propre serveur | Apple sur l’appareil, un serveur local | Non indiqué | Non indiqué | Non indiqué | Non indiqué |
| Gère le fichier hosts | Des versions entre lesquelles vous changez | Non indiqué | Non indiqué | Non indiqué | Non indiqué | Signalée comme expérimentale lors de son ajout dans la version 2.0.1 |
| Actions pour l’app Raccourcis | Oui | Oui | Non indiqué | Oui, également AppleScript | Non indiqué | Non indiqué |
| Désinstallation depuis l’app | Oui | Oui | Non, placer dans la corbeille | Non indiqué ; sa page d’assistance dit de la placer dans la corbeille | Non, placer dans la corbeille | Non indiqué |
| Liste les appareils de votre réseau | Oui, avec un balayage que vous lancez | Non indiqué | Non indiqué | Non indiqué | Non indiqué | Non indiqué |
| Demande à l’IA affichée avant son envoi | Oui, sauf si vous le désactivez | Oui | Aucune IA indiquée | Aucune IA indiquée | Aucune IA indiquée | Aucune IA indiquée |
| Serveur pour les apps d’IA (MCP) | Oui, désactivé par défaut ; chaque modification attend votre clic | Oui ; les modifications de règles attendent votre approbation | Non indiqué | Non indiqué | Non indiqué | Non indiqué |
| Ligne de commande | `engfctl`, dans l’app | `outboundctl`, dans l’app | Non indiqué | Non indiqué | Non indiqué | Non indiqué |
| Contrôle les programmes qui capturent des paquets (`/dev/bpf`) | Les signale ou les bloque (désactivé par défaut) | Non | Non indiqué | Non indiqué | Non indiqué | Non indiqué |
| Gestion par une organisation (MDM) | Mode, règles, verrouillage des réglages | Oui, également un flux de règles signé | Non indiqué | Non indiqué | Non indiqué | Non indiqué |

## Fonctions qu’eNGF n’a pas

| Produit | Fonctions décrites qui manquent à eNGF |
|---|---|
| Little Snitch | Règles d’autorisation dans les groupes de règles par abonnement (eNGF n’accepte que les règles de blocage et les listes) ; jeux de règles distincts pour chaque utilisateur du Mac (une règle d’eNGF peut être limitée à un utilisateur) |
| LuLu | Protection contre son arrêt par d’autres programmes (au choix, macOS 27) ; une liste d’autorisation issue d’un fichier ou d’une adresse qui l’emporte sur les règles ; son interface en 13 langues ; macOS 10.15 à 14 |
| Egron | Un « Lockdown » qui arrête aussi les règles d’autorisation et le réseau local (le Blocage total d’eNGF conserve les deux) ; les règles d’autorisation dans les groupes de règles par abonnement et l’exportation de règles en `.lsrules` (deux fonctions payantes) ; son interface en 12 langues ; Apple Plans comme carte |
| FreeFirewall | Blocage avec `pf`, en dehors du filtre d’apps ; son interface en russe ; macOS 13 et 14 |
| Argus | Niveaux de blocage des publicités pour les navigateurs seuls (eNGF propose des listes de publicités de trois niveaux pour tout le Mac) ; vérification d’une page : il recharge la page et liste chaque serveur et ce qui l’a bloqué ; annulation en une étape de toute modification (eNGF annule les modifications des règles et des groupes, le reste via son historique de la configuration) ; règles d’autorisation dans les groupes de règles par abonnement ; exportation de règles en `.lsrules` ; commandes pour le centre de contrôle |
| Wiretap | Windows et Linux ; signalement des programmes qui détiennent des clés et envoient des données à un fournisseur d’IA ; exécution unique d’un programme sans aucun réseau ; une interface de programmation HTTP (eNGF a `engfctl` avec une sortie JSON) ; collecte des évènements de plusieurs ordinateurs ; son interface en 9 langues |
| PureFence | Blocage avec `pf`, en dehors du filtre d’apps ; macOS 13 et 14 |
| Outbound | Un flux de règles signé ; des règles d’autorisation dans les groupes de règles par abonnement qui attendent une approbation ; exportation de règles en `.lsrules` ; importation de règles de Portmaster ; filtres de concentration ; règles et apps dans Spotlight ; les réglages de télémétrie documentés par les développeurs, prêts à copier ; son interface en japonais ; macOS 14 |
| Radio Silence | macOS 10.15 à 14 |
| TripMode | AppleScript ; un mode privé qui cesse de consigner les domaines ; macOS 11 à 14 |
| Vallum | Le nom du Wi-Fi comme condition d’une seule règle (dans eNGF, un profil change selon ce nom et active des groupes de règles) ; macOS 14.6 |
| Murus | NAT et redirection de ports, port knocking et blocage des essais de mots de passe (fonctions payantes) ; limites de bande passante par service ; macOS 14.6 |

## Fonctions qui distinguent eNGF

- Depuis une demande de connexion, vous pouvez vérifier l’adresse auprès des services que vous avez configurés, demander un verdict à votre propre modèle d’IA et répondre.
- Des versions du fichier hosts, à changer depuis l’app.
- Les appareils de vos réseaux, avec fabricant, type et système, à côté des connexions vers eux.
- Les échanges observés entre les modèles d’IA qui s’exécutent sur ce Mac, ainsi que les programmes qu’ils ont lancés, et Internet et le réseau local, avec un interrupteur qui crée une règle de blocage ordinaire.
- Les failles connues des programmes qui se connectent ou écoutent, à côté de règles qui limitent un tel programme aux serveurs qu’il connaît.
- Des rapports sur les nouvelles apps après 1, 3 ou 7 jours, avec des règles créées à partir de vos choix.
- Les programmes qui lisent des mots de passe et des clés, ou qui chiffrent de nombreux fichiers, sont signalés et, si vous le voulez, arrêtés (désactivé par défaut, nécessite l’accès complet au disque).
- Capture, analyse de paquets et règles dans la même app que le pare-feu.
- Des vérifications de réputation auprès de services qui offrent un accès gratuit, à côté des explications par l’IA.
- Rien n’est vérifié en ligne tant que vous ne l’avez pas configuré ou n’avez pas cliqué ; seule la recherche quotidienne de mises à jour est activée dès le départ. Pas de compte, pas de données d’analyse, pas de serveur du fabricant.

## Limites actuelles d’eNGF

- L’interface est traduite en six langues, mais aucun locuteur natif ne l’a encore lue en entier. `engfctl`, les exportations et les journaux sont en anglais.
- Non testé sur un Mac avec processeur Intel, bien que l’app soit compilée pour celui-ci.
- eNGF est gratuit pour tout usage, mais deux des services auxquels il peut faire appel ne le sont pas : VirusTotal n’autorise pas son API gratuite dans les produits commerciaux ni dans les processus d’entreprise qui n’apportent aucun nouveau fichier, et Shodan vend l’usage commercial d’InternetDB.
- Un programme qui ferme trop tôt sa moitié d’une requête DNS sur TCP ne reçoit pas de réponse lorsque Protection DNS est activée (une limite de macOS).
- Les limites de débit couvrent TCP et QUIC. Le reste de l’UDP, comme les appels et les jeux, n’est ralenti que si vous le choisissez.
- Une limite quotidienne de données ne compte que pendant que l’app fonctionne ; un blocage déjà établi reste en vigueur sans elle.
- Les listes de blocage ne suivent les alias DNS que pour les requêtes qu’eNGF voit. Le DNS over HTTPS à l’intérieur d’un navigateur n’est pas vu.
- Si les connexions inconnues sont bloquées lorsqu’eNGF est fermé, les programmes sans règle restent hors ligne jusqu’à son ouverture.
- La synchronisation chiffrée des règles nécessite macOS 26.

Les pages de comparaison d’Outbound ont été écrites par son développeur ; les informations sur les autres outils ci-dessus viennent des pages de leurs fabricants.

Vous avez trouvé une erreur ? Corrigez la ligne et ajoutez un lien vers la page qui l’indique.
