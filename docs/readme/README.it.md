<p align="center">
  <img src="../../Resources/AppIcon.svg" width="112" height="112" alt="Logo di eNGF">
</p>

<h1 align="center">eNGF</h1>

<p align="center">
  <strong>Endpoint Next-Generation Firewall per macOS.</strong><br>
  Regole, prevenzione delle intrusioni, routing, DNS e incidenti, per il Mac su cui è in esecuzione.
</p>

<p align="center">
  <a href="https://github.com/usenetj23/engf/releases/latest">Scarica</a> |
  <a href="../FEATURES.md">Tutte le funzioni</a> |
  <a href="COMPARISON.it.md">Confronto</a> |
  <a href="../PRIVACY.md">Privacy</a>
</p>

<p align="center">
  <a href="../../README.md">English</a> |
  <a href="README.de.md">Deutsch</a> |
  <a href="README.es.md">Español</a> |
  <a href="README.fr.md">Français</a> |
  Italiano |
  <a href="README.pl.md">Polski</a> |
  <a href="README.zh-Hans.md">简体中文</a>
</p>

Questa è una traduzione. In caso di dubbio fa fede la [versione inglese](../../README.md).

<p align="center">
  <img src="../images/0.6.0/tour.webp" alt="Una visita a eNGF: regole, rilevamento delle intrusioni, incidenti, vulnerabilità note, il benchmark CIS, routing, la rete, il globo e i file con chiavi"><br>
  <a href="../images/0.6.0/tour.mp4?raw=true">Scarica il video</a> (MP4)
</p>

La maggior parte dei firewall per Mac risponde a una domanda: questa app può connettersi? eNGF funziona come un firewall di rete, ma per un singolo Mac. Applica regole alle connessioni in uscita e in entrata, cerca segni di intrusione e può bloccarli, controlla i percorsi e il DNS, e riunisce ciò che trova in incidenti. Vede anche ciò che un dispositivo di rete non può vedere: quale programma c’è dietro una connessione, che cosa lo ha avviato e, se lo attivi, quali file con password e chiavi ha letto.

Per macOS 15 o successivo. Le finestre sono native (SwiftUI e AppKit), il nucleo è scritto in Rust.

- **Gratis, con tutte le funzioni.** Nessun account, nessuna analisi dell’utilizzo, nessun server di eNGF. Le donazioni sono gradite.
- **Un sistema, non solo un filtro**: IDS e IPS con regole in stile Suricata e Snort, rilevamenti, incidenti con le tecniche MITRE ATT&CK, vulnerabilità note (CVE) per applicazione, una verifica di questo Mac secondo il benchmark CIS, routing con kill switch, protezione DNS, syslog e impostazioni gestite.
- **Regole precise quanto serve**: programma, sviluppatore, script, host, paese, porta, rete, VPN o orario.
- **Vede più degli indirizzi**: chi ha avviato un programma, quale regola ha deciso e perché, protocolli, tracker, connessioni periodiche (beacon) e scansioni.
- **Nella tua lingua**: inglese, cinese (semplificato), francese, tedesco, italiano, polacco e spagnolo, in ogni finestra, richiesta e report.
- **Offline di default**: la mappa, i paesi e i tracker sono nell’app. Le verifiche presso i servizi e l’IA sono disattivate finché non le configuri.
- **Limiti chiari**: protegge il Mac su cui è in esecuzione, non l’intera rete, e non decifra TLS. Molte delle protezioni più profonde sono disattivate finché non le attivi.

**La versione 0.6.1 è una versione di prova.** È in uso ogni giorno, ma aspettati qualche imperfezione. La versione stabile è prevista come 1.0.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/language-it-dark.webp">
  <img src="../images/0.6.0/language-it-light.webp" alt="Monitor di rete: connessioni in tempo reale per applicazione, con il grafico in alto e, accanto, la regola che ha deciso quella selezionata">
</picture>

## La mappa è un globo

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/map-dark.webp">
  <img src="../images/0.6.0/map-light.webp" alt="La mappa come globo con le connessioni verso gli Stati Uniti selezionate, una sequenza temporale in basso e i paesi accanto">
</picture>

Disegnata da eNGF stesso, senza alcun servizio di mappe alle spalle. Ruotala, ingrandiscila fino a una città o srotolala in una mappa piatta. Le linee sono spesse quanto i dati che hanno trasportato e una luce scorre lungo quelle in uso adesso. **Riproduci** mostra di nuovo le ultime ore o gli ultimi giorni, e ogni paese può essere seguito da solo o bloccato.

<details>
<summary>La mappa piatta</summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/map-flat-dark.webp">
  <img src="../images/0.6.0/map-flat-light.webp" alt="Le stesse connessioni su un planisfero piatto">
</picture>

</details>

## Un grafo di chi parla con chi

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/traffic-graph-all-dark.webp">
  <img src="../images/0.6.0/traffic-graph-all-light.webp" alt="Grafo del traffico con questo Mac al centro, i dispositivi della rete locale da un lato e le applicazioni con i loro server dall’altro">
</picture>

La rete locale da un lato, internet dall’altro, oppure ciascuna da sola. Raggruppa per applicazione, paese, rete o tipo di traffico, apri un gruppo con un clic e crea una regola da qualsiasi punto.

<details>
<summary>La rete locale attorno al suo router</summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/traffic-graph-lan-dark.webp">
  <img src="../images/0.6.0/traffic-graph-lan-light.webp" alt="Grafo del traffico della rete locale: computer, telefoni, TV, casa intelligente, stampanti e archiviazione attorno al router">
</picture>

</details>

## Il traffico e che cosa è stato insolito

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/traffic-dark.webp">
  <img src="../images/0.6.0/traffic-light.webp" alt="Traffico con la velocità attuale, i totali rispetto al giorno prima, un grafico con picchi numerati e il flusso dalle applicazioni ai siti">
</picture>

La velocità attuale rispetto al picco, i totali rispetto al periodo precedente, i picchi maggiori con i programmi che li hanno causati e il flusso dal programma al sito attraverso il paese. Fino a 12 mesi di cronologia.

## Chiede quando nessuna regola è adatta

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/alert-dark.webp">
  <img src="../images/0.6.0/alert-light.webp" width="420" alt="Una richiesta che chiede se Code può connettersi a GitHub, con un suggerimento appreso dalle regole">
</picture>

La connessione attende la tua risposta: una volta, per un po’ di tempo o per sempre. La richiesta mostra il programma e la sua firma, il server, la sua rete e il suo paese, e che cosa suggeriscono le tue regole. Con un clic si chiede ad AbuseIPDB, VirusTotal e altri, o al tuo modello IA, sul Mac se vuoi.

## Regole

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/rules-dark.webp">
  <img src="../images/0.6.0/rules-light.webp" alt="Regole per applicazione con corrispondenze e traffico, e l’inspector di una regola">
</picture>

Vince la regola più specifica, oppure si procede dall’alto in basso come nei firewall di rete. **Anteprima dell’impatto** mostra che cosa cambierebbe una regola prima di salvarla, e le modifiche rischiose vengono annullate se non le mantieni. Blocco senza VPN, profili che cambiano in base alla rete, liste di blocco che possono seguire gli alias DNS, routing tramite un’interfaccia o un proxy, e importazione da Little Snitch, LuLu e OpenSnitch. Le regole continuano ad applicarsi mentre l’app è chiusa, e scegli tu se in quel caso le connessioni sconosciute vengono consentite o bloccate.

## Vulnerabilità note nei tuoi programmi

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/flaws-dark.webp">
  <img src="../images/0.6.0/flaws-light.webp" alt="Monitor di rete con il numero di vulnerabilità note accanto a Python, e la sua versione, il supporto e le vulnerabilità nei dettagli">
</picture>

La versione di un programma che si connette o ascolta, per quanto tempo è supportata e le sue vulnerabilità note, le peggiori per prime. Python, Node.js, OpenSSL e curl vengono confrontati sul Mac con liste pubbliche; per qualsiasi altro programma, **Verifica online** chiede a NVD e OSV, solo quando fai clic. Le liste sono disattivate finché non le attivi.

## Rilevamenti

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/detections-dark.webp">
  <img src="../images/0.6.0/detections-light.webp" alt="Rilevamenti con la loro priorità e che cosa può bloccare ciascuno, e i risultati di quello selezionato">
</picture>

Più di 40 rilevamenti, dalle connessioni periodiche (beacon) e dai tunnel DNS agli upload insoliti, alle nuove porte in ascolto, alle chiavi API inviate in chiaro e ai protocolli industriali, contrassegnati con le tecniche ATT&CK e riuniti in incidenti. Ciascuno può inviare una notifica, bloccare o andare a syslog. Le regole in stile Suricata e Snort vengono eseguite sulle connessioni in tempo reale (un sottoinsieme). Non viene decrittografato nulla.

## Le app IA possono chiedere, tu decidi

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.1/ai-question-dark.webp">
  <img src="../images/0.6.1/ai-question-light.webp" width="420" alt="eNGF chiede se una modifica proposta da un’app IA può essere effettuata">
</picture>

Con il server MCP in `engfctl`, Claude Desktop, Claude Code e altre app IA possono leggere lo stato, le regole, il log e i rilevamenti, e proporre modifiche. Ogni modifica attende il tuo clic in eNGF. Non apre alcuna porta ed è disattivato di default ([configurazione](../MCP.md)).

Anche l’IA sul Mac è sorvegliata: **Modelli locali** mostra che cosa hanno inviato a internet Ollama, LM Studio e altri, e i programmi che hanno avviato, e lo blocca con un solo interruttore. eNGF indica anche i server MCP usati dai tuoi strumenti e che cosa c’è di rischioso nelle loro impostazioni.

## Barra dei menu

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/menu-bar-panel-dark.webp">
  <img src="../images/0.6.0/menu-bar-panel-light.webp" alt="Il pannello della barra dei menu: la disposizione standard, una con sezioni e widget scelti, e l’editor dei widget">
</picture>

Un pannello che organizzi tu, e un elemento che mostra la velocità, un grafico, un misuratore o solo un’icona. [Tutti i suoi aspetti](../FEATURES.md#menu-bar).

## Altre finestre

<details>
<summary>Log</summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/logs-dark.webp">
  <img src="../images/0.6.0/logs-light.webp" alt="La finestra Log con le connessioni più recenti e la regola che ha deciso ciascuna">
</picture>

</details>

<details>
<summary>Panoramica della configurazione</summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/configuration-overview-dark.webp">
  <img src="../images/0.6.0/configuration-overview-light.webp" alt="Panoramica della configurazione con filtraggio, rilevamento, DNS e controllo del traffico">
</picture>

</details>

<details>
<summary>Profili</summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/profiles-dark.webp">
  <img src="../images/0.6.0/profiles-light.webp" alt="Il profilo Casa con il suo comportamento e il cambio automatico">
</picture>

</details>

<details>
<summary>Impostazioni: Generali, Protezione e Avvisi</summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.1/settings-general-dark.webp">
  <img src="../images/0.6.1/settings-general-light.webp" width="620" alt="Impostazioni, Generali, con le opzioni della barra dei menu">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.1/settings-protection-dark.webp">
  <img src="../images/0.6.1/settings-protection-light.webp" width="620" alt="Impostazioni, Protezione">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/settings-alerts-dark.webp">
  <img src="../images/0.6.0/settings-alerts-light.webp" width="620" alt="Impostazioni, Avvisi">
</picture>

</details>

Le finestre mostrano i dati di un Mac reale ridotti a programmi e server ben noti. I dispositivi della rete locale e il traffico della barra dei menu sono inventati. Le immagini seguono il tuo aspetto chiaro o scuro.

Nell’app trovi anche: protezione DNS con DoT, DoH e DoQ, acquisizioni di pacchetti, profili del file hosts, dispositivi LAN, strumenti di rete, report PDF, widget della scrivania, sincronizzazione crittografata tra Mac e la riga di comando `engfctl`. Vedi [tutte le funzioni](../FEATURES.md).

## Veloce

Il motore delle regole, il conteggio del traffico, la ricerca, le liste di blocco, i rilevatori e i parser sono in Rust, senza crate di terze parti.

| | 0.2.1 | 0.3.0 |
|---|---|---|
| Decidere una connessione, 1600 regole | 47 µs | 3 µs |
| Caricare 572.000 voci di liste di blocco | 1,9 s | 0,3 s |
| Monitor di rete, con una settimana intensa aperta | 16% di un core della CPU | 2,5% |
| Aprire un’acquisizione di 50 MB | 1,1 s | 0,06 s |

Misurato su un solo Mac durante lo sviluppo.

## eNGF a confronto

| | eNGF | Little Snitch | LuLu | Egron |
|---|---|---|---|---|
| Codice sorgente | AGPL-3.0-or-later | Commerciale | GPL-3.0 | AGPL-3.0-or-later |
| Prezzo | Gratis, donazioni | A pagamento | Gratis | Gratis, alcune funzioni con pagamento una tantum |
| Connessioni in entrata | Sì | Sì | No | Sì |
| Regole per paese | Sì | No | No | Sì |
| Verifiche di reputazione e verdetto dell’IA nella richiesta | Sì | IA tramite il produttore (funzione a pagamento) | VirusTotal nel browser | No |
| IA sul proprio Mac | Sì | No | No | No |
| Ordine delle regole dall’alto in basso | Facoltativo | No | No | No |
| DNS crittografato | DoT, DoH, DoQ | DoT, DoH, DoQ | No | DoT, DoH, DoQ |
| Gestisce il file hosts | Sì | Non indicato | No | No |
| Gruppi di regole in abbonamento | Regole “Nega” e liste | Sì | No | Sì (funzione a pagamento) |
| Vulnerabilità note (CVE) dei programmi | Sì | Non indicato | No | No |
| Connessioni sconosciute mentre l’app è chiusa | Consentite, o bloccate se lo scegli | Bloccate durante un aggiornamento di macOS; per il resto non indicato | Consentite | Consentite, o bloccate se lo scegli |
| Le liste di blocco seguono gli alias DNS | Sì (disattivato di default) | Non indicato | No | No |
| Server per app IA (MCP) | Sì (disattivato di default) | Non indicato | No | No |

Dalle pagine di ciascun progetto e dal codice open source a dicembre 2026, non da prove. Il [confronto completo](COMPARISON.it.md) comprende dodici strumenti ed elenca che cosa manca a eNGF.

## Installazione

eNGF funziona su macOS 15 o successivo, sui Mac con Apple silicon e con processore Intel, con lo stesso download. **Intel: compilato, ma non provato su un Mac reale.** Se ne usi uno, [segnala](https://github.com/usenetj23/engf/issues) che cosa funziona e che cosa no.

1. Scarica l’immagine disco dall’[ultima versione](https://github.com/usenetj23/engf/releases/latest) e trascina **eNGF** in **Applicazioni**. macOS esegue il filtro solo da lì.
2. Aprilo e consenti l’estensione in **Impostazioni di Sistema › Generali › Elementi login ed estensioni › Estensioni di rete**, poi consenti il filtro dei contenuti.

Fino ad allora eNGF monitora soltanto e non può bloccare. Si aggiorna da solo. Per rimuoverlo, scegli **Disinstalla eNGF…** nel menu eNGF ([a mano](../../UNINSTALL.md)).

Per compilarlo servono Xcode, Rust e un team di sviluppo Apple con la capacità Network Extension: vedi [CONTRIBUTING.md](../../CONTRIBUTING.md).

### Verifica il download

```bash
gh release verify-asset v0.6.1 eNGF-0.6.1.dmg -R usenetj23/engf
shasum -a 256 eNGF-0.6.1.dmg
spctl -a -vv /Applications/eNGF.app
codesign -dv /Applications/eNGF.app 2>&1 | grep TeamIdentifier
```

Il checksum è nella pagina della versione. Una build ufficiale riporta `source=Notarized Developer ID` e `TeamIdentifier=2A2899WYBX`.

## Privacy

Regole, cronologia e impostazioni restano sul Mac. eNGF cerca i propri aggiornamenti una volta al giorno, cosa che puoi disattivare, e si connette altrove solo per ciò che attivi o avvii. [docs/PRIVACY.md](../PRIVACY.md) elenca ogni connessione che può effettuare e che cosa riceve ciascuna.

## Sostenere e contribuire

eNGF è gratis e ogni funzione è disponibile senza pagare. Se vuoi sostenerlo: [GitHub Sponsors](https://github.com/sponsors/usenetj23).

Vedi [CONTRIBUTING.md](../../CONTRIBUTING.md) e il [Codice di condotta](../../CODE_OF_CONDUCT.md). Segnala i problemi di sicurezza in privato, come descritto in [SECURITY.md](../../SECURITY.md). [docs/RULES.md](../RULES.md) spiega come vengono confrontate le regole.

## Riconoscimenti e licenza

eNGF è nato da [Egron](https://github.com/Azzurriii/egron) e usa rilevatori riscritti a partire da [Wiretap](https://github.com/aixisstudio/Wiretap). Geolocalizzazione IP e reti di [DB-IP](https://db-ip.com) (CC BY 4.0). L’aspetto del globo è ispirato a [Orbite](https://github.com/MatisMLDR/Orbite). [NOTICE.md](../../NOTICE.md) indica tutto il codice e i dati di altri.

[GNU Affero General Public License v3.0 o successiva](../../LICENSE). Vedi [TRADEMARKS.md](../../TRADEMARKS.md) per il nome e l’icona.
