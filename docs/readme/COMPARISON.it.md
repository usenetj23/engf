# eNGF e altri strumenti

[English](../COMPARISON.md) | [Deutsch](COMPARISON.de.md) | [Español](COMPARISON.es.md) | [Français](COMPARISON.fr.md) | Italiano | [Polski](COMPARISON.pl.md) | [简体中文](COMPARISON.zh-Hans.md)

Questa è una traduzione. In caso di dubbio fa fede la [versione inglese](../COMPARISON.md).

Che cosa sanno fare eNGF e altri monitor di rete e firewall, funzione per funzione.

**Leggi prima questo.** I dati sugli altri prodotti provengono dai loro siti web, README e documentazione, letti il 26 dicembre 2026 (Egron il 28 dicembre), e per i prodotti open source anche dal loro codice sorgente: lì un “No” può basarsi solo sul codice. Il 31 dicembre 2026 sono stati verificati di nuovo le versioni e i prezzi di tutti e dodici. Egron e Wiretap avevano nuove versioni, e le righe interessate sono state aggiornate. Quel giorno sono state aggiunte quattro righe: connessioni sconosciute mentre l’app è chiusa, alias DNS, avvisi su comportamenti insoliti e un server per app IA. Nessuno dei prodotti è stato installato o provato per questa pagina. “Non indicato” significa che il materiale letto non lo diceva, non che la funzione manca. I prodotti cambiano in fretta: verifica il materiale originale prima di fidarti di una riga. Questa pagina è stata scritta dal progetto eNGF, quindi leggila tenendo presente questa parzialità.

| Prodotto | Versione letta | Materiale consultato |
|---|---|---|
| eNGF | 0.6.0 | [README](README.it.md), [funzioni](../FEATURES.md) |
| [Egron](https://github.com/Azzurriii/egron) | 1.9.4 | README, documentazione, pagina dei prezzi, issue, codice sorgente |
| [Little Snitch](https://obdev.at/products/littlesnitch/index.html) | 7 (7 dicembre 2026) | pagine del prodotto, dell’ordine e delle note di rilascio, guida |
| [LuLu](https://objective-see.org/products/lulu.html) | 4.6.0 | pagina del prodotto, README, note di rilascio, codice sorgente |
| [FreeFirewall](https://github.com/isaaclins/freefirewall) (FreeSnitch prima della 1.6.0) | 1.6.0 | README, note di rilascio, guida della riga di comando, codice sorgente |
| [Argus](https://github.com/ceesco53/Argus) | 1.1.6 | README, documentazione, codice sorgente |
| [Wiretap](https://github.com/aixisstudio/Wiretap) | 1.10.2 | README, documentazione, codice sorgente |
| [PureFence](https://github.com/momenbasel/purefence) | 0.2.4 | README, codice sorgente |
| [Outbound](https://outboundfirewall.com/features/) | 2.0.2 | funzioni, registro delle modifiche, guida, le sue pagine di confronto |
| [Radio Silence](https://radiosilenceapp.com/) | 3.4 | pagina iniziale, domande frequenti, guida, licenza, note di rilascio |
| [TripMode](https://tripmode.ch/) | 3.2.6 | pagina iniziale, supporto, pagina del Mac App Store |
| [Vallum](https://www.vallumfirewall.com/) | 6.0.1 | pagina del prodotto, note di rilascio, guida online (scritta per Vallum 4) |
| [Murus](https://murusfirewall.com/murus/) | 3.0.1 | pagine del prodotto, delle funzioni, delle note di rilascio e di confronto |

## Dati di base

| | eNGF | Egron | Little Snitch | LuLu | FreeFirewall | Argus | Wiretap | PureFence |
|---|---|---|---|---|---|---|---|---|
| Codice sorgente | AGPL-3.0-or-later | AGPL-3.0-or-later | Commerciale | GPL-3.0 | MIT | MIT | AGPL-3.0 | MIT |
| Prezzo | Gratis, donazioni | Gratis, alcune funzioni 14,99 $ una tantum per un massimo di 5 Mac (19,99 $ dal 1° gennaio 2027) | 59 € una tantum per una licenza (prezzo della sua carta regalo), prova di 30 giorni; senza licenza il filtro funziona per 3 ore alla volta | Gratis | Gratis | Gratis | Gratis | Gratis |
| Uso commerciale | Sì | Sì | Sì, tranne la licenza famiglia | Sì | Sì | Sì | Sì | Sì |
| Sistema | macOS 15+ | macOS 15+ | macOS 15.4+ | macOS 10.15+ | macOS 13+ | macOS 15+ | macOS (Apple silicon), Windows, Linux | macOS 13+ |
| Lingue dell’interfaccia | 7: inglese, cinese (semplificato), francese, tedesco, italiano, polacco, spagnolo | 12 | Non indicato | 13 | Inglese, russo | Inglese | 9 | Inglese |

Strumenti a pagamento:

| | eNGF | Outbound | Radio Silence | TripMode | Vallum | Murus |
|---|---|---|---|---|---|---|
| Codice sorgente | AGPL-3.0-or-later | Commerciale, chiuso | Commerciale | Commerciale | Commerciale | Commerciale |
| Prezzo | Gratis, donazioni | 29 $ una tantum per 2 Mac, prova di 7 giorni | 9 $ una tantum, prova di 24 ore | Modalità gratuita con il solo monitor in tempo reale; abbonamento o acquisto a vita, prova di 7 giorni, anche in Setapp | 15 $, cinque licenze 20 $, prova di 15 giorni | Gratis per uso non commerciale con meno funzioni, versioni a pagamento a 10 $ e 25 $ (pacchetti famiglia da 15 $) |
| Uso commerciale | Sì | Sì, tranne la licenza famiglia (un nucleo familiare) | Non indicato; la licenza parla di uso personale, 49 $ coprono un intero team | Non indicato; la licenza parla di uso personale | Non indicato; i pacchetti famiglia dei suoi bundle sono per uso non commerciale | Solo le versioni a pagamento, tranne i pacchetti famiglia |
| Sistema | macOS 15+ | macOS 14+ | macOS 10.15+ | macOS 11+ | macOS 14.6+ | macOS 14.6+ |
| Lingue dell’interfaccia | 7: inglese, cinese (semplificato), francese, tedesco, italiano, polacco, spagnolo | Inglese, tedesco, francese, giapponese | Non indicato | Inglese, francese | Inglese, italiano, spagnolo | Non indicato |

“Funzione a pagamento” significa che la versione gratuita del prodotto non la include. In Egron sono: più di un profilo, il cambio di profilo in base alla rete, le liste di blocco diverse da quella integrata, i gruppi di applicazioni, le regole con orario, l’importazione, l’esportazione e l’abbonamento di regole, e l’esportazione del traffico. Compilando Egron dal codice sorgente si sbloccano. Che cosa esclude la modalità gratuita di TripMode è tratto da una nota di rilascio del 2021, l’ultima pagina trovata che lo dice.

## Filtraggio e regole

| | eNGF | Egron | Little Snitch | LuLu | FreeFirewall | Argus | Wiretap | PureFence |
|---|---|---|---|---|---|---|---|---|
| Blocca per applicazione su macOS | Sì | Sì | Sì | Sì | Sì, build con firewall | Sì | No, `pf` non può riconoscere un processo | No, le regole di `pf` riguardano l’intero Mac |
| Connessioni in entrata | Sì | Sì | Sì | No, solo in uscita | Sì | Sì | No, le sue regole per macOS bloccano il traffico in uscita | No, le sue regole sono fatte per le connessioni in uscita |
| Tiene in sospeso una nuova connessione e chiede | Sì; negata dopo 2 minuti senza risposta, o come scegli | Sì; negata dopo 2 minuti senza risposta | Sì | Sì | Sì; consentita dopo 60 secondi senza risposta | Sì | Solo Linux | Solo le query inviate al suo proxy DNS |
| Connessioni sconosciute mentre l’app è chiusa | Consentite, o bloccate se lo scegli | Consentite, o bloccate se lo scegli | Bloccate durante un aggiornamento di macOS; per il resto non indicato | Consentite, con una regola creata da esaminare in seguito | Consentite | Consentite, o bloccate se lo scegli | Non chiede su macOS | Non chiede per le connessioni; il suo proxy DNS consente le query per cui chiederebbe, o le rifiuta nella sua modalità Silent Deny |
| Regole per paese | Sì | Sì | No | No | No | No | Solo una regola di avviso che poi blocca l’indirizzo che ha visto | No |
| Regole temporanee | Sì | Sì | Sì | Sì | Sì | Sì | No; una risposta per una sola connessione, solo su Linux | Nessun modo di crearle nella 0.2.4; la sua richiesta offre una volta o in modo permanente |
| Profili che cambiano da soli | In base alla rete (nome della rete Wi-Fi, o sottorete e router), Ethernet, hotspot del telefono, stato della VPN, orario, dati del giorno o durante le chiamate | In base al nome della rete Wi-Fi o a Ethernet (funzione a pagamento) | In base alla rete (Wi-Fi, Ethernet o VPN) | No, si cambiano a mano | In base alla rete (router) | In base alla rete | In base alla rete (nome della rete Wi-Fi o router) | No, viene applicato solo Default |
| Liste di blocco | Sì | Una lista di tracker integrata; altre in abbonamento o tramite importazione (funzione a pagamento) | Sì | Una lista di blocco e una lista di elementi consentiti per profilo | Nomi tramite il suo proxy DNS, indirizzi da feed tramite `pf`, entrambi con Enforcement attivato (disattivato di default) | Sì, per ogni applicazione o solo per i browser | Nomi tramite il suo proxy DNS, feed di indirizzi e domini | Liste integrate, tramite il suo proxy DNS sperimentale |
| Le liste di blocco seguono gli alias DNS (CNAME) | Sì, a scelta (disattivato di default) | No | Non indicato | No | Sì, nel suo proxy DNS, con Enforcement attivato | No | No | No |
| Regole in ordine dall’alto in basso, come nei firewall di rete | Facoltativo | No, vince la più specifica | No, per precedenza | No, vince la più specifica | Per numero di priorità | No, per precedenza | Non indicato | Per numero di priorità |
| Gruppi di regole in abbonamento | Sì, solo regole “Nega” e liste | Sì (funzione a pagamento) | Sì | No, solo le sue liste | No | Sì | Non indicato | No |
| Importa `.lsrules` | Regole e liste, anche regole di LuLu e OpenSnitch | Sì, anche regole di LuLu (funzione a pagamento) | Formato proprio | No, il suo formato | No, il suo formato | Sì, e lo esporta | Non indicato; liste di host, domini e IP, regole Sigma per gli avvisi | No, l’importazione non è implementata |
| Limiti di dati o di velocità per applicazione | Limite di dati giornaliero che avvisa e poi blocca; limite di velocità per TCP e QUIC, altro UDP a scelta | No | Non indicato | No | No | Un avviso sui dati giornalieri, non viene bloccato nulla | Solo Linux, per destinazione | Non indicato |
| Regole per un programma e tutto ciò che avvia | Sì | No | Programmi ausiliari che si connettono per suo conto | Sì | No | Programmi ausiliari nel bundle dell’applicazione stessa, e WebKit | Non indicato | Non indicato |
| Invia un’applicazione tramite una route scelta | Interfaccia, proxy SOCKS5 o HTTP (solo TCP), o un altro server | No | Non indicato | No | No | Non indicato | Non indicato | Non indicato |

Strumenti a pagamento:

| | eNGF | Outbound | Radio Silence | TripMode | Vallum | Murus |
|---|---|---|---|---|---|---|
| Blocca per applicazione su macOS | Sì | Sì | Sì, intere applicazioni | Sì, intere applicazioni, mentre è attivato (funzione a pagamento) | Sì | No, le regole di `pf` riguardano l’intero Mac |
| Connessioni in entrata | Sì | Sì | Mostrate nella sua lista; non è indicato se le blocca | Non indicato | Sì | Sì; il filtraggio in uscita è una funzione a pagamento |
| Tiene in sospeso una nuova connessione e chiede | Sì; negata dopo 2 minuti senza risposta, o come scegli | Sì, nella sua modalità Ask; una nuova installazione inizia in Learn | No, nessuna finestra a comparsa | Non indicato; le nuove applicazioni vengono bloccate, o consentite a scelta | Sì, per le regole Ask | Non indicato; può inviare una notifica quando una connessione scelta passa o viene bloccata |
| Connessioni sconosciute mentre l’app è chiusa | Consentite, o bloccate se lo scegli | Nella sua modalità Ask come per una richiesta senza risposta (all’inizio consentite), o come scegli; i programmi che non riesce a identificare vengono bloccati | Non chiede; la sua lista di blocco resta attiva | Non indicato | Consentite, il suo filtro è disattivato quando l’app si chiude (guida di Vallum 4) | Non indicato |
| Regole per paese | Sì | Sì | Non indicato | Non indicato | Non indicato | Sì (funzione a pagamento) |
| Regole temporanee | Sì | Sì | Non indicato | Non indicato | Sì | Non indicato |
| Profili che cambiano da soli | In base alla rete (nome della rete Wi-Fi, o sottorete e router), Ethernet, hotspot del telefono, stato della VPN, orario, dati del giorno o durante le chiamate | In base alla rete (router), al server VPN o a Full immersion | Non indicato | In base alla rete, all’hotspot del telefono o all’orario (funzione a pagamento) | No, le regole hanno invece condizioni su Wi-Fi e interfaccia | Non indicato; configurazioni salvate che si cambiano a mano |
| Liste di blocco | Sì | Sì | Non indicato | Non indicato | Non indicato; gruppi propri di indirizzi e nomi. Il blocco della pubblicità è un’applicazione separata a pagamento | Liste nere in abbonamento (funzione a pagamento) |
| Le liste di blocco seguono gli alias DNS (CNAME) | Sì, a scelta (disattivato di default) | Non indicato | Non indicato | Non indicato | Non indicato | Non indicato |
| Regole in ordine dall’alto in basso, come nei firewall di rete | Facoltativo | No, vince la più specifica | Non indicato | Non indicato | Sì, l’ultima corrispondenza o la prima “quick” | Sì, l’ordine di `pf`; i set di regole propri sono una funzione a pagamento |
| Gruppi di regole in abbonamento | Sì, solo regole “Nega” e liste | Sì, le regole “Consenti” attendono la tua approvazione | Non indicato | Non indicato | Non indicato | Non indicato |
| Importa `.lsrules` | Regole e liste, anche regole di LuLu e OpenSnitch | Sì, e lo esporta; anche regole di LuLu, e regole “Nega” di OpenSnitch e Portmaster | Non indicato | Non indicato | Non indicato | Non indicato |
| Limiti di dati o di velocità per applicazione | Limite di dati giornaliero che avvisa e poi blocca; limite di velocità per TCP e QUIC, altro UDP a scelta | Limite di dati giornaliero che avvisa e poi può bloccare; limite di velocità per TCP (QUIC ripiega su TCP) | Non indicato | Limiti di dati che avvisano e poi bloccano, per tutto il traffico (funzione a pagamento) | Limiti di larghezza di banda, in un’applicazione separata | Limiti di larghezza di banda per servizio o regola, non per applicazione |
| Regole per un programma e tutto ciò che avvia | Sì | Non indicato; una regola può indicare il programma ausiliario attraverso cui passa una connessione | Sì, i processi figli di un’applicazione bloccata | Non indicato | Programmi ausiliari che si connettono per suo conto | Non indicato |
| Invia un’applicazione tramite una route scelta | Interfaccia, proxy SOCKS5 o HTTP (solo TCP), o un altro server | Non indicato | Non indicato | Non indicato | Non indicato | Non indicato |

## Vedere e indagare

| | eNGF | Egron | Little Snitch | LuLu | FreeFirewall | Argus | Wiretap | PureFence |
|---|---|---|---|---|---|---|---|---|
| Mappa del mondo | Un globo o una mappa piatta, offline, con riproduzione | Sì | Sì | Non indicato | Sì | Sì, per paese di registrazione | Sì | Mostrata su macOS 14+, senza geolocalizzazione nella 0.2.4 |
| Cronologia del traffico | 12 mesi | 12 mesi | 12 mesi | Nessun grafico; connessioni bloccate nel log di sistema | 12 mesi per giorno, 14 giorni in dettaglio | 30 giorni per ora, report settimanale | Sequenza temporale fino a 60 minuti; 24 ore conservate, regolabile | Grafico di cinque minuti, le ultime 5000 connessioni |
| Verifiche di reputazione | AbuseIPDB, OTX, VirusTotal, OpenCTI, Shodan, Censys, urlscan.io, Tranco, OpenHash | No; mostra il proprietario della rete | Non indicato; mostra il proprietario della rete | VirusTotal nel browser | No; mostra il proprietario della rete, RDAP con un clic | No; indizi da liste di blocco scaricate | AbuseIPDB, OTX o VirusTotal con la tua chiave; feed di minacce | Non indicato |
| Vulnerabilità note (CVE) dei programmi che si connettono | Python, Node.js, OpenSSL e curl sul Mac; qualsiasi altro programma su NVD e OSV con un clic | No | Non indicato | No | No | Non indicato | Non indicato | Non indicato |
| Avvisa di comportamenti insoliti dei programmi | Connessioni periodiche (beacon), upload insoliti, scansioni delle porte, nuove porte in ascolto, chiavi in chiaro e altro | No | Non indicato | No | No | Utilizzo giornaliero di dati | Connessioni periodiche (beacon), upload, scansioni delle porte, chiavi in chiaro e altro | No |
| Aiuto dell’IA | Spiegazione e verdetto, con il tuo provider o sul dispositivo | No | Research Assistant, tramite il server del produttore e un provider IA esterno (funzione a pagamento) | No | No | Non indicato | Spiegazioni degli avvisi da un modello locale | Non indicato |
| Acquisizione di pacchetti | Acquisizione e analizzatore | No | Un programma, in `.pcap`, dalla riga di comando | No | No | Esportazione in `.pcap` | Acquisizione e ispezione, pacchetti recenti in `.pcap` | Non indicato |
| DNS crittografato | DoT, DoH, DoQ (vedi i limiti) | DoH, DoT, DoQ | DoH, DoT, DoQ | No | DoH, tramite il suo proxy DNS | Non indicato | DoH, tramite il suo proxy DNS | DoH, per i programmi che indirizzi al suo proxy sperimentale |
| IA che resta sul Mac | Apple sul dispositivo (macOS 26), Ollama, il tuo server | No | No, il suo assistente usa il server del produttore | No | No | Non indicato | Ollama, o un tuo file di modello | Non indicato |
| Gestisce il file hosts | Versioni tra cui passare | No | Non indicato | No | No | Non indicato | Solo le proprie voci di blocco | Non indicato |
| Azioni per l’app Comandi Rapidi | Sì | No | Non indicato | No | No | Sì | Non indicato | Non indicato |
| Si disinstalla dall’app | Sì | Sì | Sì | Sì | Sì | Rimuove il suo filtro di rete; per l’applicazione stessa non è indicato | Non indicato | Rimuove il suo programma ausiliario, l’app tramite Homebrew |
| Mostra i dispositivi sulla tua rete | Sì, con una scansione che avvii tu | No | Non indicato | Non indicato | No | Non indicato | Sì, dalla tabella ARP | Non indicato |
| Richiesta all’IA mostrata prima dell’invio | Sì, a meno che non lo disattivi | Nessuna IA | Sì | Nessuna IA | Nessuna IA | Non indicato | Non indicato | Non indicato |
| Server per app IA (MCP) | Sì, disattivato di default; ogni modifica attende il tuo clic | No | Non indicato | No | No | No | No; verifica le impostazioni dei server MCP che usi | No |
| Riga di comando | `engfctl`, nell’app | `egron`, nell’app | Sì | Solo installare, aggiornare, disinstallare e uscire | `freefirewall`, nell’app | `argus`, nell’app | `wiretap` avvia il server, il resto tramite la sua API | Non indicato |
| Controlla i programmi che acquisiscono pacchetti (`/dev/bpf`) | Li segnala o li blocca (disattivato di default) | No | Sì, tramite regole | No | No | Avvisa | Non indicato | Non indicato |
| Gestito da un’organizzazione (MDM) | Modalità, regole, blocco delle impostazioni | Non indicato | Sì | Non indicato | Non indicato | Non indicato | Non indicato | Non indicato |

Strumenti a pagamento:

| | eNGF | Outbound | Radio Silence | TripMode | Vallum | Murus |
|---|---|---|---|---|---|---|
| Mappa del mondo | Un globo o una mappa piatta, offline, con riproduzione | Sì, anche un globo 3D | Non indicato | Non indicato | Nessuna mappa indicata; mostra la posizione degli indirizzi | Non indicato |
| Cronologia del traffico | 12 mesi | Grafici fino a 1 anno, totali orari senza limite; singole connessioni fino a 30 giorni | Non indicato; mostra le connessioni in tempo reale | Report per sessione, giorno, settimana e mese, per applicazione (funzione a pagamento) | Non indicato; mostra le connessioni attuali | Log di `pf` in un database; le connessioni in uscita sono una funzione a pagamento |
| Verifiche di reputazione | AbuseIPDB, OTX, VirusTotal, OpenCTI, Shodan, Censys, urlscan.io, Tranco, OpenHash | Non indicato | Non indicato | Non indicato | Non indicato | Non indicato |
| Vulnerabilità note (CVE) dei programmi che si connettono | Python, Node.js, OpenSSL e curl sul Mac; qualsiasi altro programma su NVD e OSV con un clic | Non indicato | Non indicato | Non indicato | Non indicato | Non indicato |
| Avvisa di comportamenti insoliti dei programmi | Connessioni periodiche (beacon), upload insoliti, scansioni delle porte, nuove porte in ascolto, chiavi in chiaro e altro | Utilizzo insolito di dati, nuovi paesi, nuovi tracker | Non indicato | Non indicato | Non indicato | Nuove porte in ascolto |
| Aiuto dell’IA | Spiegazione e verdetto, con il tuo provider o sul dispositivo | Spiegazione e un assistente, con il tuo provider, sul dispositivo o con un agente di programmazione | Non indicato | Non indicato | Non indicato | Non indicato |
| Acquisizione di pacchetti | Acquisizione e analizzatore | Prepara un comando di Terminale per un host, non per applicazione | Non indicato | Non indicato | Non indicato | Non indicato |
| DNS crittografato | DoT, DoH, DoQ (vedi i limiti) | DoH e DoT tramite macOS; DoQ solo tramite il suo proxy, che non funziona su macOS 27 nella 2.0.2 | Non indicato | Non indicato | Non indicato | Non indicato |
| IA che resta sul Mac | Apple sul dispositivo (macOS 26), Ollama, il tuo server | Apple sul dispositivo, un server locale | Non indicato | Non indicato | Non indicato | Non indicato |
| Gestisce il file hosts | Versioni tra cui passare | Non indicato | Non indicato | Non indicato | Non indicato | Contrassegnato come sperimentale quando è stato aggiunto nella 2.0.1 |
| Azioni per l’app Comandi Rapidi | Sì | Sì | Non indicato | Sì, anche AppleScript | Non indicato | Non indicato |
| Si disinstalla dall’app | Sì | Sì | No, spostare nel Cestino | Non indicato; la sua pagina di supporto dice di spostarla nel Cestino | No, spostare nel Cestino | Non indicato |
| Mostra i dispositivi sulla tua rete | Sì, con una scansione che avvii tu | Non indicato | Non indicato | Non indicato | Non indicato | Non indicato |
| Richiesta all’IA mostrata prima dell’invio | Sì, a meno che non lo disattivi | Sì | Nessuna IA indicata | Nessuna IA indicata | Nessuna IA indicata | Nessuna IA indicata |
| Server per app IA (MCP) | Sì, disattivato di default; ogni modifica attende il tuo clic | Sì; le modifiche alle regole attendono la tua approvazione | Non indicato | Non indicato | Non indicato | Non indicato |
| Riga di comando | `engfctl`, nell’app | `outboundctl`, nell’app | Non indicato | Non indicato | Non indicato | Non indicato |
| Controlla i programmi che acquisiscono pacchetti (`/dev/bpf`) | Li segnala o li blocca (disattivato di default) | No | Non indicato | Non indicato | Non indicato | Non indicato |
| Gestito da un’organizzazione (MDM) | Modalità, regole, blocco delle impostazioni | Sì, anche un feed di regole firmato | Non indicato | Non indicato | Non indicato | Non indicato |

## Funzioni che eNGF non ha

| Prodotto | Funzioni che descrive e che mancano a eNGF |
|---|---|
| Little Snitch | Regole “Consenti” nei gruppi di regole in abbonamento (eNGF accetta solo regole “Nega” e liste); set di regole separati per ogni utente del Mac (una regola di eNGF può essere limitata a un utente) |
| LuLu | Protezione contro altri programmi che lo arrestano (a scelta, macOS 27); una lista di elementi consentiti da un file o un indirizzo che prevale sulle regole; la sua interfaccia in 13 lingue; macOS da 10.15 a 14 |
| Egron | Un blocco totale che ferma anche le regole “Consenti” e la rete locale (quello di eNGF le mantiene entrambe); regole “Consenti” nei gruppi di regole in abbonamento ed esportazione delle regole come `.lsrules` (entrambe funzioni a pagamento); la sua interfaccia in 12 lingue; Apple Maps come mappa |
| FreeFirewall | Blocco con `pf`, al di fuori del filtro delle applicazioni; la sua interfaccia in russo; macOS 13 e 14 |
| Argus | Livelli di blocco della pubblicità per i soli browser (eNGF offre liste di pubblicità di tre intensità per l’intero Mac); verifica di una pagina: carica di nuovo la pagina ed elenca ogni server e che cosa lo ha bloccato; annullamento in un solo passo di qualsiasi modifica (eNGF annulla le modifiche a regole e gruppi, il resto tramite la cronologia della configurazione); regole “Consenti” nei gruppi di regole in abbonamento; esportazione delle regole come `.lsrules`; controlli di Centro di Controllo |
| Wiretap | Windows e Linux; segnalazione dei programmi che detengono chiavi ed effettuano upload verso un provider IA; esecuzione di un programma una volta senza alcuna rete; un’interfaccia di programmazione HTTP (eNGF ha `engfctl` con output JSON); raccolta di eventi da più computer; la sua interfaccia in 9 lingue |
| PureFence | Blocco con `pf`, al di fuori del filtro delle applicazioni; macOS 13 e 14 |
| Outbound | Un feed di regole firmato; regole “Consenti” nei gruppi di regole in abbonamento che attendono approvazione; esportazione delle regole come `.lsrules`; importazione delle regole di Portmaster; filtri Full immersion; regole e applicazioni in Spotlight; le impostazioni di telemetria documentate dagli sviluppatori, pronte da copiare; la sua interfaccia in giapponese; macOS 14 |
| Radio Silence | macOS da 10.15 a 14 |
| TripMode | AppleScript; una modalità privata che smette di registrare i domini; macOS da 11 a 14 |
| Vallum | Il nome della rete Wi-Fi come condizione di una regola (in eNGF un profilo cambia in base a esso e attiva gruppi di regole); macOS 14.6 |
| Murus | NAT e inoltro delle porte, port knocking e blocco dei tentativi di indovinare le password (funzioni a pagamento); limiti di larghezza di banda per servizio; macOS 14.6 |

## Funzioni che distinguono eNGF

- Da una richiesta puoi verificare l’indirizzo presso i servizi che hai configurato, chiedere un verdetto al tuo modello IA e rispondere.
- Versioni del file hosts, da cambiare nell’app.
- I dispositivi sulle tue reti, con produttore, tipo e sistema, accanto alle connessioni verso di essi.
- Che cosa è stato visto scambiare con internet e con la rete locale dai modelli IA in esecuzione su questo Mac, e dai programmi che hanno avviato, con un interruttore che crea una normale regola “Nega”.
- Vulnerabilità note dei programmi che si connettono o ascoltano, accanto a regole che limitano un programma simile ai server che conosce.
- Report sulle nuove applicazioni dopo 1, 3 o 7 giorni, con regole create dalle tue scelte.
- Programmi che leggono password e chiavi, o che crittografano molti file, segnalati e, se vuoi, arrestati (disattivato di default, richiede Accesso completo al disco).
- Acquisizione, analisi dei pacchetti e regole nella stessa app del firewall.
- Verifiche di reputazione presso servizi che offrono accesso gratuito, accanto alle spiegazioni dell’IA.
- Nessuna verifica parte finché non la configuri o fai clic; solo la verifica giornaliera degli aggiornamenti è attivata dall’inizio. Nessun account, nessuna analisi dell’utilizzo, nessun server del produttore.

## Limiti attuali di eNGF

- L’interfaccia è tradotta in sei lingue, ma nessun madrelingua l’ha ancora letta tutta. `engfctl`, le esportazioni e i log sono in inglese.
- Non provato su un Mac con processore Intel, anche se l’app è compilata per esso.
- eNGF è gratis per qualsiasi uso, ma due dei servizi a cui può chiedere non lo sono: VirusTotal non consente la sua API gratuita in prodotti commerciali o in flussi di lavoro aziendali che non aggiungono nuovi file, e Shodan vende l’uso commerciale di InternetDB.
- Un programma che chiude in anticipo la propria metà di una query DNS su TCP non riceve risposta con Protezione DNS attivata (un limite di macOS).
- I limiti di velocità riguardano TCP e QUIC. Altro UDP, come chiamate e giochi, viene rallentato solo quando lo scegli.
- Un limite di dati giornaliero conta solo mentre l’app è in esecuzione; un blocco già impostato resta valido senza di essa.
- Le liste di blocco seguono gli alias DNS solo per le query che eNGF vede. Il DNS over HTTPS all’interno di un browser non viene visto.
- Con le connessioni sconosciute bloccate mentre eNGF è chiuso, i programmi senza una regola restano offline finché non si apre.
- La sincronizzazione crittografata delle regole richiede macOS 26.

Le pagine di confronto di Outbound sono state scritte dal suo sviluppatore; i dati sugli altri strumenti qui sopra provengono dalle pagine dei loro produttori.

Hai trovato un errore? Correggi la riga e inserisci il link alla pagina che lo dice.
