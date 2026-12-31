# eNGF i inne narzędzia

[English](../COMPARISON.md) | [Deutsch](COMPARISON.de.md) | [Español](COMPARISON.es.md) | [Français](COMPARISON.fr.md) | [Italiano](COMPARISON.it.md) | Polski | [简体中文](COMPARISON.zh-Hans.md)

To jest tłumaczenie, wiążąca jest [wersja angielska](../COMPARISON.md).

Co potrafią eNGF oraz inne monitory sieci i zapory sieciowe, funkcja po funkcji.

**Najpierw przeczytaj to.** Informacje o innych produktach pochodzą z ich własnych stron, plików README i dokumentacji, przeczytanych 26 grudnia 2026 (Egron 28 grudnia), a w przypadku produktów open source także z ich kodu źródłowego: „Nie” może tam wynikać z samego kodu. 31 grudnia 2026 ponownie sprawdzono wersje i ceny wszystkich dwunastu. Egron i Wiretap miały nowe wersje, więc zaktualizowano wiersze, których to dotyczy. Tego dnia dodano cztery wiersze: nieznane połączenia, gdy aplikacja jest zamknięta, aliasy DNS, ostrzeżenia o nietypowym zachowaniu oraz serwer dla aplikacji AI. Żadnego z tych produktów nie zainstalowano ani nie przetestowano na potrzeby tej strony. „Nie podano” oznacza, że przeczytane źródła o tym nie mówią, a nie że funkcji brakuje. Produkty szybko się zmieniają: sprawdź źródło, zanim zaufasz danemu wierszowi. Tę stronę napisał projekt eNGF, więc czytając, miej na uwadze tę stronniczość.

| Produkt | Przeczytana wersja | Źródło |
|---|---|---|
| eNGF | 0.6.0 | [README](README.pl.md), [funkcje](../FEATURES.md) |
| [Egron](https://github.com/Azzurriii/egron) | 1.9.4 | README, dokumentacja, strona z cenami, zgłoszenia, kod źródłowy |
| [Little Snitch](https://obdev.at/products/littlesnitch/index.html) | 7 (7 grudnia 2026) | strony produktu, zamówień i informacji o wydaniu, pomoc |
| [LuLu](https://objective-see.org/products/lulu.html) | 4.6.0 | strona produktu, README, informacje o wydaniu, kod źródłowy |
| [FreeFirewall](https://github.com/isaaclins/freefirewall) (przed 1.6.0 FreeSnitch) | 1.6.0 | README, informacje o wydaniu, przewodnik po wierszu poleceń, kod źródłowy |
| [Argus](https://github.com/ceesco53/Argus) | 1.1.6 | README, dokumentacja, kod źródłowy |
| [Wiretap](https://github.com/aixisstudio/Wiretap) | 1.10.2 | README, dokumentacja, kod źródłowy |
| [PureFence](https://github.com/momenbasel/purefence) | 0.2.4 | README, kod źródłowy |
| [Outbound](https://outboundfirewall.com/features/) | 2.0.2 | funkcje, lista zmian, pomoc, własne strony z porównaniami |
| [Radio Silence](https://radiosilenceapp.com/) | 3.4 | strona główna, FAQ, pomoc, licencja, informacje o wydaniu |
| [TripMode](https://tripmode.ch/) | 3.2.6 | strona główna, wsparcie, strona w Mac App Store |
| [Vallum](https://www.vallumfirewall.com/) | 6.0.1 | strona produktu, informacje o wydaniu, pomoc online (napisana dla Vallum 4) |
| [Murus](https://murusfirewall.com/murus/) | 3.0.1 | strony produktu, funkcji, informacji o wydaniu i porównania |

## Podstawy

| | eNGF | Egron | Little Snitch | LuLu | FreeFirewall | Argus | Wiretap | PureFence |
|---|---|---|---|---|---|---|---|---|
| Kod źródłowy | AGPL-3.0-or-later | AGPL-3.0-or-later | Komercyjny | GPL-3.0 | MIT | MIT | AGPL-3.0 | MIT |
| Cena | Za darmo, darowizny | Za darmo, niektóre funkcje 14,99 $ jednorazowo na maksymalnie 5 Maców (19,99 $ od 1 stycznia 2027) | 59 € jednorazowo za jedną licencję (cena karty podarunkowej), 30 dni okresu próbnego; bez licencji filtr działa jednorazowo przez 3 godziny | Za darmo | Za darmo | Za darmo | Za darmo | Za darmo |
| Użytek komercyjny | Tak | Tak | Tak, oprócz licencji rodzinnej | Tak | Tak | Tak | Tak | Tak |
| System | macOS 15+ | macOS 15+ | macOS 15.4+ | macOS 10.15+ | macOS 13+ | macOS 15+ | macOS (układ scalony Apple), Windows, Linux | macOS 13+ |
| Języki interfejsu | 7: angielski, chiński (uproszczony), francuski, niemiecki, włoski, polski, hiszpański | 12 | Nie podano | 13 | Angielski, rosyjski | Angielski | 9 | Angielski |

Narzędzia płatne:

| | eNGF | Outbound | Radio Silence | TripMode | Vallum | Murus |
|---|---|---|---|---|---|---|
| Kod źródłowy | AGPL-3.0-or-later | Komercyjny, zamknięty | Komercyjny | Komercyjny | Komercyjny | Komercyjny |
| Cena | Za darmo, darowizny | 29 $ jednorazowo na 2 Maki, 7 dni okresu próbnego | 9 $ jednorazowo, 24 godziny okresu próbnego | Tryb darmowy tylko z monitorem na żywo; subskrypcja lub zakup dożywotni, 7 dni okresu próbnego, także w Setapp | 15 $, pięć licencji 20 $, 15 dni okresu próbnego | Za darmo do użytku niekomercyjnego z mniejszą liczbą funkcji, wersje płatne 10 $ i 25 $ (pakiety rodzinne od 15 $) |
| Użytek komercyjny | Tak | Tak, oprócz licencji rodzinnej (jedno gospodarstwo domowe) | Nie podano; licencja mówi o użytku osobistym, 49 $ obejmuje cały zespół | Nie podano; licencja mówi o użytku osobistym | Nie podano; pakiety rodzinne jego zestawów są do użytku niekomercyjnego | Tylko wersje płatne, oprócz pakietów rodzinnych |
| System | macOS 15+ | macOS 14+ | macOS 10.15+ | macOS 11+ | macOS 14.6+ | macOS 14.6+ |
| Języki interfejsu | 7: angielski, chiński (uproszczony), francuski, niemiecki, włoski, polski, hiszpański | Angielski, niemiecki, francuski, japoński | Nie podano | Angielski, francuski | Angielski, włoski, hiszpański | Nie podano |

„Funkcja płatna” oznacza, że darmowa wersja produktu jej nie zawiera. W Egron są to: więcej niż jeden profil, przełączanie profili według sieci, listy blokowania inne niż wbudowana, grupy aplikacji, reguły według harmonogramu, importowanie, eksportowanie i subskrybowanie reguł oraz eksportowanie ruchu. Zbudowanie Egron z kodu źródłowego je odblokowuje. To, czego nie obejmuje darmowy tryb TripMode, pochodzi z informacji o wydaniu z 2021 roku, ostatniej znalezionej strony, która o tym mówi.

## Filtrowanie i reguły

| | eNGF | Egron | Little Snitch | LuLu | FreeFirewall | Argus | Wiretap | PureFence |
|---|---|---|---|---|---|---|---|---|
| Blokuje według aplikacji w macOS | Tak | Tak | Tak | Tak | Tak, w kompilacji z zaporą | Tak | Nie, `pf` nie potrafi dopasować procesu | Nie, reguły `pf` obejmują całego Maca |
| Połączenia przychodzące | Tak | Tak | Tak | Nie, tylko wychodzące | Tak | Tak | Nie, jego reguły w macOS blokują ruch wychodzący | Nie, jego reguły są przeznaczone dla połączeń wychodzących |
| Wstrzymuje nowe połączenie i pyta | Tak; bez odpowiedzi blokowane po 2 minutach albo według Twojego wyboru | Tak; bez odpowiedzi blokowane po 2 minutach | Tak | Tak | Tak; bez odpowiedzi dozwolone po 60 sekundach | Tak | Tylko Linux | Tylko zapytania DNS wysyłane do jego serwera proxy DNS |
| Nieznane połączenia, gdy aplikacja jest zamknięta | Dozwolone albo blokowane, jeśli tak wybierzesz | Dozwolone albo blokowane, jeśli tak wybierzesz | Blokowane podczas uaktualniania macOS; poza tym nie podano | Dozwolone, z utworzeniem reguły do późniejszego przejrzenia | Dozwolone | Dozwolone albo blokowane, jeśli tak wybierzesz | Nie pyta w macOS | Nie pyta o połączenia; jego serwer proxy DNS dopuszcza zapytania, o które by pytał, albo odrzuca je w trybie „Silent Deny” |
| Reguły według kraju | Tak | Tak | Nie | Nie | Nie | Nie | Tylko reguła alertu, która potem blokuje zauważony adres | Nie |
| Reguły tymczasowe | Tak | Tak | Tak | Tak | Tak | Tak | Nie; odpowiedź dla jednego połączenia tylko w systemie Linux | W 0.2.4 nie da się jej utworzyć; pytanie oferuje opcję jednorazową lub stałą |
| Profile przełączające się samoczynnie | Według sieci (nazwa Wi-Fi albo podsieć i router), Ethernetu, hotspotu telefonu, stanu VPN, harmonogramu, danych z danego dnia lub podczas rozmów | Według nazwy Wi-Fi lub Ethernetu (funkcja płatna) | Według sieci (Wi-Fi, Ethernet lub VPN) | Nie, przełączane ręcznie | Według sieci (router) | Według sieci | Według sieci (nazwa Wi-Fi lub router) | Nie, egzekwowany jest tylko „Default” |
| Listy blokowania | Tak | Wbudowana lista elementów śledzących; inne przez subskrypcję lub import (funkcja płatna) | Tak | Jedna lista blokowania i jedna lista dozwolonych na profil | Nazwy przez jego serwer proxy DNS, adresy z kanałów danych przez `pf`, jedno i drugie z włączoną opcją „Enforcement” (domyślnie wyłączona) | Tak, dla każdej aplikacji lub tylko dla przeglądarek | Nazwy przez jego serwer proxy DNS, kanały danych z adresami i domenami | Wbudowane listy, przez jego eksperymentalny serwer proxy DNS |
| Listy blokowania sprawdzają aliasy DNS (CNAME) | Tak, do wyboru (domyślnie wyłączone) | Nie | Nie podano | Nie | Tak, w jego serwerze proxy DNS, z włączoną opcją „Enforcement” | Nie | Nie | Nie |
| Reguły w kolejności od góry do dołu, jak w zaporach sieciowych | Opcjonalnie | Nie, wygrywa najbardziej szczegółowa | Nie, według pierwszeństwa | Nie, wygrywa najbardziej szczegółowa | Według numeru priorytetu | Nie, według pierwszeństwa | Nie podano | Według numeru priorytetu |
| Subskrybowane grupy reguł | Tak, tylko reguły blokujące i listy | Tak (funkcja płatna) | Tak | Nie, tylko jego listy | Nie | Tak | Nie podano | Nie |
| Importuje `.lsrules` | Reguły i listy, także reguły LuLu i OpenSnitch | Tak, także reguły LuLu (funkcja płatna) | Własny format | Nie, własny format | Nie, własny format | Tak, i eksportuje | Nie podano; listy hostów, domen i adresów IP, reguły Sigma dla alertów | Nie, import nie jest zaimplementowany |
| Limity danych lub prędkości dla aplikacji | Dzienny limit danych, który ostrzega, a potem blokuje; limit prędkości dla TCP i QUIC, dla innego UDP do wyboru | Nie | Nie podano | Nie | Nie | Ostrzeżenie o dziennej ilości danych, nic nie jest blokowane | Tylko Linux, dla celu | Nie podano |
| Reguły dla programu i wszystkiego, co uruchamia | Tak | Nie | Programy pomocnicze, które łączą się w jego imieniu | Tak | Nie | Programy pomocnicze w pakiecie samej aplikacji oraz WebKit | Nie podano | Nie podano |
| Kieruje aplikację przez wybraną trasę | Interfejs, serwer proxy SOCKS5 lub HTTP (tylko TCP) albo inny serwer | Nie | Nie podano | Nie | Nie | Nie podano | Nie podano | Nie podano |

Narzędzia płatne:

| | eNGF | Outbound | Radio Silence | TripMode | Vallum | Murus |
|---|---|---|---|---|---|---|
| Blokuje według aplikacji w macOS | Tak | Tak | Tak, całe aplikacje | Tak, całe aplikacje, gdy jest włączony (funkcja płatna) | Tak | Nie, reguły `pf` obejmują całego Maca |
| Połączenia przychodzące | Tak | Tak | Pokazywane na liście; nie podano, czy są blokowane | Nie podano | Tak | Tak; filtrowanie ruchu wychodzącego to funkcja płatna |
| Wstrzymuje nowe połączenie i pyta | Tak; bez odpowiedzi blokowane po 2 minutach albo według Twojego wyboru | Tak, w trybie „Ask”; nowa instalacja zaczyna w trybie „Learn” | Nie, bez wyskakujących okien | Nie podano; nowe aplikacje są blokowane albo, do wyboru, dozwolone | Tak, dla reguł pytających | Nie podano; może powiadamiać, gdy wybrane połączenie przechodzi lub jest blokowane |
| Nieznane połączenia, gdy aplikacja jest zamknięta | Dozwolone albo blokowane, jeśli tak wybierzesz | W trybie „Ask” jak przy pytaniu bez odpowiedzi (początkowo dozwolone) albo według Twojego wyboru; programy, których nie potrafi zidentyfikować, są blokowane | Nie pyta; jego lista blokowania pozostaje aktywna | Nie podano | Dozwolone, jego filtr jest wyłączony po zakończeniu aplikacji (pomoc dla Vallum 4) | Nie podano |
| Reguły według kraju | Tak | Tak | Nie podano | Nie podano | Nie podano | Tak (funkcja płatna) |
| Reguły tymczasowe | Tak | Tak | Nie podano | Nie podano | Tak | Nie podano |
| Profile przełączające się samoczynnie | Według sieci (nazwa Wi-Fi albo podsieć i router), Ethernetu, hotspotu telefonu, stanu VPN, harmonogramu, danych z danego dnia lub podczas rozmów | Według sieci (router), serwera VPN lub trybu skupienia | Nie podano | Według sieci, hotspotu telefonu lub harmonogramu (funkcja płatna) | Nie, zamiast tego reguły mają warunki dotyczące Wi-Fi i interfejsu | Nie podano; zapisane konfiguracje przełączane ręcznie |
| Listy blokowania | Tak | Tak | Nie podano | Nie podano | Nie podano; własne grupy adresów i nazw. Blokowanie reklam to osobna płatna aplikacja | Subskrybowane listy blokowania (funkcja płatna) |
| Listy blokowania sprawdzają aliasy DNS (CNAME) | Tak, do wyboru (domyślnie wyłączone) | Nie podano | Nie podano | Nie podano | Nie podano | Nie podano |
| Reguły w kolejności od góry do dołu, jak w zaporach sieciowych | Opcjonalnie | Nie, wygrywa najbardziej szczegółowa | Nie podano | Nie podano | Tak, ostatnie dopasowanie lub pierwsze z „quick” | Tak, kolejność `pf`; własne zestawy reguł to funkcja płatna |
| Subskrybowane grupy reguł | Tak, tylko reguły blokujące i listy | Tak, reguły zezwalające czekają na Twoje zatwierdzenie | Nie podano | Nie podano | Nie podano | Nie podano |
| Importuje `.lsrules` | Reguły i listy, także reguły LuLu i OpenSnitch | Tak, i eksportuje; także reguły LuLu oraz reguły blokujące OpenSnitch i Portmaster | Nie podano | Nie podano | Nie podano | Nie podano |
| Limity danych lub prędkości dla aplikacji | Dzienny limit danych, który ostrzega, a potem blokuje; limit prędkości dla TCP i QUIC, dla innego UDP do wyboru | Dzienny limit danych, który ostrzega, a potem może blokować; limit prędkości dla TCP (QUIC przechodzi na TCP) | Nie podano | Limity danych, które ostrzegają, a potem blokują, dla całego ruchu (funkcja płatna) | Limity przepustowości, w osobnej aplikacji | Limity przepustowości według usługi lub reguły, nie dla aplikacji |
| Reguły dla programu i wszystkiego, co uruchamia | Tak | Nie podano; reguła może wskazywać program pomocniczy, przez który przechodzi połączenie | Tak, procesy potomne zablokowanej aplikacji | Nie podano | Programy pomocnicze, które łączą się w jego imieniu | Nie podano |
| Kieruje aplikację przez wybraną trasę | Interfejs, serwer proxy SOCKS5 lub HTTP (tylko TCP) albo inny serwer | Nie podano | Nie podano | Nie podano | Nie podano | Nie podano |

## Podgląd i analiza

| | eNGF | Egron | Little Snitch | LuLu | FreeFirewall | Argus | Wiretap | PureFence |
|---|---|---|---|---|---|---|---|---|
| Mapa świata | Globus lub płaska mapa, offline, z odtwarzaniem | Tak | Tak | Nie podano | Tak | Tak, według kraju rejestracji | Tak | Pokazywana w macOS 14+, w 0.2.4 bez geolokalizacji |
| Historia ruchu | 12 miesięcy | 12 miesięcy | 12 miesięcy | Bez wykresów; zablokowane połączenia w dzienniku systemowym | 12 miesięcy według dni, 14 dni szczegółowo | 30 dni według godzin, raport tygodniowy | Oś czasu do 60 minut; przechowywane 24 godziny, z możliwością zmiany | Wykres z pięciu minut, ostatnie 5000 połączeń |
| Sprawdzanie reputacji | AbuseIPDB, OTX, VirusTotal, OpenCTI, Shodan, Censys, urlscan.io, Tranco, OpenHash | Nie; pokazuje właściciela sieci | Nie podano; pokazuje właściciela sieci | VirusTotal w przeglądarce | Nie; pokazuje właściciela sieci, RDAP po kliknięciu | Nie; podpowiedzi z pobranych list blokowania | AbuseIPDB, OTX lub VirusTotal z Twoim kluczem; kanały danych o zagrożeniach | Nie podano |
| Znane podatności (CVE) programów, które się łączą | Python, Node.js, OpenSSL i curl na Twoim Macu; każdy inny program w NVD i OSV po kliknięciu | Nie | Nie podano | Nie | Nie | Nie podano | Nie podano | Nie podano |
| Ostrzega o nietypowym zachowaniu programów | Regularne połączenia (beacon), nietypowe wysyłanie, skanowanie portów, nowe porty nasłuchu, klucze jawnym tekstem i inne | Nie | Nie podano | Nie | Nie | Dzienne użycie danych | Regularne połączenia (beacon), wysyłanie, skanowanie portów, klucze jawnym tekstem i inne | Nie |
| Pomoc AI | Wyjaśnienie i werdykt, Twój dostawca lub na urządzeniu | Nie | Research Assistant, przez serwer producenta i zewnętrznego dostawcę AI (funkcja płatna) | Nie | Nie | Nie podano | Wyjaśnienia alertów od modelu lokalnego | Nie podano |
| Przechwytywanie pakietów | Przechwytywanie i analizator | Nie | Jeden program, do pliku `.pcap`, z wiersza poleceń | Nie | Nie | Eksport do `.pcap` | Przechwytywanie i inspekcja, ostatnie pakiety do `.pcap` | Nie podano |
| Szyfrowany DNS | DoT, DoH, DoQ (zobacz ograniczenia) | DoH, DoT, DoQ | DoH, DoT, DoQ | Nie | DoH, przez jego serwer proxy DNS | Nie podano | DoH, przez jego serwer proxy DNS | DoH, dla programów skierowanych przez Ciebie na jego eksperymentalny serwer proxy |
| AI, która pozostaje na Twoim Macu | Apple na urządzeniu (macOS 26), Ollama, własny serwer | Nie | Nie, jego asystent korzysta z serwera producenta | Nie | Nie | Nie podano | Ollama lub własny plik modelu | Nie podano |
| Zarządza plikiem hosts | Wersje, które przełączasz | Nie | Nie podano | Nie | Nie | Nie podano | Tylko własne wpisy blokujące | Nie podano |
| Czynności w aplikacji Skróty | Tak | Nie | Nie podano | Nie | Nie | Tak | Nie podano | Nie podano |
| Odinstalowanie z aplikacji | Tak | Tak | Tak | Tak | Tak | Usuwa swój filtr sieciowy; o samej aplikacji nie podano | Nie podano | Usuwa swój program pomocniczy, aplikację przez Homebrew |
| Pokazuje listę urządzeń w Twojej sieci | Tak, po uruchomieniu skanowania przez Ciebie | Nie | Nie podano | Nie podano | Nie | Nie podano | Tak, z tablicy ARP | Nie podano |
| Zapytanie do AI pokazywane przed wysłaniem | Tak, chyba że to wyłączysz | Brak AI | Tak | Brak AI | Brak AI | Nie podano | Nie podano | Nie podano |
| Serwer dla aplikacji AI (MCP) | Tak, domyślnie wyłączony; każda zmiana czeka na Twoje kliknięcie | Nie | Nie podano | Nie | Nie | Nie | Nie; sprawdza ustawienia serwerów MCP, z których korzystasz | Nie |
| Wiersz poleceń | `engfctl`, w aplikacji | `egron`, w aplikacji | Tak | Tylko instalacja, uaktualnienie, odinstalowanie i zakończenie | `freefirewall`, w aplikacji | `argus`, w aplikacji | `wiretap` uruchamia serwer, reszta przez jego API | Nie podano |
| Kontroluje programy, które przechwytują pakiety (`/dev/bpf`) | Raportuje lub blokuje je (domyślnie wyłączone) | Nie | Tak, przez reguły | Nie | Nie | Ostrzega | Nie podano | Nie podano |
| Zarządzanie przez organizację (MDM) | Tryb, reguły, blokada ustawień | Nie podano | Tak | Nie podano | Nie podano | Nie podano | Nie podano | Nie podano |

Narzędzia płatne:

| | eNGF | Outbound | Radio Silence | TripMode | Vallum | Murus |
|---|---|---|---|---|---|---|
| Mapa świata | Globus lub płaska mapa, offline, z odtwarzaniem | Tak, także globus 3D | Nie podano | Nie podano | Nie podano mapy; pokazuje lokalizację adresów | Nie podano |
| Historia ruchu | 12 miesięcy | Wykresy do 1 roku, sumy godzinowe bez ograniczenia; pojedyncze połączenia do 30 dni | Nie podano; pokazuje połączenia w czasie rzeczywistym | Raporty według sesji, dnia, tygodnia i miesiąca, dla aplikacji (funkcja płatna) | Nie podano; pokazuje bieżące połączenia | Dziennik `pf` w bazie danych; połączenia wychodzące to funkcja płatna |
| Sprawdzanie reputacji | AbuseIPDB, OTX, VirusTotal, OpenCTI, Shodan, Censys, urlscan.io, Tranco, OpenHash | Nie podano | Nie podano | Nie podano | Nie podano | Nie podano |
| Znane podatności (CVE) programów, które się łączą | Python, Node.js, OpenSSL i curl na Twoim Macu; każdy inny program w NVD i OSV po kliknięciu | Nie podano | Nie podano | Nie podano | Nie podano | Nie podano |
| Ostrzega o nietypowym zachowaniu programów | Regularne połączenia (beacon), nietypowe wysyłanie, skanowanie portów, nowe porty nasłuchu, klucze jawnym tekstem i inne | Nietypowe użycie danych, nowe kraje, nowe elementy śledzące | Nie podano | Nie podano | Nie podano | Nowe porty nasłuchu |
| Pomoc AI | Wyjaśnienie i werdykt, Twój dostawca lub na urządzeniu | Wyjaśnienie i asystent, Twój dostawca, na urządzeniu lub agent programistyczny | Nie podano | Nie podano | Nie podano | Nie podano |
| Przechwytywanie pakietów | Przechwytywanie i analizator | Przygotowuje polecenie Terminala dla jednego hosta, nie według aplikacji | Nie podano | Nie podano | Nie podano | Nie podano |
| Szyfrowany DNS | DoT, DoH, DoQ (zobacz ograniczenia) | DoH i DoT przez macOS; DoQ tylko przez jego serwer proxy, który w 2.0.2 nie działa w macOS 27 | Nie podano | Nie podano | Nie podano | Nie podano |
| AI, która pozostaje na Twoim Macu | Apple na urządzeniu (macOS 26), Ollama, własny serwer | Apple na urządzeniu, serwer lokalny | Nie podano | Nie podano | Nie podano | Nie podano |
| Zarządza plikiem hosts | Wersje, które przełączasz | Nie podano | Nie podano | Nie podano | Nie podano | Oznaczone jako eksperymentalne przy dodaniu w 2.0.1 |
| Czynności w aplikacji Skróty | Tak | Tak | Nie podano | Tak, także AppleScript | Nie podano | Nie podano |
| Odinstalowanie z aplikacji | Tak | Tak | Nie, przeniesienie do Kosza | Nie podano; strona wsparcia zaleca przeniesienie do Kosza | Nie, przeniesienie do Kosza | Nie podano |
| Pokazuje listę urządzeń w Twojej sieci | Tak, po uruchomieniu skanowania przez Ciebie | Nie podano | Nie podano | Nie podano | Nie podano | Nie podano |
| Zapytanie do AI pokazywane przed wysłaniem | Tak, chyba że to wyłączysz | Tak | Nie podano AI | Nie podano AI | Nie podano AI | Nie podano AI |
| Serwer dla aplikacji AI (MCP) | Tak, domyślnie wyłączony; każda zmiana czeka na Twoje kliknięcie | Tak; zmiany reguł czekają na Twoje zatwierdzenie | Nie podano | Nie podano | Nie podano | Nie podano |
| Wiersz poleceń | `engfctl`, w aplikacji | `outboundctl`, w aplikacji | Nie podano | Nie podano | Nie podano | Nie podano |
| Kontroluje programy, które przechwytują pakiety (`/dev/bpf`) | Raportuje lub blokuje je (domyślnie wyłączone) | Nie | Nie podano | Nie podano | Nie podano | Nie podano |
| Zarządzanie przez organizację (MDM) | Tryb, reguły, blokada ustawień | Tak, także podpisany kanał reguł | Nie podano | Nie podano | Nie podano | Nie podano |

## Funkcje, których eNGF nie ma

| Produkt | Opisywane funkcje, których brakuje w eNGF |
|---|---|
| Little Snitch | Reguły zezwalające w subskrybowanych grupach reguł (eNGF przyjmuje tylko reguły blokujące i listy); osobne zestawy reguł dla każdego użytkownika Maca (regułę eNGF można ograniczyć do jednego użytkownika) |
| LuLu | Ochrona przed zatrzymaniem przez inne programy (do wyboru, macOS 27); lista dozwolonych z pliku lub adresu, która wygrywa z regułami; interfejs w 13 językach; macOS od 10.15 do 14 |
| Egron | „Lockdown”, który zatrzymuje też reguły zezwalające i sieć lokalną (Pełna blokada w eNGF zachowuje jedno i drugie); reguły zezwalające w subskrybowanych grupach reguł i eksportowanie reguł jako `.lsrules` (obie funkcje płatne); interfejs w 12 językach; Mapy Apple jako mapa |
| FreeFirewall | Blokowanie za pomocą `pf`, poza filtrem aplikacji; interfejs w języku rosyjskim; macOS 13 i 14 |
| Argus | Poziomy blokowania reklam dla samych przeglądarek (eNGF oferuje listy reklam o trzech stopniach dla całego Maca); sprawdzanie strony: wczytuje ją ponownie i pokazuje każdy serwer oraz to, co go zablokowało; cofanie dowolnej zmiany jednym krokiem (eNGF cofa zmiany reguł i grup, resztę przez historię konfiguracji); reguły zezwalające w subskrybowanych grupach reguł; eksportowanie reguł jako `.lsrules`; elementy sterujące w centrum sterowania |
| Wiretap | Windows i Linux; raportowanie programów, które mają klucze i wysyłają dane do dostawcy AI; jednorazowe uruchomienie programu bez żadnej sieci; interfejs programistyczny HTTP (eNGF ma `engfctl` z wyjściem JSON); zbieranie zdarzeń z kilku komputerów; interfejs w 9 językach |
| PureFence | Blokowanie za pomocą `pf`, poza filtrem aplikacji; macOS 13 i 14 |
| Outbound | Podpisany kanał reguł; reguły zezwalające w subskrybowanych grupach reguł, które czekają na zatwierdzenie; eksportowanie reguł jako `.lsrules`; importowanie reguł Portmaster; filtry trybu skupienia; reguły i aplikacje w Spotlight; ustawienia telemetrii udokumentowane przez deweloperów, gotowe do skopiowania; interfejs w języku japońskim; macOS 14 |
| Radio Silence | macOS od 10.15 do 14 |
| TripMode | AppleScript; tryb prywatny, który przestaje zapisywać domeny; macOS od 11 do 14 |
| Vallum | Nazwa Wi-Fi jako warunek jednej reguły (w eNGF według niej przełącza się profil i włącza grupy reguł); macOS 14.6 |
| Murus | NAT i przekierowanie portów, port knocking i blokowanie zgadywania haseł (funkcje płatne); limity przepustowości według usługi; macOS 14.6 |

## Funkcje, które wyróżniają eNGF

- Z poziomu pytania o połączenie można sprawdzić adres w skonfigurowanych serwisach, poprosić własny model AI o werdykt i odpowiedzieć.
- Wersje pliku hosts, przełączane w aplikacji.
- Urządzenia w Twoich sieciach, z producentem, typem i systemem, obok połączeń z nimi.
- Zaobserwowana wymiana danych modeli AI działających na tym Macu oraz uruchomionych przez nie programów z internetem i siecią lokalną, z przełącznikiem, który tworzy zwykłą regułę blokującą.
- Znane podatności programów, które się łączą lub nasłuchują, obok reguł, które ograniczają taki program do znanych mu serwerów.
- Raporty o nowych aplikacjach po 1, 3 lub 7 dniach, z regułami utworzonymi na podstawie Twoich wyborów.
- Programy, które odczytują hasła i klucze albo szyfrują wiele plików, są raportowane i, jeśli chcesz, zatrzymywane (domyślnie wyłączone, wymaga pełnego dostępu do dysku).
- Przechwytywanie, analiza pakietów i reguły w tej samej aplikacji co zapora sieciowa.
- Sprawdzanie reputacji w serwisach, które oferują darmowy dostęp, obok wyjaśnień AI.
- Nic nie jest sprawdzane w sieci, dopóki tego nie skonfigurujesz lub nie klikniesz; od początku włączone jest tylko codzienne szukanie uaktualnień. Bez konta, bez analityki, bez serwera producenta.

## Obecne ograniczenia eNGF

- Interfejs jest przetłumaczony na sześć języków, ale żaden rodzimy użytkownik tych języków nie przeczytał go jeszcze w całości. `engfctl`, eksporty i dzienniki są po angielsku.
- Nie przetestowano na Macu z procesorem Intel, chociaż aplikacja jest dla niego budowana.
- eNGF jest za darmo do każdego użytku, ale dwa z serwisów, które może pytać, nie są: VirusTotal nie zezwala na używanie swojego darmowego API w produktach komercyjnych ani w procesach biznesowych, które nie dostarczają nowych plików, a Shodan sprzedaje komercyjne użycie InternetDB.
- Program, który za wcześnie zamyka swoją połowę zapytania DNS przez TCP, nie dostaje odpowiedzi przy włączonej ochronie DNS (ograniczenie macOS).
- Limity prędkości obejmują TCP i QUIC. Inny ruch UDP, na przykład rozmowy i gry, jest spowalniany tylko wtedy, gdy tak wybierzesz.
- Dzienny limit danych liczy tylko wtedy, gdy aplikacja działa; ustawiona już blokada obowiązuje także bez niej.
- Listy blokowania sprawdzają aliasy DNS tylko w zapytaniach, które eNGF widzi. DNS over HTTPS wewnątrz przeglądarki nie jest widoczny.
- Gdy nieznane połączenia są blokowane, kiedy eNGF jest zamknięty, programy bez reguły pozostają offline do czasu jego otwarcia.
- Szyfrowana synchronizacja reguł wymaga macOS 26.

Strony z porównaniami Outbound napisał jego deweloper; informacje o pozostałych narzędziach powyżej pochodzą ze stron ich twórców.

Widzisz błąd? Popraw wiersz i dodaj link do strony, która to potwierdza.
