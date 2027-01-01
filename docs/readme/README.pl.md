<p align="center">
  <img src="../../Resources/AppIcon.svg" width="112" height="112" alt="Logo eNGF">
</p>

<h1 align="center">eNGF</h1>

<p align="center">
  <strong>Endpoint Next-Generation Firewall dla systemu macOS.</strong><br>
  Reguły, zapobieganie włamaniom, routing, DNS i incydenty, dla Maca, na którym działa.
</p>

<p align="center">
  <a href="https://github.com/usenetj23/engf/releases/latest">Pobierz</a> |
  <a href="../FEATURES.md">Wszystkie funkcje</a> |
  <a href="COMPARISON.pl.md">Porównanie</a> |
  <a href="../PRIVACY.md">Prywatność</a>
</p>

<p align="center">
  <a href="../../README.md">English</a> |
  <a href="README.de.md">Deutsch</a> |
  <a href="README.es.md">Español</a> |
  <a href="README.fr.md">Français</a> |
  <a href="README.it.md">Italiano</a> |
  Polski |
  <a href="README.zh-Hans.md">简体中文</a>
</p>

<p align="center">To jest tłumaczenie, wiążąca jest <a href="../../README.md">wersja angielska</a>.</p>

<p align="center">
  <img src="../images/0.6.0/tour.webp" alt="Przegląd eNGF: reguły, wykrywanie włamań, incydenty, znane podatności, benchmark CIS, routing, sieć, globus i pliki z kluczami"><br>
  <a href="../images/0.6.0/tour.mp4?raw=true">Pobierz film</a> (MP4)
</p>

Większość zapór dla Maca odpowiada na jedno pytanie: czy ta aplikacja może się połączyć? eNGF działa jak zapora chroniąca całą sieć, tylko że dla jednego Maca. Stosuje reguły do połączeń wychodzących i przychodzących, szuka oznak włamania i może je blokować, steruje trasami i DNS, a to, co znajdzie, łączy w incydenty. Widzi też to, czego nie zobaczy urządzenie w sieci: jaki program stoi za połączeniem, co go uruchomiło i, jeśli to włączysz, jakie pliki z hasłami i kluczami czytał.

Dla systemu macOS 15 lub nowszego. Okna są natywne (SwiftUI i AppKit), a rdzeń jest napisany w języku Rust.

- **Za darmo, ze wszystkimi funkcjami.** Bez konta, bez analityki, bez serwera eNGF. Darowizny są mile widziane.
- **Cały system, a nie sam filtr**: IDS i IPS z regułami w stylu Suricaty i Snorta, wykrycia, incydenty z technikami MITRE ATT&CK, znane podatności (CVE) każdej aplikacji, sprawdzenie tego Maca według benchmarku CIS, routing z kill switchem, ochrona DNS, syslog i ustawienia zarządzane.
- **Reguły tak dokładne, jak potrzeba**: program, deweloper, skrypt, host, kraj, port, sieć, VPN lub czas.
- **Widzi więcej niż adresy**: kto uruchomił program, która reguła zdecydowała i dlaczego, protokoły, elementy śledzące, regularne połączenia (beacon) i skanowanie.
- **W Twoim języku**: angielski, chiński (uproszczony), francuski, niemiecki, włoski, polski i hiszpański, w każdym oknie, pytaniu i raporcie.
- **Domyślnie offline**: mapa, kraje i elementy śledzące są w aplikacji. Sprawdzanie w serwisach i AI są wyłączone, dopóki ich nie skonfigurujesz.
- **Jasne granice**: chroni Maca, na którym działa, a nie całą sieć, i nie odszyfrowuje TLS. Wiele głębszych zabezpieczeń jest wyłączonych, dopóki ich nie włączysz.

**Wersja 0.6.1 jest wydaniem testowym.** Jest w codziennym użyciu, ale spodziewaj się niedoskonałości. Stabilne wydanie jest planowane jako 1.0.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/language-pl-dark.webp">
  <img src="../images/0.6.0/language-pl-light.webp" alt="Monitor sieci: bieżące połączenia według aplikacji, nad nimi wykres, a obok reguła, która zdecydowała o zaznaczonym połączeniu">
</picture>

## Mapa jest globusem

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/map-dark.webp">
  <img src="../images/0.6.0/map-light.webp" alt="Mapa jako globus z zaznaczonymi połączeniami do Stanów Zjednoczonych, pod nią oś czasu, a obok kraje">
</picture>

Rysuje ją sam eNGF, bez żadnego serwisu z mapami. Obracaj globus, przybliżaj aż do miasta albo rozwiń go w płaską mapę. Linie są tak grube, jak ilość danych, które przeniosły, a po tych używanych w tej chwili biegnie światło. **Odtwórz** pokazuje ponownie ostatnie godziny lub dni, a każdy kraj można śledzić osobno albo zablokować.

<details>
<summary>Płaska mapa</summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/map-flat-dark.webp">
  <img src="../images/0.6.0/map-flat-light.webp" alt="Te same połączenia na płaskiej mapie świata">
</picture>

</details>

## Graf pokazujący, kto z kim rozmawia

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/traffic-graph-all-dark.webp">
  <img src="../images/0.6.0/traffic-graph-all-light.webp" alt="Graf ruchu z tym Makiem pośrodku, urządzeniami sieci lokalnej po jednej stronie i aplikacjami z ich serwerami po drugiej">
</picture>

Sieć lokalna po jednej stronie, internet po drugiej albo każde z nich osobno. Grupuj według aplikacji, kraju, sieci lub rodzaju ruchu, otwieraj grupę kliknięciem i twórz regułę z dowolnego punktu.

<details>
<summary>Sieć lokalna wokół routera</summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/traffic-graph-lan-dark.webp">
  <img src="../images/0.6.0/traffic-graph-lan-light.webp" alt="Graf ruchu sieci lokalnej: komputery, telefony, telewizor, inteligentny dom, drukarki i pamięci masowe wokół routera">
</picture>

</details>

## Ruch i to, co było w nim nietypowe

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/traffic-dark.webp">
  <img src="../images/0.6.0/traffic-light.webp" alt="Ruch z bieżącą prędkością, sumami w porównaniu z poprzednim dniem, wykresem z ponumerowanymi skokami i przepływem od aplikacji do witryn">
</picture>

Bieżąca prędkość na tle szczytowej, sumy w porównaniu z poprzednim okresem, największe skoki wraz z programami, które je spowodowały, oraz przepływ od programu przez kraj do witryny. Do 12 miesięcy historii.

## Pyta, gdy żadna reguła nie pasuje

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/alert-dark.webp">
  <img src="../images/0.6.0/alert-light.webp" width="420" alt="Pytanie, czy Code może połączyć się z GitHub, z sugestią wyuczoną na podstawie reguł">
</picture>

Połączenie czeka na Twoją odpowiedź: raz, na jakiś czas albo na stałe. Pytanie pokazuje program i jego podpis, serwer, jego sieć i kraj oraz to, co sugerują Twoje własne reguły. Jednym kliknięciem zapytasz AbuseIPDB, VirusTotal i inne serwisy albo własny model AI, jeśli chcesz, na swoim Macu.

## Reguły

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/rules-dark.webp">
  <img src="../images/0.6.0/rules-light.webp" alt="Reguły według aplikacji z dopasowaniami i ruchem oraz inspektor jednej reguły">
</picture>

Wygrywa najbardziej szczegółowa reguła albo obowiązuje kolejność od góry do dołu, jak w zaporach sieciowych. **Podgląd skutków** pokazuje przed zapisaniem, co reguła by zmieniła, a ryzykowne zmiany są cofane, jeśli ich nie zachowasz. Do tego blokada ruchu bez VPN, profile przełączane według sieci, listy blokowania, które mogą sprawdzać aliasy DNS, kierowanie ruchu przez interfejs lub serwer proxy oraz import z Little Snitch, LuLu i OpenSnitch. Reguły nadal obowiązują, gdy aplikacja jest zamknięta, a Ty wybierasz, czy nieznane połączenia są wtedy dozwolone, czy blokowane.

## Znane podatności w Twoich programach

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/flaws-dark.webp">
  <img src="../images/0.6.0/flaws-light.webp" alt="Monitor sieci z liczbą znanych podatności obok programu Python oraz jego wersją, wsparciem i podatnościami w szczegółach">
</picture>

Wersja programu, który się łączy lub nasłuchuje, okres jego wsparcia oraz znane podatności, od najgroźniejszych. Python, Node.js, OpenSSL i curl są porównywane na Twoim Macu z publicznymi listami. W przypadku każdego innego programu **Sprawdź online** pyta NVD i OSV, tylko po kliknięciu. Listy są wyłączone, dopóki ich nie włączysz.

## Wykrycia

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/detections-dark.webp">
  <img src="../images/0.6.0/detections-light.webp" alt="Wykrycia z ich priorytetem i tym, co każde z nich może blokować, oraz to, co znalazło zaznaczone">
</picture>

Ponad 40 wykryć, od regularnych połączeń (beacon) i tuneli DNS po nietypowe wysyłanie, nowe porty nasłuchu, klucze API wysyłane jawnym tekstem i protokoły przemysłowe, oznaczonych technikami ATT&CK i łączonych w incydenty. Każde może powiadamiać, blokować lub trafiać do serwera syslog. Reguły w stylu Suricata i Snort działają na bieżących połączeniach (podzbiór). Nic nie jest odszyfrowywane.

## Aplikacje AI mogą prosić, decyzja należy do Ciebie

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.1/ai-question-dark.webp">
  <img src="../images/0.6.1/ai-question-light.webp" width="420" alt="eNGF pyta, czy można wprowadzić zmianę zaproponowaną przez aplikację AI">
</picture>

Dzięki serwerowi MCP w `engfctl` Claude Desktop, Claude Code i inne aplikacje AI mogą odczytywać stan, reguły, dziennik i wykrycia oraz proponować zmiany. Każda zmiana czeka na Twoje kliknięcie w eNGF. Serwer nie otwiera żadnego portu i jest domyślnie wyłączony ([konfiguracja](../MCP.md)).

AI na Twoim Macu też jest obserwowana: widok **Modele lokalne** pokazuje, co Ollama, LM Studio i inne oraz uruchomione przez nie programy wysłały do internetu, i blokuje to jednym przełącznikiem. eNGF wymienia też serwery MCP, z których korzystają Twoje narzędzia, i wskazuje, co jest ryzykowne w ich ustawieniach.

## Pasek menu

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/menu-bar-panel-dark.webp">
  <img src="../images/0.6.0/menu-bar-panel-light.webp" alt="Panel paska menu: układ standardowy, układ z wybranymi sekcjami i widżetami oraz edytor widżetów">
</picture>

Panel, który układasz po swojemu, oraz element paska, który pokazuje prędkość, wykres, miernik albo samą ikonę. [Wszystkie warianty wyglądu](../FEATURES.md#menu-bar).

## Więcej okien

<details>
<summary>Dzienniki</summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/logs-dark.webp">
  <img src="../images/0.6.0/logs-light.webp" alt="Okno Dzienniki z najnowszymi połączeniami i regułą, która zdecydowała o każdym z nich">
</picture>

</details>

<details>
<summary>Przegląd konfiguracji</summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/configuration-overview-dark.webp">
  <img src="../images/0.6.0/configuration-overview-light.webp" alt="Przegląd konfiguracji z filtrowaniem, wykrywaniem, DNS i kontrolą ruchu">
</picture>

</details>

<details>
<summary>Profile</summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/profiles-dark.webp">
  <img src="../images/0.6.0/profiles-light.webp" alt="Profil Dom z jego zachowaniem i automatycznym przełączaniem">
</picture>

</details>

<details>
<summary>Ustawienia: Ogólne, Ochrona i Alerty</summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.1/settings-general-dark.webp">
  <img src="../images/0.6.1/settings-general-light.webp" width="620" alt="Ustawienia, Ogólne, z opcjami paska menu">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.1/settings-protection-dark.webp">
  <img src="../images/0.6.1/settings-protection-light.webp" width="620" alt="Ustawienia, Ochrona">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/settings-alerts-dark.webp">
  <img src="../images/0.6.0/settings-alerts-light.webp" width="620" alt="Ustawienia, Alerty">
</picture>

</details>

Okna pokazują dane z prawdziwego Maca, ograniczone do dobrze znanych programów i serwerów. Urządzenia w sieci lokalnej i ruch na pasku menu są zmyślone. Obrazy dopasowują się do jasnego lub ciemnego wyglądu.

W aplikacji są też: ochrona DNS z DoT, DoH i DoQ, przechwytywanie pakietów, profile pliku hosts, urządzenia w sieci LAN, narzędzia sieciowe, raporty PDF, widżety na biurku, szyfrowana synchronizacja między komputerami Mac i narzędzie wiersza poleceń `engfctl`. Zobacz [wszystkie funkcje](../FEATURES.md).

## Szybkość

Silnik reguł, zliczanie ruchu, wyszukiwanie, listy blokowania, detektory i parsery są napisane w języku Rust, bez pakietów (crates) innych autorów.

| | 0.2.1 | 0.3.0 |
|---|---|---|
| Decyzja o połączeniu, 1600 reguł | 47 µs | 3 µs |
| Wczytanie 572 000 wpisów list blokowania | 1,9 s | 0,3 s |
| Monitor sieci, otwarty tydzień z dużym ruchem | 16% rdzenia procesora | 2,5% |
| Otwarcie zapisu pakietów o rozmiarze 50 MB | 1,1 s | 0,06 s |

Zmierzono na jednym Macu podczas prac nad aplikacją.

## eNGF na tle innych

| | eNGF | Little Snitch | LuLu | Egron |
|---|---|---|---|---|
| Kod źródłowy | AGPL-3.0-or-later | Komercyjny | GPL-3.0 | AGPL-3.0-or-later |
| Cena | Za darmo, darowizny | Płatny | Za darmo | Za darmo, niektóre funkcje płatne jednorazowo |
| Połączenia przychodzące | Tak | Tak | Nie | Tak |
| Reguły według kraju | Tak | Nie | Nie | Tak |
| Sprawdzanie reputacji i werdykt AI w pytaniu o połączenie | Tak | AI przez producenta (funkcja płatna) | VirusTotal w przeglądarce | Nie |
| AI na własnym Macu | Tak | Nie | Nie | Nie |
| Kolejność reguł od góry do dołu | Opcjonalnie | Nie | Nie | Nie |
| Szyfrowany DNS | DoT, DoH, DoQ | DoT, DoH, DoQ | Nie | DoT, DoH, DoQ |
| Zarządza plikiem hosts | Tak | Nie podano | Nie | Nie |
| Subskrybowane grupy reguł | Reguły blokujące i listy | Tak | Nie | Tak (funkcja płatna) |
| Znane podatności (CVE) programów | Tak | Nie podano | Nie | Nie |
| Nieznane połączenia, gdy aplikacja jest zamknięta | Dozwolone albo blokowane, jeśli tak wybierzesz | Blokowane podczas uaktualniania macOS; poza tym nie podano | Dozwolone | Dozwolone albo blokowane, jeśli tak wybierzesz |
| Listy blokowania sprawdzają aliasy DNS | Tak (domyślnie wyłączone) | Nie podano | Nie | Nie |
| Serwer dla aplikacji AI (MCP) | Tak (domyślnie wyłączone) | Nie podano | Nie | Nie |

Na podstawie stron poszczególnych projektów i otwartego kodu źródłowego z grudnia 2026, a nie testów. [Pełne porównanie](COMPARISON.pl.md) obejmuje dwanaście narzędzi i wymienia to, czego eNGF nie ma.

## Instalacja

eNGF działa w systemie macOS 15 lub nowszym, na Macach z układem scalonym Apple i z procesorem Intel, z tego samego pliku do pobrania. **Intel: zbudowano, ale nie przetestowano na prawdziwym Macu.** Jeśli używasz takiego Maca, [zgłoś](https://github.com/usenetj23/engf/issues), co działa, a co nie.

1. Pobierz obraz dysku z [najnowszego wydania](https://github.com/usenetj23/engf/releases/latest) i przeciągnij **eNGF** do folderu **Aplikacje**. macOS uruchamia filtr tylko stamtąd.
2. Otwórz aplikację i zezwól na rozszerzenie w **Ustawienia systemowe › Ogólne › Rzeczy i rozszerzenia otwierane podczas logowania › Rozszerzenia sieciowe**, a następnie zezwól na filtr treści.

Do tego czasu eNGF tylko monitoruje i nie może blokować. Uaktualnia się samodzielnie. Aby go usunąć, wybierz **Odinstaluj eNGF…** w menu eNGF ([ręcznie](../../UNINSTALL.md)).

Do samodzielnego zbudowania potrzebne są Xcode, Rust i zespół dewelopera Apple z uprawnieniem Network Extension: zobacz [CONTRIBUTING.md](../../CONTRIBUTING.md).

### Sprawdź pobrany plik

```bash
gh release verify-asset v0.6.1 eNGF-0.6.1.dmg -R usenetj23/engf
shasum -a 256 eNGF-0.6.1.dmg
spctl -a -vv /Applications/eNGF.app
codesign -dv /Applications/eNGF.app 2>&1 | grep TeamIdentifier
```

Suma kontrolna jest podana przy wydaniu. Oficjalna kompilacja zgłasza `source=Notarized Developer ID` i `TeamIdentifier=2A2899WYBX`.

## Prywatność

Reguły, historia i ustawienia pozostają na Twoim Macu. eNGF raz dziennie szuka własnych uaktualnień, co można wyłączyć, a poza tym łączy się tylko w związku z tym, co włączysz lub uruchomisz. [docs/PRIVACY.md](../PRIVACY.md) wymienia każde możliwe połączenie i to, co otrzymuje druga strona.

## Wsparcie i współtworzenie

eNGF jest za darmo i każda funkcja działa bez płacenia. Jeśli chcesz wesprzeć projekt: [GitHub Sponsors](https://github.com/sponsors/usenetj23).

Zobacz [CONTRIBUTING.md](../../CONTRIBUTING.md) i [kodeks postępowania](../../CODE_OF_CONDUCT.md). Problemy z bezpieczeństwem zgłaszaj prywatnie, jak opisano w [SECURITY.md](../../SECURITY.md). [docs/RULES.md](../RULES.md) wyjaśnia, jak dopasowywane są reguły.

## Podziękowania i licencja

eNGF wywodzi się z projektu [Egron](https://github.com/Azzurriii/egron) i używa detektorów napisanych od nowa na podstawie [Wiretap](https://github.com/aixisstudio/Wiretap). Geolokalizacja IP i sieci: [DB-IP](https://db-ip.com) (CC BY 4.0). Wygląd globusa inspirowany jest projektem [Orbite](https://github.com/MatisMLDR/Orbite). [NOTICE.md](../../NOTICE.md) wymienia cały kod i dane pochodzące od innych.

[GNU Affero General Public License v3.0 lub nowsza](../../LICENSE). O nazwie i ikonie: [TRADEMARKS.md](../../TRADEMARKS.md).
