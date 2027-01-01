# Semcod FixAccess 0.1.0

Lokalna biblioteka Pythona dla Linuksa, wtyczka diagnostyczna FixOS i propozycja dodania polecenia `fixos fix auto` w FixOS 2.10.0. Wersja do testów. Wymaga Pythona 3.10+ i dostępnego procfs. Rdzeń korzysta tylko z biblioteki standardowej.

Pierwsza reguła odpowiada awarii ekranu logowania GNOME. Mutter zgłaszał niewłaściwego właściciela `/tmp/.X11-unix`. Na stacji pomogło ustawienie `root:root 1777` i ponowne uruchomienie GDM. Samo odchylenie uprawnień nie przesądza, dlaczego wystąpił problem. Ta wersja weryfikuje metadane. Nie restartuje GDM i nie sprawdza działania pulpitu.

## Start bez instalowania pakietów

Po rozpakowaniu ZIP przejdź do katalogu z tym plikiem. Na komputerze docelowym użyj kopii ze znanego źródła w prywatnym katalogu. Zobacz, co zmieniłby program.

```bash
sha256sum --check SHA256SUMS
./bin/fixos fix auto --dry-run
./bin/fixos fix auto --only x11 --dry-run --json
```

Jeśli po rozpakowaniu brakuje prawa do wykonania, użyj `/usr/bin/python3 -IS ./bin/fixos fix auto --dry-run`. Kod wyjścia 1 oznacza, że istnieje plan. Tryb próbny nie zapisuje zmian.

Do użycia polecenia w dokładnej postaci bez instalacji wystarczy ograniczyć zmianę PATH do jednej podpowłoki. Wariant przenośny obsługuje wyłącznie `fix auto`. Nie zastępuje systemowego programu FixOS.

```bash
( export PATH="$PWD/bin:$PATH" && fixos fix auto --dry-run )
```

### Naprawa

We własnej sesji użytkownika `./bin/fixos fix auto` może zawęzić prawa jego katalogu runtime. Jeżeli pozostałe zmiany wymagają administratora, zobaczysz `needs_root`. Narzędzie nie wywołuje samo sudo. Do zmian systemowych użyj sprawdzonej, należącej do administratora kopii. Poniższe polecenia tworzą nowy katalog wersji. Wykonaj je po weryfikacji źródła. Gdy katalog już istnieje, zakończ tę instalację i sprawdź jego zawartość.

```bash
sudo mkdir -m 0755 /usr/local/semcod-fixaccess-0.1.0 &&
sudo install -o root -g root -m 0755 ./bin/fixos /usr/local/semcod-fixaccess-0.1.0/fixos &&
sudo /usr/local/semcod-fixaccess-0.1.0/fixos fix auto --dry-run
```

Dla opisanego przypadku ogranicz zakres do X11.

```bash
sudo /usr/local/semcod-fixaccess-0.1.0/fixos fix auto --only x11
stat -c '%u:%g %a %n' /tmp /tmp/.X11-unix
```

Dla wszystkich obsługiwanych przypadków systemowych wykonaj poniższe polecenie i ponów kontrolę. W sesji administratora reguła użytkownika jest pomijana.

```bash
sudo /usr/local/semcod-fixaccess-0.1.0/fixos fix auto
sudo /usr/local/semcod-fixaccess-0.1.0/fixos fix auto --dry-run --json
```

Nie uruchamiaj przez sudo kodu z niezaufanego katalogu. Suma kontrolna wykrywa zmianę względem dołączonej listy, nie poświadcza autora. Zmiany dotyczą tylko metadanych bieżących katalogów. Program nie podmienia pakietów systemowych i nie instaluje usługi w tle.

### Pełny FixOS

Sam wheel instaluje `fixaccess` i punkt wejścia `fixos.diagnostics`. Do obsługi nowego polecenia w głównym CLI służy [łatka i instrukcja integracji](integration/README.md). Po jej wdrożeniu w tym samym środowisku co wheel można używać `fixos fix auto`. Istniejące `fixos auto` w wydaniu 2.10.0 może obejmować sprzątanie dysku. To inne polecenie.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install --no-index --no-deps dist/*.whl
.venv/bin/fixaccess check --json
.venv/bin/fixaccess auto --only runtime
```

## Reguły

| ID | Obiekt | Działanie przy spełnionych warunkach |
|---|---|---|
| `x11` | `/tmp/.X11-unix` | Przywrócenie `0:0 1777` |
| `ice` | `/tmp/.ICE-unix` | Ta sama korekta dla ICE |
| `xim` | `/tmp/.XIM-unix` | Ta sama korekta dla metod wprowadzania |
| `font` | `/tmp/.font-unix` | Ta sama korekta dla gniazd fontów |
| `tmp` | `/tmp` | Dodanie sticky bitu do `0777`. Również `0755 → 1777` na montowaniu rodzica. Wymagane `0:0` |
| `vartmp` | `/var/tmp` | Jak wyżej, bez podążania za dowiązaniami |
| `runtime` | `/run/user/<uid>` | Tylko własny katalog XDG na tmpfs, usunięcie dostępu grupy i pozostałych do `0700` bez zmiany UID/GID |
| `shm` | `/dev/shm` | Wyłącznie porównanie metadanych z typowym `0:0 1777`. Przy odchyleniu sprawdź montowanie |

Opcję `--only` można powtarzać. Identyfikatory są z góry ustalone. Program nie wykonuje komend z raportów, logów, zmiennych środowiska lub modelu językowego. Nie przyjmuje dowolnej ścieżki.

## Warunki i granice automatyzacji

- Operacje na katalogach systemowych wymagają jednoznacznego wpisu `tmpfiles.d` z trybem `1777` i właścicielem `root:root`. Program rozpoznaje typowe dyrektywy katalogów, maski i wybrane konflikty. Jest to ograniczony parser. Przy niestandardowych dyrektywach sprawdź lokalną politykę osobno. Nie uruchamia `systemd-tmpfiles --clean` ani nie zapisuje konfiguracji.
- Katalogi gniazd wymagają prawidłowego `/tmp`. Dozwolone tryby wejściowe to `0755`, `0777`, `1755` i `1777`. Zmiana z trybu bez prawa zapisu dla pozostałych wymaga pustego katalogu. Przy `0777` lub `1777` dopuszczalne są wyłącznie wpisy gniazd, maksymalnie 128. Program nie modyfikuje zawartości ani plików blokad. Brak opcjonalnego katalogu oznacza pominięcie.
- Przy zapisie sprawdzane są m.in. ACL, właściciel rodzica, lokalne montowanie, UID przepełnienia w katalogach gniazd, typ obiektu, zmiana i-węzła i czas ostatniej zmiany metadanych. Wykryte typowe kontenery i WSLg blokują zapis. W przypadku dystrybucji ze specjalnym modelem uprawnień, współdzielonych hostów i niestandardowych przestrzeni montowań zacznij od próby i sprawdź wyniki ręcznie.
- Korekta właściciela i trybu wymaga dwóch niezależnych operacji. Po częściowej zmianie zachowaj JSON i ponów kontrolę. Program nie oddaje automatycznie katalogu systemowego poprzedniemu użytkownikowi. Nie gwarantuje transakcji przy równoległych zmianach wykonywanych przez inne procesy.
- Stan `ok` dotyczy porównanych UID/GID i trybu. Nie potwierdza pełnej sprawności usług lub ACL. Gdy podgląd rozpoznaje możliwość naprawy `/tmp`, stan `deferred` uprzedza, że ocena potomnych katalogów nastąpi po tej zmianie. W trybie wykonania po naprawie `/tmp` są ponownie oceniane w kolejności reguł. Dla kontroli etapami użyj `--only tmp`, następnie ponów podgląd.
- Kontrole pomijają dane logowania, zawartość katalogów domowych, treść gniazd, ustawienia sterowników, SSH i Docker. Nie wyłączają SELinux ani AppArmor. Nie ma napraw rekurencyjnych, wysyłania danych, uruchamiania LLM ani restartu usług.

## API i wynik

```python
from fixaccess import run

preview = run(only=["x11", "ice"])
print(preview["results"])
# W zaufanej aplikacji po wybraniu zakresu można wykonać run(apply=True, only="x11").
```

Raport `semcod.fixaccess.report/v1` zawiera przed i po, listę planowanych oraz zakończonych wywołań, powód i licznik statusów. Pole `after` jest puste bez przeprowadzonego zapisu. JSON trafia na stdout. Aby zachować raport, przekieruj go do nowego prywatnego pliku poza katalogami tymczasowymi.

| Kod | Znaczenie |
|---|---|
| 0 | Zgodne metadane, potwierdzona naprawa albo pominięcie opcjonalnego obiektu |
| 1 | W podglądzie są zaplanowane zmiany |
| 2 | Błędne argumenty lub nieobsługiwana platforma |
| 3 | Potrzebne uprawnienia administratora |
| 4 | Co najmniej jedna reguła zablokowana do przeglądu |
| 5 | Błąd wykonania lub częściowa zmiana. Sprawdź `completed` i `after` |

Przy wielu wynikach zwracany jest najwyższy kod. Pozostałe niezależne reguły mogą zakończyć się powodzeniem.

## Testy i aktualizacja

```bash
PYTHONPATH=src python3 -B -m unittest discover -s tests -v
./tests/linux-integration.sh
```

Drugi zestaw uruchom jako zwykły użytkownik w prywatnym katalogu poza `/tmp`, `/var` i `/run`. Wymaga Linux user namespaces, mount namespaces i util-linux. Gdy host nie pozwala na izolację, zestaw się zatrzyma. Nie stosuj obejścia przez sudo. Testy tworzą tymczasowe systemy plików w nowej przestrzeni montowań, które znikają po wyjściu.

Przebudowa uruchamiacza wymaga `python3 build_portable.py`. Wheel można zbudować przez `python3 -m pip wheel --no-deps --no-build-isolation --no-index --wheel-dir dist .` w środowisku z narzędziami z pyproject.toml. Wydanie zawiera [plan](PLAN.md), [procedurę](docs/fixaccess.cotutorial.md), [źródła](docs/RESEARCH.md) i [wyniki](proof/RESULTS.md).
