# Wyniki weryfikacji 0.1.0

Testy przeprowadzono 1 stycznia 2027 w odizolowanym środowisku Linuksa. Stan wydania to wersja do prób. Nie zmieniano systemu użytkownika, nie uruchamiano jego GDM ani usług Docker.

| Sprawdzenie | Wynik | Co potwierdzono |
|---|---|---|
| Biblioteka, Python 3.12 | 29/29 | Wybór reguł, błędny właściciel, brak praw, ACL, blokady, zmiana tożsamości katalogu, odczyt po zmianie, częściowa zmiana i JSON |
| Te same testy, Python 3.13 | 29/29 | Powtórzenie tego samego zestawu na drugim interpreterze |
| Trasy Click, FixOS 2.10.0 | 8/8 | Przekazywanie opcji, obsługa błędów, brak wywołania starego agenta i sprzątania. Testy z atrapą funkcji głównej |
| Przenośne CLI, prywatne tmpfs | 13 zaliczonych, 1 pominięty | Rzeczywiste korekty trybu, powtórzenie bez zmian, osobny bind mount, maska lokalna, dpkg, dowiązanie, plik zwykły, zachowanie wpisu gniazda i blokady |
| Te same przypadki przez CLI FixOS po łatce i zainstalowany wheel | 13 zaliczonych, 1 pominięty | Ten sam zestaw na rzeczywistym kodzie CLI oraz biblioteki, bez podmiany funkcji naprawczej |
| Wtyczka | OK | Odkrycie przez `PluginRegistry._register_external()`, 8 wyników, serializacja JSON, brak komend i zapisu |
| Odtworzenie | 4 warianty zgodne | Syntetyczne kombinacje właściciela i trybu. Wykonano komendę z planu CoTutorial |
| Paczka | OK | Wheel zbudowany i zainstalowany offline. Zgodność modułów źródłowych w wheelu i uruchamiaczu. Sprawdzone zastosowanie i odwrócenie łatki |

## Zakres testów

- Na obu trasach integracyjnych niedostępne było utworzenie nasłuchującego gniazda AF_UNIX. Środowisko zwracało EPERM. Oddzielny przypadek sprawdził niezmieniony i-węzeł typu gniazdo i plik blokady. Nie potwierdzono ciągłości aktywnego połączenia.
- Prywatna przestrzeń identyfikatorów odwzorowuje jeden UID. Przejście `1000 → 0` i zmiany w katalogu runtime testowano z kontrolowanymi metadanymi. W testach z tmpfs rzeczywistą zmianą była operacja chmod. Nie potwierdzono rzeczywistej zmiany UID na stacji z GDM.
- Wykorzystano wybrane moduły z rewizji `30e4d0ea5975b2c0d04f92e932c7efa82e68a6b6` projektu semcod/fixos. Nie wykonano pełnego CI, procedury zarządzania zadaniami repozytorium ani publikacji. Nie zainstalowano na stacji użytkownika żadnej aktualizacji.
- Brak programu CoTutorial w środowisku testowym. Wykonano lokalnie sondę syntetyczną. Nie wystawiono podpisanego pokwitowania.

## Powtarzanie

Testy podstawowe i przenośne opisuje README. Do powtórzenia testów natywnych potrzebujesz kopii FixOS po zastosowaniu łatki oraz katalogu z zainstalowanym wheelem. Poniższe zmienne wskazują zaufane katalogi na dysku. Test systemowy wymaga `/usr/bin/python3`, util-linux oraz `/usr/sbin/chroot`. Użytkownik pozostaje bez uprawnień administratora na hoście.

```bash
export FIXACCESS_TEST_NATIVE_DIR=/absolutna/sciezka/do/fixos
export FIXACCESS_TEST_WHEEL_DIR=/absolutna/sciezka/do/instalacji-testowej
python3 -m pip install --no-deps --no-index --target "$FIXACCESS_TEST_WHEEL_DIR" dist/*.whl
PYTHONPATH="$FIXACCESS_TEST_NATIVE_DIR:$FIXACCESS_TEST_WHEEL_DIR" python3 -B tests/check_plugin.py
export FIXACCESS_TEST_CLICK_DIR="$(python3 -c 'import click,os; print(os.path.dirname(click.__file__))')"
FIXACCESS_TEST_NATIVE=1 ./tests/linux-integration.sh
```

Pliki tekstowe w tym katalogu zawierają wyniki poszczególnych przebiegów. Nie należy dodawać liczby powtórzeń tych samych przypadków do liczby unikalnych scenariuszy.
