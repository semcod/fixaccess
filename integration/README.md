# Natywne polecenie FixOS do naprawy uprawnień

Łatka `fixos-fix-auto.patch` jest przygotowana dla [semcod/fixos 2.10.0, rewizja 30e4d0e](https://github.com/semcod/fixos/tree/30e4d0ea5975b2c0d04f92e932c7efa82e68a6b6). Samo zainstalowanie pakietu `semcod-fixaccess` udostępnia wtyczkę diagnostyczną. Do rozpoznania polecenia przez istniejący program FixOS potrzebna jest też ta zmiana w CLI.

## Co się zmienia

Click rozpoznaje dwa kolejne argumenty `fix auto` przed wczytaniem modułów agenta. Wywołuje `fixaccess.cli.main` w tym samym procesie i przekazuje kod wyjścia. Nie uruchamia czyszczenia dysku, komend z powłoki ani analizy LLM. Brak biblioteki powoduje błąd. Dotychczasowe `fixos fix` i `fixos auto` zachowują swoje znaczenie. Szczególnie ważne jest zachowanie słowa `fix`, ponieważ samo `fixos auto` może uruchomić inne działania.

## Integracja w repozytorium

To propozycja zmiany do przeglądu. W czystym drzewie roboczym dla zadania FixOS należy uwzględnić w zakresie `fixos/cli/main.py`, `fixos/cli/shared.py`, `fixos/cli/fix_auto_cmd.py` i `tests/test_fix_access_auto.py`. Uruchom polecenia w katalogu głównym takiego drzewa, podstawiając pełną ścieżkę do łatki.

Porównaj wynik `git rev-parse HEAD` z bazą `30e4d0ea5975b2c0d04f92e932c7efa82e68a6b6`. Przy innej rewizji przejrzyj zmiany w obsłudze poleceń przed zastosowaniem łatki. W przypadku konfliktu zatrzymaj integrację.

```bash
PATCH=/pełna/ścieżka/fixos-fix-auto.patch
git apply --check --whitespace=error "$PATCH" && git apply --whitespace=error "$PATCH"
python3 -m unittest discover -s tests -p test_fix_access_auto.py -v
```

Uruchom też pełne testy i kontrole wymagane przez repozytorium dla docelowego zadania.

W środowisku testowym z zależnościami FixOS zainstaluj lokalny wheel `semcod-fixaccess` w tym samym interpreterze co FixOS. Z katalogu roboczego wykonaj wyłącznie próbę bez zapisu.

```bash
python3 -m fixos.cli fix auto --help
python3 -m fixos.cli fix auto --dry-run --json --only x11 --only ice
python3 -m fixos.cli --dry-run fix auto
```

Po zbudowaniu i zainstalowaniu poprawionej wersji FixOS w zaufanym środowisku sprawdź `fixos fix auto --help` oraz `fixos fix auto --dry-run`. Właściwe polecenie to `fixos fix auto`. Przy wykonywaniu z uprawnieniami administratora używaj pełnej ścieżki do zweryfikowanej instalacji kontrolowanej przez administratora. Nie uruchamiaj przez sudo edytowalnej instalacji, interpretera z prywatnego venv ani kodu z zapisywalnego przez innych katalogu.

## Weryfikacja łatki

Sprawdzono na wybranych oryginalnych modułach FixOS z przypiętej rewizji w środowisku Python 3.12 i Click 8.4.2. Osiem testów jednostkowych potwierdza przekazywanie argumentów i kodu wyjścia, oba położenia opcji próbnej, odmowę nieznanych opcji, pomoc i wersję bez zapisu, zachowanie dotychczasowych tras oraz pominięcie agenta i czyszczenia także przy braku biblioteki. Testy tras korzystają z kontrolowanej atrapy funkcji naprawczej. Sprawdzono też `git apply --check` i odwracalność zmian w kodzie. Pełny zestaw CI repozytorium pozostaje do uruchomienia przy integracji.

Przed zatwierdzeniem zmiany można cofnąć samą łatkę przez `git apply --reverse --check "$PATCH"`, a po powodzeniu `git apply --reverse "$PATCH"`. Odwrócenie łatki nie zmienia uprawnień katalogów systemowych.
