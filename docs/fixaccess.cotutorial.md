# CoTutorial · odtworzenie i kontrola po incydencie X11

Cel procedury to potwierdzenie, że program odróżnia problem właściciela od złego trybu i poprawnego stanu. Uruchom ją z katalogu paczki. Automatyczny krok używa tylko sztucznych danych.

## 1. Odtworzenie bez zmian na hoście

```bash
PYTHONPATH=src python3 -B examples/replay.py
PYTHONPATH=src python3 -B -m unittest discover -s tests -v
```

Oczekiwane decyzje to zmiana właściciela, zmiana właściciela i trybu, zmiana trybu oraz brak operacji. Przedostatni wiersz to podsumowanie JSON (`schema: semcod.fixaccess.replay/v1`, `version`, `report_sha256`, `synthetic: true`, `host_repair_attested: false`), a ostatni wiersz odtworzenia zawiera `FIXACCESS_REPLAY_OK`. Przypadek odwzorowuje UID z usterki, GID i warianty trybu są syntetyczne — zweryfikowany receipt nigdy nie poświadcza naprawy hosta.

## 2. Opcjonalne potwierdzenie przez narzędzie CoTutorial

Po sprawdzeniu treści planu, w świeżym katalogu paczki, jeśli masz zainstalowane narzędzie CoTutorial, możesz wykonać ten sam krok i zweryfikować jego lokalne pokwitowanie.

```bash
cotutorial run cotutorial.json --executor standard --allow-shell-probes --command-timeout 60 --receipt-out receipt.json --json
cotutorial receipt verify receipt.json --json
```

Weryfikacja dotyczy tylko odtworzenia. Nie uprawnia do zmian systemowych. Format opracowano według przykładu [semcod/fixgpu](https://github.com/semcod/fixgpu/blob/da831b5e39e9728a9a6f6966a327edc2790d68e3/cotutorial.json).

## 3. Oddzielny podgląd na stacji

```bash
./bin/fixos fix auto --only x11 --only tmp --dry-run --json
stat -c '%u:%g %a %n' /tmp /tmp/.X11-unix
findmnt -T /tmp/.X11-unix -o TARGET,FSTYPE,OPTIONS
```

Porównaj lokalne reguły oraz stan katalogów. Odmowa lub niestandardowa polityka kończy automatyczny etap dla danego obiektu. Nie usuwaj katalogu, gniazd ani plików blokad. Program nie wyłącza sesji.

## 4. Weryfikacja po wybranej naprawie

Jeżeli wybrano naprawę opisaną w README, powtórz etap 3. Dla X11 sprawdź `0:0 1777`, brak kolejnych planowanych operacji i możliwość zalogowania. Potwierdzenie ekranu logowania jest osobnym kryterium. Jeśli GDM pozostaje w stanie awarii, sprawdź `systemctl status display-manager --no-pager` i aktualne wpisy `journalctl -b -u gdm.service -n 40 --no-pager`. Restart może przerwać sesje, dlatego jest poza automatem.

## 5. Gdy problem wraca

Zanotuj godzinę, ID reguły, stan przed i po, i-węzeł i informację o ostatnim rozruchu. Porównaj stan po uruchomieniu hosta i po uruchomieniu używanych usług. Sprawdź lokalnie, czy jakiś kontener ma zapis do katalogu X11. Widoczność montowania lub zbieżność czasowa to wskazówka. Potwierdzenie sprawcy wymaga osobnego dowodu. Nie umieszczaj pełnego środowiska, zawartości katalogu domowego ani danych logowania w zgłoszeniach.
