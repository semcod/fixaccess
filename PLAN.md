# Semcod FixAccess · plan aktualizacji FixOS

**Stan na 1 stycznia 2027** · Wersja lokalna 0.1.0 do testów. Proponowana paczka `semcod-fixaccess`, import `fixaccess`. Integracja docelowa w [semcod/fixos 2.10.0](https://github.com/semcod/fixos/tree/30e4d0ea5975b2c0d04f92e932c7efa82e68a6b6). Ten plan i identyfikatory FA służą do przygotowania zadań. Nie są numerami przydzielonymi przez GitHub ani Planfile.

## 1. Cel i decyzja

Operator w terminalu lub TTY uruchamia `fixos fix auto --dry-run`, a następnie `fixos fix auto`. Polecenie rozpoznaje niewłaściwe uprawnienia, wykonuje ograniczone zmiany zgodnie z regułami hosta, odczytuje stan końcowy i podaje przyczynę każdej odmowy. Naprawa systemowa wymaga uruchomienia z odpowiednimi prawami. Program nie podnosi ich sam. Sesja zwykłego użytkownika odpowiada za własne `XDG_RUNTIME_DIR`.

Wybrałem osobny pakiet Pythona z integracją FixOS. Pozwala go używać z TTY bez ładowania agenta AI. Zostawiam pomiary GPU w FixGPU. W FixOS korzystam z istniejącego [rejestru wtyczek](https://github.com/semcod/fixos/blob/30e4d0ea5975b2c0d04f92e932c7efa82e68a6b6/fixos/plugins/registry.py). Zapis wymaga osobnego, dokładnego rozpoznania słów `fix auto` w Click. Bez tej zmiany instalacja samego wheela dodaje diagnostykę i polecenie `fixaccess`. Dołączony uruchamiacz obsługuje `./bin/fixos fix auto` od razu.

## 2. Zakres dostarczony w 0.1.0

| ID | Element | Zaimplementowane zachowanie | Kryterium weryfikacji |
|---|---|---|---|
| FA-01 | API i CLI | Domyślny odczyt, jawne `apply=True`, lista ID, `--only`, JSON, kody wyniku | Brak zapisu podczas próby. Nieznane ID odrzucone przed pierwszą zmianą |
| FA-02 | Katalogi X11, ICE, XIM i fontów | Poprawa właściciela i grupy oraz trybu na `0:0 1777` w obsługiwanych stanach | Odtworzenie UID 1000, zachowanie gniazd, kolejny przebieg bez zmian |
| FA-03 | `/tmp`, `/var/tmp` | `0777 → 1777`, dodatkowo `0755 → 1777` na montowaniu rodzica. UID i GID muszą być 0 | Zła tożsamość lub nieznany tryb zatrzymują zapis. Dzieci są oceniane dopiero po przywróceniu rodzica |
| FA-04 | Sesja i pamięć współdzielona | Zawężenie trybu własnego katalogu runtime do `0700` na tmpfs. Odczyt `/dev/shm` | Brak przejęcia obcej sesji i brak zmiany montowania |
| FA-05 | Ograniczenia systemowe | Kontrola tożsamości, typu, rodzica, ACL, montowania, selekcji reguł i odczytu końcowego | Dowiązanie, inny i-węzeł, lokalna maska i konflikt dpkg nie mogą dostać wyniku `repaired` |
| FA-06 | Integracja | Wtyczka `fixos.diagnostics`, łatka Click, przenośny uruchamiacz i wheel | Obsługa `fixos fix auto` bez wejścia do obsługi LLM i sprzątania dysku. Dotychczasowe trasy pozostają oddzielne |
| FA-07 | Dowody | Syntetyczny przypadek, testy, raport JSON, plan CoTutorial do odtworzenia lokalnego | Wyraźne rozróżnienie wyników symulacji, testu Linuksa i weryfikacji graficznej |

## 3. Zadania przed włączeniem do głównego wydania

| ID / priorytet | Zadanie i miejsca zmian | Zależność | Kryterium odbioru |
|---|---|---|---|
| FA-08 · P0 | Próba na osobnej maszynie wirtualnej Ubuntu z GDM, dwoma UID i aktywnym XWayland. Zapisz wyłącznie wymagane metadane przed i po. Użyj migawki do odtworzenia środowiska | FA-02, FA-05 | Rzeczywista zmiana UID 1000 na 0 dla przygotowanego katalogu. Logowanie działa, drugie wywołanie nie zapisuje nic. Osobno potwierdź zachowanie aktywnego połączenia AF_UNIX |
| FA-09 · P0 | Przypadki Ubuntu i Fedora z tmpfs, ext4 i Btrfs, ACL, lokalną polityką administratora, WSLg i montowaniem z kontenera. Dodaj pliki testowe do `tests/` | FA-05 | Zero zmian w testach wymagających odmowy. Dla każdej odmowy stabilny kod. Rozróżnij lokalne konfiguracje niewspierane przez ograniczony parser. Sprawdź również tryb bez uprawnień |
| FA-10 · P0 | Wyznacz aktualną bazę FixOS. W istniejącym procesie WellManifest sprawdź aktywne zadania i zakres prac. Dla zadania aplikacji obejmij `fixos/cli/main.py`, `fixos/cli/shared.py`, `fixos/cli/fix_auto_cmd.py`, `tests/test_fix_access_auto.py`. Zastosuj łatkę dopiero po `git apply --check` | FA-06 | Pełne testy FixOS, kontrola projektu, brak zmiany semantyki `fix`, `auto`, `quickfix`. Globalny i lokalny `--dry-run` mają pierwszeństwo. Brak pakietu zatrzymuje tryb auto |
| FA-11 · P0 | W zadaniu integracji dodaj opcjonalną zależność do `pyproject.toml`, zaktualizuj właściwy plik blokady wersji, instrukcję instalacji i wersję produktu zgodnie z polityką repozytorium | FA-08–10 | Instalacja z zależnością i bez niej w czystych środowiskach. Test importu i rejestracji, sprawdzenie pełnego CLI i odinstalowania. Nie wymuszać instalacji zależności na pozostałych platformach |
| FA-12 · P0 | Ustabilizuj schemat raportu oraz przypadek częściowej zmiany. Dodaj pełny test CoTutorial na narzędziu używanym w ekosystemie | FA-07 | Zweryfikowany receipt z wersją, skrótem raportu i wynikiem odczytu. Brak poświadczenia naprawy hosta na podstawie syntetycznego odtworzenia |

**Warunek wydania** obejmuje ukończenie FA-08–12, przegląd operacji z uprawnieniami administratora i potwierdzony test wycofania aktualizacji. Współdzielony host, zmiana polityki lokalnej w trakcie pracy lub nietypowe montowanie wymagają osobnej oceny. Nie wolno zakładać, że pomyślna korekta metadanych potwierdza działanie pulpitu.

## 4. Rozpoznawanie nawrotów i kolejne przypadki

| ID / etap | Co dodać | Domyślny zakres | Kryterium odbioru |
|---|---|---|---|
| FA-13 · P1 | `fixaccess explain` z klasyfikacją sygnałów Mutter, XWayland, GDM, APT i XDG na podstawie podanego przez użytkownika wycinka logu | Odczyt, bez wysyłania logów. Rozdziel EACCES, ENOSPC, EDQUOT, EROFS i odmowę polityki systemowej | Zestaw PL/EN/DE z niejednoznacznymi przypadkami nie uruchamia działań. Sam log nigdy nie wyzwala zapisu |
| FA-14 · P1 | Wykrywanie nawrotów według ścieżki, urządzenia, i-węzła, UID i identyfikatora rozruchu. Sprawdzenie zapisujących bind mountów z dostarczonego opisu Compose | Tylko porównanie odczytów, bez połączenia z gniazdem Dockera. Domyślna redakcja nazw osobistych | Raport oddziela zmianę właściciela od utworzenia nowego katalogu. Zbieżność czasowa lub montowanie nie wskazuje automatycznie sprawcy |
| FA-15 · P1 | Rozszerzenie diagnostyki o XDG cache, konfigurację użytkownika, ścieżki domowe i metadane autoryzacji sesji | Tylko odczyt metadanych w zakresie wybranym przez użytkownika. Bez odczytu danych sesyjnych, zmiany właściciela drzewa i kasowania plików | Osobne przypadki dla konta lokalnego, katalogu współdzielonego, NFS, ACL i niestandardowego XDG. Brak operacji zapisu |
| FA-16 · P1 | Sprawdzanie limitów pamięci współdzielonej, miejsca, i-węzłów i sesji logind, analiza konfliktów tmpfiles i ustawień montowania | Diagnostyka. Bez zmian limitu, przemontowania, czyszczenia i restartu | Nie wskazuje chmod jako rozwiązania problemu pojemności. Raportuje źródło rozbieżności lub brak dowodu |
| FA-17 · P2 | Integracja w trybie obserwacji z FixUSB i diagnostyką drukarek w FixOS. Rozróżnij grupy urządzeń, udev, CUPS i aktywną sesję | Bez zmian praw urządzeń, gniazd systemowych, grup i katalogów kolejki | Wyniki dla urządzenia odłączonego, zajętego i bez dostępu mają różne kody i zalecenia |
| FA-18 · P2 | Adapter raportu do HostGuard, FixOp i URIBus oraz znane operacje DSLLM zgodne z aktualnym rejestrem WellManifest | Po sprawdzeniu obowiązującego schematu rejestru. Tylko stan i plan. Dla FixOp brak polecenia wykonawczego | Powiązanie zdarzeń identyfikatorem korelacji, brak niejawnego zapisu z treści zgłoszenia i brak automatycznego uruchamiania dowolnych komend |
| FA-19 · P2 | Opcjonalna obserwacja po starcie i po aktualizacji pakietów, deduplikacja powiadomień | Wyłączona domyślnie. Wykrywanie powrotu problemu, bez pętli automatycznych napraw | Wielokrotne wywołanie na zdrowym systemie nie modyfikuje praw. Przy nawrocie jedno zgłoszenie ze zredagowanym porównaniem |

## 5. Wdrożenie i wycofanie

1. Zachowaj działające wydanie FixOS i testuj w niezależnym środowisku. Przypnij rewizję kodu i skrót wheela. Nie zastępuj globalnego programu przenośnym uruchamiaczem.
2. Uruchom testy i podgląd na reprezentatywnej stacji. Najpierw porównaj plan wyłącznie dla `x11`, następnie dla reszty reguł. Zweryfikuj, że firma nie wymaga innych praw lokalnych.
3. Po spełnieniu kryteriów P0 wdrażaj etapami. Zmierz odsetek poprawnych odmów, błędów, częściowych zmian i nawrotów po ponownym starcie. Początkowy cel to brak zmian poza listą i brak powtórnego zapisu bez nowego odchylenia.
4. Przy nieoczekiwanej zmianie przerwij automat. Zachowaj raport, porównaj aktualne metadane i lokalną politykę. Wycofaj wersję narzędzia albo łatkę. Usunięcie narzędzia nie odtwarza stanu katalogu. Powrót do błędnego UID nie jest poprawnym automatycznym wycofaniem.
5. Przy statusie `partial` wymagaj ponownego pomiaru i decyzji administratora. Restart menedżera logowania pozostaje oddzielną czynnością po zabezpieczeniu sesji użytkowników.

Podstawy decyzji i odnośniki do kodu źródłowego opisano w pliku `docs/RESEARCH.md` wewnątrz paczki. Polecenia pracy lokalnej znajdują się w dołączonym `README.md`.
