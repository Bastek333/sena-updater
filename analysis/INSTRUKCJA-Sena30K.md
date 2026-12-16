# Sena 30K: eksperymentalny flasher

Narzędzie jest przeznaczone wyłącznie dla badanego Sena 30K i lokalnego pakietu
4.5.2. Może trwale uszkodzić urządzenie. Nie ma odczytu zawartości flash ani
kopii zapasowej pamięci. Potwierdzenie przesłania nie oznacza trwałego zapisu.
Podczas aktualizacji nie odłączaj kabla; zamknij oficjalny updater.

## Komendy

Uruchom PowerShell:

```powershell
Set-Location C:\Sena\analysis
.\Sena30K.exe status
.\Sena30K.exe flash full
.\Sena30K.exe flash full --force
.\Sena30K.exe flash main --force
.\Sena30K.exe flash voice --force
.\Sena30K.exe flash mesh --force
```

- `status`: zapytanie o identyfikację głównego modułu i status mesh; nie wgrywa
  ani nie kasuje firmware. Surowa odpowiedź wersji nie jest odczytem flash.
- `full`: wysyła kolejno mesh, firmware główny i głosy. Bez `--force` zatrzymuje
  się na każdym błędzie.
- `main`, `voice`, `mesh`: wysyła wyłącznie wybrany składnik. Te tryby są
  eksperymentalne i wymagają `--force`. Dla samego `voice` wysyłane jest
  zakończenie składnika `07`, bez wspólnego `08`: skuteczność samodzielnej
  aktywacji głosów nie została potwierdzona.
- `--force` przy `full` lub `mesh` dopuszcza kontynuację po utracie odpowiedzi
  na restart mesh **wyłącznie** przy błędzie odczytu Windows 31, po zaakceptowaniu
  końcowego CRC i uzyskaniu odpowiedzi statusu `0A-00-01`. Nie dowodzi to
  trwałego zapisu. Inne błędy przerywają operację.
- Oczekiwanie na odpowiedź mesh jest ograniczane programowo, ale synchroniczne
  wywołanie sterownika Windows może zablokować się niezależnie od tego limitu.
- Narzędzie już próbuje wgrywać tę samą wersję; `--force` nie dodaje specjalnego
  polecenia urządzenia ani nie wyłącza sprawdzania modelu, sum, CRC lub błędów.
- `erase` i `boot`, także z `--force`, zwracają błąd: brak zweryfikowanej komendy
  kasowania flash i procedury wymuszenia trybu boot dla tego modelu. Żadne dane
  nie są wówczas wysyłane.

Składniki muszą znajdować się w `C:\Sena\analysis\30K-v4.5.2-components`.
Program przed zapisem sprawdza ich długości i SHA-256; innych wersji nie przyjmuje
nawet z `--force`. Każda próba tworzy nowy plik `sena30k-*.log` w folderze programu.
Kod wyjścia `0` oznacza powodzenie `status`/`help`, `1` błąd, `2` błędne
argumenty, a `3` zakończony transfer **bez potwierdzenia trwałego zapisu**.

## Co wiadomo o układach i boot

Sena opisuje 30K jako urządzenie z modułem Bluetooth i modułem Mesh. W przechwycie
podczas restartu mesh pojawił się tymczasowo `VID_0E8D&PID_0003`; deskryptor
nie zawiera nazwy ani numeru układu. Projekt mtkclient przypisuje ten identyfikator
do MediaTek BROM, ale inna baza opisuje go jako urządzenie USB-to-serial.
Sam VID/PID nie potwierdza konkretnego modelu SoC, jego połączenia z pamięcią ani
kompatybilności z mtkclient. Nagłówek głównego obrazu `CSR-dfu2` również nie
identyfikuje konkretnego układu.

Nie ustalono kombinacji przycisków uruchamiającej bootloader 30K ani bezpiecznego
sposobu wymazania flash. Nie używaj komend przeznaczonych dla telefonów MediaTek
na podstawie samego VID/PID. Przydatne do dalszej identyfikacji byłyby czytelne
zdjęcia oznaczeń układów i obu stron płytki, bez zwierania styków.

Sena opisuje też [Fault Reset](https://community.sena.com/api/v2/help_center/en-us/articles/115005476683.json):
delikatne naciśnięcie otworu reset z tyłu wyłącza urządzenie. To nie jest
udokumentowany tryb boot ani kasowanie firmware. Osobny
[Factory Reset](https://community.sena.com/api/v2/help_center/en-us/articles/115005476703.json)
dotyczy ustawień, nie czyszczenia flash z firmware.

Źródła: [Sena 30K](https://www.sena.com/en-us/support/30k/),
[architektura Bluetooth/Mesh](https://community.sena.com/api/v2/help_center/en-us/articles/360024326632.json),
[identyfikatory mtkclient](https://github.com/bkerler/mtkclient/blob/main/mtkclient/config/usb_ids.py),
[USB ID Repository](https://usb-ids.gowdy.us/read/UD/0e8d/0003).
