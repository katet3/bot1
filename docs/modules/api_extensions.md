# Как проверить поддержку API

Из корня проекта запустите проверку одного CAP или целого каталога. Достаточно Python 3.12.

```bash
python -m src.symbol_resolver.coverage examples/compiled --output outputs/api_coverage.json
```

Для библиотек добавьте `--export путь_к_EXP`. Можно указать несколько файлов или каталогов. Обычный запуск `main.py` в режиме `auto` и статический разбор также записывают `api_coverage.json` в каталог результатов до разрешения символов.

## Как читать отчёт

`distinct_calls` считает разные ключи методов, `call_sites` — места вызова в байткоде. В `missing` первыми идут методы, нужные большему числу CAP. При равном числе файлов выше стоит метод с большим числом вызовов. В `sites` указаны файл, метод, инструкция и смещение.

| Статус | Что сделать |
| --- | --- |
| `missing_symbol` | Передать EXP нужной версии или проверить AID и токены пакета |
| `missing_model` | Добавить обработчик для известной сигнатуры |
| `signature_mismatch` | Сверить параметры, результат, вид вызова и версию EXP |

`callbacks` содержит вызовы, реализацию которых должен предоставить CAP. Ошибки чтения файлов попадают в `failed`. Коды завершения команды проверки — `0` без пропусков, `1` с пропусками и `2` при ошибке входных данных.

Проверка статическая. Она учитывает и недостижимые вызовы. Поддержку конкретного алгоритма, входных данных и результата проверяйте запуском апплета.

## Что поддерживает профиль auto

| Пакет | Возможности и границы |
| --- | --- |
| `java.lang` | Конструкторы, `equals`, наследование и перехват исключений времени исполнения |
| `javacard.framework` | Транспорт APDU, выбор и удаление экземпляра, глобальные массивы, доступная память и буфер транзакций. [Тесты](../../tests/angr_integration/test_platform.py) |
| `javacardx.apdu`, интерфейсы Framework | `ExtendedLength`, `MultiSelectable`, `Shareable` и `AppletEvent`. [Два апплета](../../examples/symbolic_execution/card_test/README.md) |
| `javacardx.framework.util` и `util.intx` | `ArrayLogic`, `UtilException` и `JCint`. Упаковка байтов сохраняет символьные значения |
| `javacardx.framework.math` | `BigNumber` до 64 байт, BCD и бит чётности. Для арифметики нужны однозначные операнды |
| `javacardx.framework.tlv` | Простые и составные BER-TLV с определённой длиной, до 32 уровней и 32 767 байт. Заголовки должны быть однозначными, значение может быть символьным |
| `javacardx.framework.string` | `StringUtil` для конкретных строк, UTF-8, UTF-16, UTF-16LE/BE, UCS-2 и Latin-1. GSM-7 и кодировки производителя дают `UNSUPPORTED_ENCODING` |
| `javacard.security` | [Алгоритмы и ключи](javacard_runtime.md). Для DSA и Korean SEED реализовано хранение компонентов. Генерация DSA, подпись DSA и шифрование SEED недоступны. `SignatureMessageRecovery` требует реализации в CAP |
| `org.globalplatform` | С EXP доступны `GPSystem.getCardState`, `getCardContentState` и `setCardContentState`. Состояние карты фиксировано на `0F`, состояние каждого апплета хранится отдельно. Блокировки, привилегии и защищённый канал не моделируются |

Для [примера расширений](../../examples/symbolic_execution/extensions_test/README.md) токены `javacardx.framework.*` получены конвертером из классов SDK 3.0.4. Для своей сборки передайте её EXP через `--export` или `loadApplet(path, exports=[directory])`. В пределах поддерживаемой версии реестр сопоставит методы по полному имени класса и сигнатуре. Другая версия пакета требует отдельного профиля.

## Как подключить статический метод производителя

В этом примере условный пакет `sample.Device` экспортирует `static short echo(short)`. Подставьте имя, сигнатуру и реализацию своей библиотеки.

```python
from src.angr_integration.javacard_api import ExportAPI, JavaCardRegistry
from src.export_parser import loadExport
from src.pipeline import loadApplet
from src.symbol_resolver.coverage import auditCaps


def echo(state, value):
    return value


export = loadExport("vendor.exp")
provider = ExportAPI(export)
provider.bindStatic("sample.Device", "echo", ("short",), "short", echo)
registry = JavaCardRegistry(exports=[export], additional_providers=[provider])
report = auditCaps(["applet.cap"], exports=[export], registry=registry)
if not report["missing"] and not report["failed"]:
    loaded = loadApplet("applet.cap", exports=[export], api_profile=registry)
```

EXP задаёт токены и сигнатуры. Код обработчика предоставляет разработчик. Для конструкторов, виртуальных и интерфейсных методов используйте [ClassBindings](../../src/angr_integration/javacard_api/README.md).
