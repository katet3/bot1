# Как подключить свой CAP

## 1. Загрузите пакет

Для [готовых примеров](../../examples/README.md) достаточно файла CAP. Из корня проекта выполните команду со своим путём.

```bash
python main.py --cap examples/compiled/symdemo/symdemo.cap --no-png --quiet
```

Команда сохраняет таблицу имён в `outputs/symbols.json` и проверяет готовность методов в `outputs/angr_output/load_report.json`. Для статического анализа без зависимостей добавьте `--no-pysoot`.

| Проблема | Действие |
| --- | --- |
| `Missing interface signature` | Добавьте `--export путь/к/библиотеке.exp` или `--export путь/к/api_export_files`. Флаг можно повторять. |
| `unresolved_symbols` содержит ключи | Проверьте AID и версию импорта. Для отсутствующих имён используйте `--symbols`. |
| `external_call` в `execution_issues` | Для вызова нужен [обработчик API](../../src/angr_integration/javacard_api/README.md). EXP описывает сигнатуру. |

## 2. Отправьте команду

Установите [зависимости](../modules/main.md). В примере `symdemo` возвращает ответ `2000` со статусом `9000`.

```python
from src.angr_integration.javacard_api import JavaCardSession
from src.pipeline import loadApplet

loaded = loadApplet("examples/compiled/symdemo/symdemo.cap")
session = JavaCardSession(loaded)
session.install()
command = bytes.fromhex("00 01")
print(session.transmit(0x20, cla=0x80, data=command).summary())
```

Если в CAP несколько апплетов, получите список через `session.availableAids()`, вызовите `session.install(aid, parameters=data)` и `session.select(aid)`. [Пример для двух каналов](../../examples/symbolic_execution/card_test/README.md).

Для сторонних пакетов у `loadApplet` есть параметры `exports` и `symbols`. Первый принимает путь или список путей к EXP и каталогам, второй — путь к JSON или словарь. Конкретный профиль можно задать через `api_profile`.

## 3. Оставьте P1 неизвестным

Продолжите в той же сессии. Теперь у команды будет символьный параметр `P1`.

```python
from angr import claripy
from examples.symbolic_execution.apdu import statusWord

p1 = claripy.BVS("p1", 8)
initial = session.prepareCommand(0x20, cla=0x80, p1=p1, data=command)
manager = loaded.project.factory.simgr(initial)
manager.run()
for state in manager.deadended:
    first = state.solver.min(p1)
    last = state.solver.max(p1)
    print(f"P1={first:02X}..{last:02X}  SW={statusWord(state):04X}")
```

`manager.deadended` содержит завершённые пути. При `P1=00` статус равен `9000`, при `01..FF` — `6A86`. Поиск входов для конкретного метода показан в [symdemo](symdemo.md).

## Как уточнить имена

Возьмите ключи своей сборки из `outputs/symbols.json`. В отдельном JSON можно оставить только нужные разделы. Например, для переименования внутреннего метода укажите его ключ и имя в `method_names`. Передайте этот файл через `--symbols`.

| Раздел | Содержимое |
| --- | --- |
| `class_names`, `method_names`, `field_names` | Имена классов, методов и полей |
| `interface_signatures` | Типы параметров и результата `invokeinterface` |
| `catch_types` | Классы исключений по индексу в пуле констант |

Если заголовок и импорты указаны, они должны совпадать с CAP, включая порядок. При расхождении с известной сигнатурой загрузка остановится с ключом спорного метода.

[Разрешение символов](../../src/symbol_resolver/README.md) · [Чтение EXP](../../src/export_parser/README.md) · [Ограничения](../KNOWN_LIMITS.md)
