# Проверка изменений

Из корня проекта в Python 3.12 с [зависимостями Java Card](main.md) запустите весь набор.

```bash
python -m unittest discover -s tests -t .
```

Успешный запуск заканчивается строкой `OK`. Если в `PATH` нет команды `openssl`, проверки подписей RSA и ECDSA через OpenSSL будут пропущены. Для подробного списка добавьте `-v`.

Для проверки стиля установите Ruff и запустите обе команды из корня проекта. Правила заданы в [ruff.toml](../../ruff.toml).

```bash
ruff check .
ruff format --check .
```

## Как выбрать тесты

| Что изменили | Какие тесты запустить |
| --- | --- |
| Чтение ZIP, компонентов или байткода | [tests/cap_decompile](../../tests/cap_decompile/) |
| Чтение EXP и разрешение символов | [Парсер](../../tests/export_parser/) · [Таблица имён](../../tests/symbol_resolver/) · [Реестр API](../../tests/angr_integration/test_registry.py) |
| Переходы, блоки, обработчики исключений | [tests/cfg_generator](../../tests/cfg_generator/) |
| Арифметику JCVM, перестановки стека, `instanceof` | [tests/angr_integration/test_jcvm.py](../../tests/angr_integration/test_jcvm.py) |
| Подпрограммы и обработчики внутри `finally` | [test_subroutines.py](../../tests/angr_integration/test_subroutines.py) |
| Абстрактные методы, интерфейсы, инициализацию | [test_dispatch.py](../../tests/angr_integration/test_dispatch.py) · [test_initialization.py](../../tests/angr_integration/test_initialization.py) |
| `athrow`, раскрутку стека, исключения API | [tests/angr_integration/test_exceptions.py](../../tests/angr_integration/test_exceptions.py) |
| Правила проверки графа | [tests/verification_engine](../../tests/verification_engine/) |
| Локальные переменные, ветвления и обработчики в IR | [test_ir_validation.py](../../tests/test_ir_validation.py) |
| Перенос в pysoot | [tests/pysoot_adapter](../../tests/pysoot_adapter/) |
| Загрузку, исполнение, память, Java Card API | [tests/angr_integration](../../tests/angr_integration/) |
| Выбор апплета, каналы, APDU, `Shareable` и снимки | [test_card_runtime.py](../../tests/angr_integration/test_card_runtime.py) · [Пример](../../examples/symbolic_execution/card_test/README.md) |
| Память, транспорт, `AppletEvent` | [test_platform.py](../../tests/angr_integration/test_platform.py) |
| Массивы, числа, BER-TLV и строки | [test_extensions.py](../../tests/angr_integration/test_extensions.py) |
| Привязки EXP, GPSystem и хранение ключей | [test_export_api.py](../../tests/angr_integration/test_export_api.py) |
| Пропуски в поддержке API | [test_coverage.py](../../tests/symbol_resolver/test_coverage.py) |
| Аргументы и пути по умолчанию | [tests/test_cli.py](../../tests/test_cli.py) |

Для одного каталога замените путь после `-s`. Конкретный модуль можно указать по имени.

```bash
python -m unittest discover -s tests/cap_decompile -t .
python -m unittest tests.angr_integration.test_api_profiles
```

## Проверка примеров

[Тесты примеров](../../tests/angr_integration/test_symbolic_examples.py) запускают каждый сценарий и сверяют вывод. [Тесты symdemo](../../tests/angr_integration/test_symdemo.py) повторно исполняют найденные команды.

```bash
python -m unittest tests.angr_integration.test_symbolic_examples
python -m unittest tests.angr_integration.test_symdemo
```

Если изменилась сборка CAP, проверьте [таблицу символов](../guides/UNIVERSAL_SYMBOLIC_EXECUTION_GUIDE.md).
