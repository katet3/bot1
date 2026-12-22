# Карта исходников

Вход в программу — [main.py](../main.py). Параметры и запись файлов находятся в [cli.py](../src/cli.py), пути по умолчанию — в [paths.py](../src/paths.py). Для вызова из Python используйте [pipeline.py](../src/pipeline.py).

| Что меняете | Где начать |
| --- | --- |
| Формат CAP, компоненты и байткод | [cap_decompile](../src/cap_decompile/README.md) |
| Файлы экспорта EXP | [export_parser](../src/export_parser/README.md) |
| Поиск имён и сигнатур | [symbol_resolver](../src/symbol_resolver/README.md) |
| Реестр обработчиков | [JavaCardRegistry](../src/angr_integration/javacard_api/registry.py) |
| Границы блоков и переходы | [cfg_generator](../src/cfg_generator/README.md) |
| Проверки графа | [verification_engine](../src/verification_engine/README.md) |
| Эффект инструкции на стек | [jcvm_ir](../src/jcvm_ir/README.md) |
| Аргументы блоков и временные значения | [stackless_ir](../src/stackless_ir/README.md) |
| Символы, типы и операции Soot | [soot_ir](../src/soot_ir/README.md) |
| Создание объектов pysoot | [pysoot_adapter](../src/pysoot_adapter/README.md) |
| Загрузка, вызовы и память | [angr_integration](../src/angr_integration/README.md) |
| Поиск `catch` и раскрутка стека | [exceptions.py](../src/angr_integration/execution/exceptions.py) |
| Классы и методы Java Card | [javacard_api](../src/angr_integration/javacard_api/README.md) |

## Обновление своих скриптов

В импортах используйте префикс `src.`. [Таблица переименований](renames.csv) позволяет найти прежнее имя, замену и файл.

| Раньше | Сейчас |
| --- | --- |
| `main.load_cap(path)` | `src.pipeline.loadCap(path)` |
| `CAPFile.to_model()` | `CAPFile.toModel()` возвращает список `MethodInput` |
| `CAPFile.import_componet` | `CAPFile.import_component` |
| `CFGGenerator().build(method)` | `src.cfg_generator.builder.buildCfg(method)` |
| `main.verify_methods(methods)` | `src.pipeline.verifyMethods(methods, cfgs)`. Готовые графы можно опустить. |
| `JavaCardSession.prepare_command(...)` | `JavaCardSession.prepareCommand(...)` |

Для новых функций используйте `camelCase`, для типов — `PascalCase`, для переменных и параметров — `snake_case`. У полей классов есть конечное подчёркивание, у полей `dataclass` его нет. Сохраняйте имена, которые требуют Python, angr, CLE и unittest.

[Тесты](modules/testing_examples.md) · [Исходная ревизия проекта](https://github.com/katet3/bot1/tree/2899047349b84e839bc5a2f6793f2669e805d115)
