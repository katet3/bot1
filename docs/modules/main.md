# main.py — композиция конвейера и CLI

[К документации](../README.md) · [Исходник](../../main.py)

## Назначение и граница ответственности

Корневой `main.py` запускает [src/cli.py](../../src/cli.py). Этот модуль разбирает параметры,
вызывает конвейер, экспортирует результаты и печатает итог. Функции анализа собраны
в [src/pipeline.py](../../src/pipeline.py). Пути по умолчанию задаёт
[src/paths.py](../../src/paths.py).

Запуск `main.py`, в том числе с `--javacard-profile`, **не исполняет апплет**.

<!-- architecture-diagram:start -->
## Структура классов и связи

`src.pipeline` связывает стадии обычными функциями: получает `CAPFile`,
строит представления методов, передаёт их в `PySootAdapter` и `AngrLoader`.
Подписи на стрелках указывают класс или функцию преобразования. Узлы показывают
результаты стадий; отдельного класса управления всем конвейером сейчас нет.

![Главные классы и передача данных между модулями](../diagrams/pipeline_classes.png)

Стрелки показывают преобразование и передачу данных, а не наследование.
[Открыть PNG](../diagrams/pipeline_classes.png) ·
[Все схемы и их исходники](../diagrams/README.md)

<!-- architecture-diagram:end -->

## Публичные функции

Функции преобразования и загрузки доступны в `src.pipeline`. Функции экспорта, печати и разбора параметров находятся в `src.cli`.

| Функция | Вход → результат | Существенный контракт |
| --- | --- | --- |
| `loadCap(cap_path)` | `Path` → `CAPFile` | Загружает компоненты, вызывает структурную проверку и linker |
| `extractMethods(cap_file)` | `CAPFile` → список `MethodInput` | Использует `methodsFromCap`, отвергает пустой набор |
| `buildCfgs(methods)` | Последовательность методов → список `CFG` | Порядок соответствует входу |
| `verifyMethods(methods, cfgs=None)` | Методы и графы → `None` | Принимает готовые графы. Без них строит по одному графу на метод. |
| `buildProgramStages(cap_file, symbols)` | CAP и символы → `ProgramStages` | Методы, CFG, JCVM IR, JVM-like IR и программа Soot для экспорта. |
| `buildAdaptedProgram(cap_file, symbols)` | CAP и символы → `AdaptedProgram` | Выполняет все этапы до pysoot включительно. |
| `buildJcvmIr(cap, methods, cfgs, interface_signatures=...)` | CAP/методы/графы → список `MethodIR` | `zip(..., strict=True)`; resolver получает interface signatures до lowering |
| `buildJvmLikeIr(methods)` | JCVM IR → список JVM-like методов | Каждый метод валидируется builder-ом |
| `loadSymbols(path)` | JSON UTF-8/UTF-8 BOM → `SymbolTable` | Не дополняет отсутствующие API-подписи догадками |
| `buildSootIr(methods, symbols)` | Все JVM-like методы → `src.soot_ir.Program` | Обрабатывает программу целиком для внутренних ссылок |
| `buildPysootModel(cap, program, symbols)` | Декларации CAP и тела → `AdaptedProgram` | Сначала `metadataFromCap`, затем `PySootAdapter` |
| `loadAngrProgram(program, entry_key=None, api_profile=None)` | `AdaptedProgram` → `LoadedProgram` | Лениво импортирует загрузчик angr; не вызывает методы |
| `exportIrMethods(methods, output_dir, text_suffix='.txt')` | Методы → JSON и текст | Индекс `method_N` отражает порядок, не идентичность |
| `exportSootIr(program, output_dir)` | Soot IR → файлы | Общий `program.json`, тела JSON и `.jimple` |
| `exportCfgs(cfgs, output_dir, render_png=True)` | CFG → текст/PNG | Graphviz импортируется только при запросе PNG |
| `printDebugOutput(methods, cfgs)` | Методы/графы → stdout | Не изменяет результаты анализа |
| `parseArguments(argv=None)` | CLI → Namespace | Проверяет несовместимые режимы |
| `main(argv=None)` | CLI → код завершения | 0 — завершён конвейер; 1 — перехваченная ошибка; argparse использует 2 |

## Последовательность работы

После чтения CAP и таблицы символов функция `buildProgramStages` строит по одному
графу на метод. Готовые графы проверяет `Verifier.verifyGraph`. Проверку переходов
по инструкциям выполняет `IRBuilder._checkCfg`. Сигнатуры интерфейсов нужны уже при
проверке стека. После создания Soot IR параметры командной строки определяют,
нужны ли адаптация pysoot и загрузка angr. Затем начинается экспорт.

## Аргументы CLI

| Аргумент | Значение по умолчанию | Поведение |
| --- | --- | --- |
| `--cap` | `examples/compiled/name1/name1.cap` | Пример из архива |
| `--symbols` | `examples/symbolic_execution/name1/symbols.json` | Конфигурация должна соответствовать выбранному CAP |
| `--output-root` | `outputs` рядом с main.py | Корень всех экспортов |
| `--no-png` | Выключен | Экспортирует CFG только текстом |
| `--quiet` | Выключен | Скрывает инструкции и ASCII CFG; logging зависимостей остаётся |
| `--no-pysoot` | Выключен | Завершает на Soot IR; angr также не создаётся |
| `--no-angr` | Выключен | Создаёт pysoot, пропускает angr |
| `--angr-entry` | Автовыбор loader | Полный устойчивый CAP key |
| `--javacard-profile name1` | API выключен | Добавляет модели в загрузчик; исполнения нет |

`--angr-entry` и `--javacard-profile` несовместимы с `--no-angr`/`--no-pysoot`.
Существующий `symbols.example.json` не является универсальной таблицей всех API.

## Примеры

```powershell
.\.venv-angr10\Scripts\python.exe main.py --cap examples/compiled/name1/name1.cap --symbols examples/symbolic_execution/name1/symbols.json --no-png --quiet --output-root outputs/name1
.\.venv-angr10\Scripts\python.exe main.py --cap examples/compiled/name1/name1.cap --symbols examples/symbolic_execution/name1/symbols.json --javacard-profile name1 --no-png --quiet --output-root outputs/name1_api
```

Для исполнения используется отдельный `python -m examples.symbolic_execution.name1.run`.
Разделение позволяет изучать IR и ограничения программы, даже когда runtime
ещё не поддерживает её операции.

## Экспорт, ошибки и сопровождение

Функция `main` перехватывает `OSError`, `ValueError`, `RuntimeError`, выводит
`Ошибка конвейера: ...` в stderr и возвращает 1. Произвольные ошибки реализации,
например `TypeError`, не превращаются в успешный отчёт.
Не следует расширять catch до безусловного подавления всех исключений.

Экспорт создаёт каталоги и перезаписывает одноимённые файлы, но не удаляет лишние
файлы прежнего запуска. Он не атомарный: при проблеме Graphviz ранее записанный
JSON остаётся. Для сравнения результатов используйте новый `--output-root`.

При добавлении стадии требуется определить её вход/выход, способ отключения,
место validation и отдельный каталог экспорта. При изменении symbols проконтролируйте
обоих потребителей: ранний `ReferenceResolver` и поздние Soot/metadata builders.
Проверять CLI следует через согласованный CAP/symbols fixture и режим без PNG;
отдельно — ошибки несовместимых флагов. Основная интеграционная регрессия находится
в [test_pipeline.py](../../tests/cap_decompile/test_pipeline.py).
