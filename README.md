# cap2soot

Конвейер читает пакеты Java Card CAP, строит графы потока управления, проверяет их и переводит методы в JCVM IR, JVM-like IR и Soot IR. Дополнительные модули создают объекты pysoot и загружают программу в angr.

## Структура проекта

| Каталог | Содержимое |
| --- | --- |
| [src/](src/) | Восемь модулей анализа, конвейер и командный интерфейс |
| [tests/](tests/) | Тесты по модулям и проверка запуска из другой рабочей папки |
| [examples/source_code/](examples/source_code/) | Исходники Java Card для `name1`, `symdemo` и `transaction_test` |
| [examples/compiled/](examples/compiled/) | Исходные сборки CAP, EXP и JCA для всех трёх апплетов |
| [examples/symbolic_execution/](examples/symbolic_execution/) | Сценарии, таблицы символов и контрольные данные |
| [docs/](docs/README.md) | Руководства разработчика и схемы |
| [JC_spec/](JC_spec/) | Спецификации Java Card |

[Список примеров и команды запуска](examples/README.md)

## Быстрый запуск

Из корня проекта в Python 3.12 выполните команду для встроенного примера `name1`.

```bash
python main.py --no-pysoot --no-png --quiet
```

Команда работает со стандартной библиотекой Python. Результаты для семи методов появятся в `outputs/`. Для своего пакета укажите `--cap` и `--symbols`. Параметр `--output-root` задаёт каталог выгрузки.

```bash
python main.py --cap examples/compiled/symdemo/symdemo.cap --symbols examples/symbolic_execution/symdemo/symbols.json --no-pysoot --no-png --quiet --output-root outputs/symdemo
```

## Дополнительные возможности

В активном виртуальном окружении установите нужные зависимости.

| Задача | Команда |
| --- | --- |
| Генерация PNG | `python -m pip install -r requirements.txt` и системная команда `dot` из Graphviz |
| Объекты pysoot | `python -m pip install -r requirements-pysoot.txt` |
| Загрузка в angr | `python -m pip install -r requirements-angr.txt` |
| Оба профиля Java Card и полный набор тестов | `python -m pip install -r requirements-javacard.txt` |

Последние три варианта требуют Git для установки закреплённой ревизии pysoot. В файле зависимостей angr закреплена совместимая версия `pycparser` 3.0. В проверенном окружении версия 3.12 этого пакета вызывала ошибку импорта angr.

Команда `main.py` завершает работу после загрузки и экспорта. Для выполнения демонстраций используйте отдельные точки входа.

```bash
python -m examples.symbolic_execution.branching
python -m examples.symbolic_execution.memory
python -m examples.symbolic_execution.name1.run
python -m examples.symbolic_execution.symdemo.run all
```

## Проверки

Для полного запуска выполните первую команду. Вторая запускает только тесты декодера CAP.

```bash
python -m unittest discover -s tests -t .
python -m unittest discover -s tests/cap_decompile -t .
```

В проверенном окружении Linux с Python 3.12.16 прошли 253 теста. Для `name1` и `symdemo` сравнение выгрузок с исходной ревизией показало совпадение всех 190 файлов, включая изображения CFG. Подробности приведены в [описании проверок](docs/modules/testing_examples.md).

## Изменения для разработчиков

Основа архива — [katet3/bot1, ревизия 2899047](https://github.com/katet3/bot1/tree/2899047349b84e839bc5a2f6793f2669e805d115).

- Обычные функции и методы используют `camelCase`. Параметры и локальные переменные используют `snake_case`. У полей классов есть конечное подчёркивание, поля записей `dataclass` сохраняют имена без него.
- Специальные методы Python, интерфейсы angr и CLE, свойства, атрибуты ошибок и методы обнаружения тестов сохраняют принятые в этих интерфейсах имена. В Python описания функций и классов оформлены строками документации. В Java используются блочные комментарии.
- Удалены пустые заготовки, старый отладочный скрипт и лишние модели декодера. Верификатор получает уже построенные графы. Для пакета без апплета согласованность проверяется по Header и Directory.
- При запуске без путей используются `examples/compiled/name1/name1.cap` и `examples/symbolic_execution/name1/symbols.json`. Интеграционные тесты используют эти же файлы.
- Сохранены исходные CAP, EXP, JCA, таблицы символов и имена классов апплетов. Имена полей в обновлённых исходниках Java могут отличаться от имён в исходной сборке. Демонстрации рассчитаны на приложенные CAP. Для новой сборки проверьте привязки символов, смещения и контрольные суммы.

Точка входа `main.py` вызывает [src/cli.py](src/cli.py). Для работы с конвейером в Python импортируйте функции из [src/pipeline.py](src/pipeline.py). В импортах модулей добавьте префикс `src.`.

```python
from src.paths import DEFAULT_CAP, DEFAULT_SYMBOLS
from src.pipeline import buildProgramStages, loadCap, loadSymbols

stages = buildProgramStages(loadCap(DEFAULT_CAP), loadSymbols(DEFAULT_SYMBOLS))
print(len(stages.program.methods))
```

Скриптам, которые используют прежние имена, потребуется обновление.

| Прежний вызов или поле | Актуальное имя |
| --- | --- |
| `main.load_cap(path)` | `src.pipeline.loadCap(path)` |
| `CAPFile.to_model()` | `CAPFile.toModel()` |
| `CAPFile.import_componet` | `CAPFile.import_component` |
| `CFGGenerator().build(method)` | `src.cfg_generator.builder.buildCfg(method)` |
| `main.verify_methods(methods)` | `src.pipeline.verifyMethods(methods, cfgs)`, где `cfgs` можно опустить |
| `SymbolTable.from_dict(data)` | `SymbolTable.fromDict(data)` |
| `JavaCardSession.prepare_command(...)` | `JavaCardSession.prepareCommand(...)` |

[Каталог модулей и переименований](docs/SOURCE_MAP.md) · [Руководство разработчика](docs/README.md) · [Ограничения](docs/KNOWN_LIMITS.md)
