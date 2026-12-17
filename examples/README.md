# Примеры Java Card

В [source_code/](source_code/) лежат исходники Java, в [compiled/](compiled/) хранятся файлы сборки CAP, EXP и JCA. В [symbolic_execution/](symbolic_execution/) находятся сценарии исполнения и настройки для каждого апплета.

| Апплет | Исходный код | Сборка | Сценарий | Таблица символов |
| --- | --- | --- | --- | --- |
| name1 | [name1.java](source_code/name1/name1.java) | [name1.cap](compiled/name1/name1.cap) | [Команды APDU и DES](symbolic_execution/name1/run.py) | [symbols.json](symbolic_execution/name1/symbols.json) |
| symdemo | [symdemo.java](source_code/symdemo/symdemo.java) | [symdemo.cap](compiled/symdemo/symdemo.cap) | [Поиск входных данных](symbolic_execution/symdemo/run.py) | [symbols.json](symbolic_execution/symdemo/symbols.json) |
| transaction_test | [TransactionTest.java](source_code/transaction_test/TransactionTest.java) | [transaction_test.cap](compiled/transaction_test/transaction_test.cap) | Используется в тестах разбора CAP | — |

Сценарии читают готовые CAP. При запуске исходники Java не компилируются. Сборка и таблица символов должны соответствовать друг другу. Для `symdemo` скрипт также проверяет контрольную сумму CAP и смещения методов.

## Запуск из корня проекта

В окружении Python 3.12 установите зависимости для всех примеров. Для установки pysoot понадобится Git.

```bash
python -m pip install -r requirements-javacard.txt
```

### name1

```bash
python -m examples.symbolic_execution.name1.run
```

Пример проверяет обработку команд APDU и шифрование DES, исследует три пути для символьного байта P1. Итоговый отчёт лежит в `outputs/name1_execution/execution.json`. [Подробнее о сценариях](symbolic_execution/name1/README.md).

### symdemo

```bash
python -m examples.symbolic_execution.symdemo.run all
```

Сценарий `rare` ищет восемь подходящих входов, `overflow` определяет диапазон переполнения, `impossible` проверяет недостижимость цели в модели. Для отдельного запуска замените `all` на имя сценария. Отчёты сохраняются в `outputs/symdemo_execution/`. [Руководство по symdemo](../docs/guides/symdemo.md).

### Примеры без CAP

[Ветвление](symbolic_execution/branching.py) и [работа с памятью](symbolic_execution/memory.py) используют небольшие программы, построенные на Soot IR.

```bash
python -m examples.symbolic_execution.branching
python -m examples.symbolic_execution.memory
```

Для всех четырёх команд параметр `--output-root` задаёт каталог результатов.

## Собственный апплет

При добавлении апплета используйте одно имя подкаталога во всех трёх разделах. Подготовьте [таблицу символов](soot_symbols.example.json) для своей сборки. Как проверить профиль API и описать эксперимент, показано в [руководстве по символьному исполнению](../docs/guides/UNIVERSAL_SYMBOLIC_EXECUTION_GUIDE.md).
