# cap2soot

cap2soot разбирает пакеты Java Card (CAP), строит графы потока управления и переводит методы в Soot IR. Через angr можно выполнить апплет и найти входные данные для нужной ветви.

Запускайте команды из корня проекта. Примеры проверены на Python 3.12.

## Разобрать CAP без установки зависимостей

```bash
python main.py --no-pysoot --no-png --quiet
```

Для встроенного апплета `name1` вы увидите `Обработано методов: 7`. Откройте `outputs/cfg_output/method_0.txt`, чтобы посмотреть граф первого метода, или `outputs/soot_output/program.json`, чтобы найти все методы.

Чтобы разобрать свой пакет, укажите `--cap`. Проект сам подберёт имена и сигнатуры. Для внешних библиотек можно передать `--export`. [Как загрузить CAP и отправить первую APDU](docs/guides/UNIVERSAL_SYMBOLIC_EXECUTION_GUIDE.md).

```bash
python main.py --cap examples/compiled/ec_test/ec_test.cap --no-pysoot --no-png --quiet
```

## Найти недостающие вызовы API

```bash
python -m src.symbol_resolver.coverage examples/compiled --output outputs/api_coverage.json
```

В `missing` первыми идут методы, нужные наибольшему числу CAP. [Как читать отчёт и подключить свои обработчики](docs/modules/api_extensions.md).

## Символьный запуск в angr

Установите зависимости в виртуальном окружении. Для установки pysoot нужен Git.

```bash
python -m pip install -r requirements-javacard.txt
python -m examples.symbolic_execution.exception_test.run
```

В [run.py](examples/symbolic_execution/exception_test/run.py) делитель `P1` задан через `claripy.BVS`. Менеджер состояний angr выполняет обе ветви. Решатель выводит диапазон входов для каждой из них.

- `P1=00..00  SW=6A86` — апплет перехватил деление на ноль.
- `P1=01..FF  SW=9000` — деление завершилось успешно.

В [symdemo](docs/guides/symdemo.md) метод `manager.explore()` ищет входы, которые приводят к вызову заданного метода.

```bash
python -m examples.symbolic_execution.symdemo.run
```

[Все примеры](examples/README.md) выводят результат в консоль.

## Куда дальше

- [Параметры запуска, зависимости и файлы результатов](docs/modules/main.md)
- [Профили Java Card и работа с APDU](docs/modules/javacard_runtime.md)
- [Выбор режима ECDH на P-256](examples/symbolic_execution/ec_test/README.md)
- [Частые ошибки и ограничения](docs/KNOWN_LIMITS.md)
- [Тесты](docs/modules/testing_examples.md) и [документация разработчика](docs/README.md)
