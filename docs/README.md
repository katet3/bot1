# Документация cap2soot

| Задача | Где искать |
| --- | --- |
| Запустить проект | [Быстрый старт](../README.md) · [Командная строка и результаты](modules/main.md) |
| Проверить готовый апплет | [Все примеры](../examples/README.md) · [Разбор symdemo](guides/symdemo.md) |
| Подключить свой CAP | [Символы, загрузка, первая команда](guides/UNIVERSAL_SYMBOLIC_EXECUTION_GUIDE.md) |
| Подключить библиотеку | [Чтение EXP](../src/export_parser/README.md) · [Разрешение символов](../src/symbol_resolver/README.md) |
| Найти отсутствующие вызовы API | [Проверка CAP и подключение EXP](modules/api_extensions.md) |
| Выбрать модель API | [Профили и сессия](modules/javacard_runtime.md) · [Реализации классов](../src/angr_integration/javacard_api/README.md) |
| Запустить два апплета на одной карте | [Сеанс карты](modules/javacard_runtime.md) · [Клиент и сервер](../examples/symbolic_execution/card_test/README.md) |
| Проверить инструкции JCVM | [Правила стека и арифметики](modules/jcvm_ir.md) · [Тестовый апплет](../examples/symbolic_execution/jcvm_test/README.md) |
| Проверить `invokeinterface` и `finally` | [Вызовы и инициализация](modules/angr_integration.md) · [Тестовый апплет](../examples/symbolic_execution/dispatch_test/README.md) |
| Проверить `try/catch` | [Исполнение](modules/angr_integration.md) · [Тестовый апплет](../examples/symbolic_execution/exception_test/README.md) |
| Разобрать ошибку | [Диагностика и ограничения](KNOWN_LIMITS.md) · [Тесты](modules/testing_examples.md) |
| Изменить код | [Карта исходников](SOURCE_MAP.md) · [Принятые решения](DECISIONS.md) |
| Сверить версию CAP | [Спецификации Java Card](../JC_spec/README.md) |

## Устройство проекта

[Как связаны этапы](PROJECT.md) · [Схемы классов](diagrams/README.md)

1. [Чтение CAP](modules/cap_decompile.md), [построение графа](modules/cfg_generator.md) и [проверка связей](modules/verification_engine.md).
2. [Стековые инструкции JCVM](modules/jcvm_ir.md), [операции с явными аргументами в Stackless IR](modules/stackless_ir.md) и [Soot IR](modules/soot_ir.md).
3. [Создание объектов pysoot](modules/pysoot_adapter.md) и [исполнение в angr](modules/angr_integration.md).
