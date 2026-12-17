# Тесты, фикстуры и воспроизводимость

[К документации](../README.md) · [Общее руководство](../PROJECT.md)

## Назначение

Тестовый слой фиксирует контракты преобразований и исполнения. Используется
стандартный `unittest`; дополнительные mocking-frameworks и CI workflow для
запуска всего набора документация не предполагает. Часть тестов строит synthetic
Soot IR, а часть проходит настоящий CAP от parser до angr. Эти уровни дополняют
друг друга и не являются взаимозаменяемыми доказательствами.

## Запуск тестов

Проверка из корня проекта после установки зависимостей приведена в [README](../../README.md).
Команды используют стандартный модуль `unittest` из Python 3.12.

| Пакет | Тестов | Предмет проверки |
| --- | ---: | --- |
| `tests/test_cli.py` | 1 | Запуск с настройками по умолчанию вне каталога проекта |
| `cap_decompile` | 94 | Разбор CAP, границы бинарных чтений, заголовки методов, ZIP, отсутствие Applet и запуск конвейера |
| `cfg_generator` | 36 | Блоки, переходы и обработчики исключений |
| `verification_engine` | 35 | Правила, некорректные рёбра, порядок диагностик и отчёты |
| `pysoot_adapter` | 19 | Объявления, привязка символов, CFG и экспорт программы |
| `angr_integration` | 68 | Загрузка, адресация, вызовы, память и сеансы Java Card |

В `tests/cap_decompile/library_fixture.py` создаётся тестовый CAP 2.2 с двумя статическими
методами. Набор `test_pipeline.py` проверяет согласованность Header, Directory и Applet,
а также повторное использование CFG. Реальный пример name1 содержит семь методов и 319
инструкций Soot. Для него нужна таблица `examples/symbolic_execution/name1/symbols.json` с сигнатурами
интерфейсов. Пример symdemo содержит 11 методов и 532 инструкции Soot.

## Файлы примера name1

| Файл | Роль |
| --- | --- |
| [name1.cap](../../examples/compiled/name1/name1.cap) | Неизменённый исполняемый CAP, основной вход анализа |
| [name1.jca](../../examples/compiled/name1/name1.jca) | Вывод converter для проверки mnemonic, offsets, tokens и signatures |
| [name1.java](../../examples/source_code/name1/name1.java) | Читаемый исходник для понимания намерения апплета; не исполняется вместо CAP |
| [name1.exp](../../examples/compiled/name1/name1.exp) | Export собственных символов пакета; не заменяет exports библиотек Java Card |
| [symbols.json](../../examples/symbolic_execution/name1/symbols.json) | Явные names, imports и подпись interface DESKey.setKey |
| [input_manifest.json](../../examples/symbolic_execution/name1/input_manifest.json) | Исторические хеши первоначальных материалов, в том числе нативных исходников |
| [README.md](../../examples/symbolic_execution/name1/README.md) | Краткое описание примера и команды запуска |

Package AID — `112233445566`, версия 1.0; applet AID — `11223344556600`.
CAP SHA-256:
`edd4d74faea6ff1e37309bb0e6bf2bb35e94d97061c1f99c80f9766765941b65`.
Имена полей исходного бинарного примера определяют CAP, JCA и таблица символов.

В CAP семь методов: `<init>` o1, `install` o56, `process` o76, `setDesKey` o142,
`setDesICV` o228, `getDesKey` o256, `doDesCipher` o306. Полный ключ содержит
префикс `112233445566@1.0:internal:t6:`. В классе есть `tempDesKey2`, но constructor
создаёт только `tempDesKey3`. Исходник намеренно не исправляется в baseline:
его null fault — ценный отрицательный regression test.

## Команды запуска демонстраций

| Команда | Источник тела | Результат |
| --- | --- | --- |
| `python -m examples.symbolic_execution.branching` | Synthetic Soot IR | Два пути для sign(short), возвраты -7 и 7; `outputs/angr_demo` |
| `python -m examples.symbolic_execution.memory` | Synthetic instance method | Поле/массив и независимость fork; `outputs/angr_memory_demo` |
| `python -m examples.symbolic_execution.name1.run` | Настоящий CAP через весь pipeline | Install, APDU и API; `outputs/name1_execution` |
| `python -m examples.symbolic_execution.symdemo.run all` | CAP апплета symdemo | Проверка трёх целей в `outputs/symdemo_execution` |

Каждая команда принимает `--output-root`. Сценарии `name1` и `symdemo` также принимают
`--cap` и `--symbols`. Для каждой сборки нужны согласованные имена, смещения методов
и профиль Java Card.

## 15 сценариев APDU для name1

| № | Сценарий | Ожидается |
| --- | --- | --- |
| 1 | `selecting=True` | `9000`, ранний return |
| 2 | Неизвестная INS | `6D00` |
| 3 | Cipher до ключа | `6985` |
| 4 | Установка ключа с P1=3 | `6A86` |
| 5 | P1=2, но только 16 байт ключа | `6700` |
| 6 | IV длиной 7 | `6700` |
| 7 | Первый receive 8 из 24 байт | `6700` |
| 8 | Cipher input длиной 7 | `6700` |
| 9 | Установка 24-байтового ключа | `9000` |
| 10 | Установка 8-байтового IV | `9000` |
| 11 | ECB encrypt | Совпадает известный ответ |
| 12 | ECB decrypt | Восстановлены исходные данные |
| 13 | CBC encrypt | Получен результат в модели |
| 14 | CBC decrypt | Восстановлены исходные данные |
| 15 | Установка 16-байтового ключа | `9000`; следующая попытка cipher проверяется отдельно как fault |

Дополнительно выполняются три символических пути P1 и одна ожидаемая ошибка
`null_reference` в getDesKey на bytecode offset 41. Они не входят в счётчик 15
обычных APDU-сценариев. Установка апплета также проверяется отдельно.

ECB known-answer vector приведён в коде из NIST SP 800-67 Appendix B.1, также
содержащегося в self-tests зависимости. Для CBC suite дополнительно сравнивает
модель с DES3 backend; одного round-trip недостаточно для доказательства верного
алгоритма, поскольку одинаковая ошибка encrypt/decrypt может компенсироваться.

## Проверка символических путей

P1 — свободный 8-битный BVS, data — конкретный ключ 24 байта. Ожидаемые множества:
`P1==2 → 9000`, `P1==1 → 6700`, `P1!=1 and P1!=2 → 6A86`.
Для каждого завершения проверяется невозможность выйти за своё условие и
невозможность потерять значения внутри него. Witness используется только
в отчёте как пример. Fork должен сохранять независимые persistent writes.

Отдельные проверки запрещают свободные symbolic crypto inputs, но разрешают
их после ограничения до единственного значения. Possible-zero remainder и
possible bounds fault не должны молча удалять неисправные входы из solver.

## Границы покрытия

Тесты охватывают приложенные примеры и синтетические входы. Известные ограничения
описаны в [KNOWN_LIMITS.md](../KNOWN_LIMITS.md).

При найденной ошибке добавляйте минимальный тест, отличающий прежнее поведение
от исправленного. Для binary parser нужен маленький payload, для lowering —
небольшой метод, для runtime — наблюдаемые heap/return/errors/constraints. Fixture
реального апплета сохраняйте вместе с hashes и протоколом ожидаемых APDU; не
подгоняйте original CAP под удобный успешный результат.
