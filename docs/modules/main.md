# Командная строка и файлы результатов

[main.py](../../main.py) вызывает [src/cli.py](../../src/cli.py). Запускайте команды из корня проекта. Справка доступна по `python main.py --help`.

## Зависимости

| Задача | Файл для `python -m pip install -r` | Параметры запуска |
| --- | --- | --- |
| Soot IR | Достаточно Python 3.12 | `--no-pysoot --no-png` |
| Объекты pysoot | [requirements-pysoot.txt](../../requirements-pysoot.txt) | `--no-angr --no-png` |
| Загрузка в angr | [requirements-angr.txt](../../requirements-angr.txt) | `--no-png` |
| Все профили и тесты | [requirements-javacard.txt](../../requirements-javacard.txt) | Автоматический выбор API по импортам |

Каждый следующий набор включает предыдущий. Для установки pysoot нужен Git. Профиль `ec_test` использует `cryptography`, а пример создаёт открытую точку через PyCryptodome. Оба пакета входят в `requirements-javacard.txt`. Для PNG выполните `python -m pip install -r requirements.txt`, установите Graphviz с командой `dot` в `PATH` и уберите `--no-png`.

## Загрузите пакет

```bash
python main.py --cap examples/compiled/symdemo/symdemo.cap --no-png --quiet --output-root outputs/symdemo
```

| Параметр | Действие |
| --- | --- |
| `--cap` | Путь к CAP. Без этого аргумента используется `name1` с исходными именами. |
| `--export` | Файл EXP или каталог SDK. Можно указать несколько раз. |
| `--symbols` | Дополнительные имена и сигнатуры из [JSON](../guides/UNIVERSAL_SYMBOLIC_EXECUTION_GUIDE.md) |
| `--output-root` | Задаёт папку результатов. По умолчанию это `outputs/` рядом с `main.py`. |
| `--quiet` | Скрывает инструкции и графы в консоли. Итог остаётся виден. |
| `--javacard-profile` | По умолчанию `auto` выбирает [обработчики API](javacard_runtime.md) по версии и токенам. `none` отключает их. Доступны прежние профили примеров. |
| `--angr-entry` | Выбирает метод по ключу CAP из `pysoot_output/program.json`. |

Последние два параметра требуют angr. Загрузка заканчивается до вызова `install`. Для исполнения выберите [сценарий](../../examples/README.md).

## Найдите результат

Для примера выше все пути отсчитываются от `outputs/symdemo/`.

| Путь | Что смотреть |
| --- | --- |
| `cfg_output/method_N.txt` | Блоки и переходы. Рядом сохраняется PNG, если включена отрисовка. |
| `api_coverage.json` | [Пропущенные вызовы API](api_extensions.md) при статическом разборе и в режиме `auto` |
| `symbols.json` | Вычисленная таблица имён и сигнатур. Входной файл `--symbols` по тому же пути сохраняется без изменений. |
| `ir_output/` | Стековые инструкции JCVM IR в TXT и JSON |
| `stackless_ir_output/` | Операции [Stackless IR](stackless_ir.md) с явными аргументами в TXT и JSON |
| `soot_output/program.json` | Методы, их ключи и список `unresolved_symbols`. Текст каждого метода хранится в `method_N.jimple`. |
| `pysoot_output/program.json` | Классы, объявления, методы и внешние ссылки |
| `angr_output/load_report.txt` | Точка входа, профиль и готовность каждого метода. Для обработки используйте `load_report.json`. |
| `angr_output/addresses.json` | Связь между адресами angr и смещениями в CAP |

`N` — порядковый номер метода с нуля. Для каждой сборки выбирайте отдельную папку. Повторный запуск оставляет старые файлы с другими именами.
