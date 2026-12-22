# Как CAP превращается в исполняемую программу

[Конвейер](../src/pipeline.py) читает CAP. [Модуль разрешения символов](../src/symbol_resolver/README.md) строит таблицу имён и сигнатур по данным CAP, реестра API и переданных EXP.

## Анализ из Python

```python
from src.paths import DEFAULT_CAP
from src.pipeline import buildProgramStages, loadCap

cap = loadCap(DEFAULT_CAP)
stages = buildProgramStages(cap)
print(len(stages.program.methods))
print(stages.program.unresolved_symbols)
```

В `ProgramStages` результаты одного метода имеют одинаковый индекс на каждом этапе.

| Поле | Содержимое | Что проверить |
| --- | --- | --- |
| `methods` | Декодированные [методы CAP](modules/cap_decompile.md) | Заголовок, сигнатуру, смещения инструкций |
| `symbols` | Имена и сигнатуры | Версии пакетов и токены |
| `graphs` | [Графы](modules/cfg_generator.md) после [проверки](modules/verification_engine.md) | Цели переходов и обработчики исключений |
| `stack_methods` | [JCVM IR](modules/jcvm_ir.md) | Типы и высоту стека на входе в блок |
| `stackless_methods` | [Stackless IR](modules/stackless_ir.md) | Значения, переданные между блоками |
| `program.methods` | [Soot IR](modules/soot_ir.md) | Вызовы, имена и типы |

`buildAdaptedProgram(cap)` выполняет эти этапы и создаёт [объекты pysoot](modules/pysoot_adapter.md). Если `stages` уже есть, используйте `buildPysootModel(cap, stages.program, stages.symbols)`. Затем [загрузите программу в angr](modules/angr_integration.md).

## Как найти инструкцию

В [таблице symdemo](../examples/symbolic_execution/symdemo/symbols.json) ключ `f053594d44454d4f@1.0:internal:t6:o30` обозначает `process`. Число `30` — смещение заголовка метода в компоненте Method.

Внутри тела отсчёт инструкций снова начинается с нуля. Найдите в `angr_output/addresses.json` записи с нужными `method_key` и `cap_offset`. Пара `block_index` и `statement_index` указывает место в методе angr. Поле `unit_label` задаёт метку операции Soot.

Одна инструкция может дать несколько операций или исчезнуть при переводе. У служебных операций `cap_offset` бывает равен `null`. Соответствие строкам Java проверяйте заново для каждой сборки.

[Схемы](diagrams/README.md) · [Карта исходников](SOURCE_MAP.md) · [Свой CAP](guides/UNIVERSAL_SYMBOLIC_EXECUTION_GUIDE.md)
