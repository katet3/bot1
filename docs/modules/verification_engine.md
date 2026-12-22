# Проверка графа

`Verifier.verifyGraph(graph)` проверяет готовый граф. Если есть только `MethodInput`, вызовите `Verifier.verify(method)`.

```python
from src.paths import DEFAULT_CAP
from src.pipeline import loadCap
from src.verification_engine.verifier import Verifier

verifier = Verifier()
for method in loadCap(DEFAULT_CAP).toModel():
    report = verifier.verify(method)
    print(method.name, report.toText())
```

| Код | Что проверить |
| --- | --- |
| `EMPTY_BLOCK` | В блоке есть хотя бы одна инструкция |
| `INVALID_ENTRY` | Ровно один блок помечен `is_entry` |
| `UNREACHABLE_BLOCK` | Из входного блока существует путь к указанному блоку |
| `INVALID_EDGE_SOURCE`, `INVALID_EDGE_TARGET` | Оба конца ребра ссылаются на существующие блоки |
| `SUCCESSOR_MISMATCH` | Множество `successors` совпадает с целями исходящих рёбер |

`report.errors` содержит ошибки в порядке выполнения правил. Некорректные рёбра сохраняются для диагностики и исключаются из обхода графа. Сначала исправьте такие рёбра, затем проверьте достижимость ещё раз.

В [конвейере](../../src/pipeline.py) `verifyMethods` останавливается на первом методе с ошибками и выдаёт `ValueError` с отчётом. Типы и состояние стека проверяет [следующий этап](jcvm_ir.md).

[Исходники](../../src/verification_engine/README.md) · [Тесты](../../tests/verification_engine/)
