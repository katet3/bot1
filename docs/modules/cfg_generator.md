# Граф потока управления

`buildCfg(method)` принимает `MethodInput` и возвращает граф одного метода. Каждый блок содержит инструкции, номера предшественников и преемников. В `offset_to_block` хранятся только начальные смещения блоков.

```python
from src.cfg_generator.builder import buildCfg
from src.cfg_generator.visualization.ascii_exporter import ASCIIExporter
from src.paths import DEFAULT_CAP
from src.pipeline import loadCap

method = loadCap(DEFAULT_CAP).toModel()[0]
graph = buildCfg(method)
print(ASCIIExporter().export(graph))
```

## Откуда берутся рёбра

| Конец блока | Куда переходит управление |
| --- | --- |
| Условный переход, включая `_w` | На цель условия и на следующий блок, если он есть |
| `goto` | На указанную цель |
| `jsr` | На начало подпрограммы |
| `ret` | На продолжения всех вызовов, которым соответствует адрес возврата |
| `switch` | На цели вариантов и на цель по умолчанию |
| Возврат или `athrow` | Обычного продолжения нет |
| Остальные инструкции | На следующий блок, если он есть |

Защищённый диапазон `[start, end)` начинается и заканчивается на границах инструкций. `end` может совпасть с длиной тела. Вход в обработчик выделяется в отдельный блок. Каждому блоку в диапазоне добавляется ребро `EXCEPTION`.

Если пропал переход, проверьте смещения в байткоде, начала блоков и тип последней инструкции. Для `jsr` и `ret` [анализатор](../../src/cfg_generator/analysis/subroutines.py) проверяет адреса возврата. [JCVM IR](jcvm_ir.md) разделяет пути, ведущие к разным продолжениям.

[Исходники](../../src/cfg_generator/README.md) · [Проверка графа](verification_engine.md) · [Тесты](../../tests/cfg_generator/)
